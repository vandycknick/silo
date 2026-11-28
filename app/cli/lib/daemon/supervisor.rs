//! Brings the system VM up, keeps it healthy, and upgrades it in place.
//!
//! ```text
//!        ┌────────────── restart (upgraded or rolled back) ──────────────┐
//!        ▼                                                               │
//!  start: recover ─► ensure VM ─► boot ─► activate ─► Ready ─► supervise ┤
//!        ▲    │ error                                   health, metrics, │
//!        └────┘ back off                                 update checks   │
//!                                                                        ▼
//!                                                     SIGINT/SIGTERM: detach
//! ```
use std::collections::BTreeSet;
use std::fs::{File, OpenOptions};
use std::future::Future;
use std::io::Write as _;
use std::path::Path;
use std::time::Duration;

use crate::daemon::status::StatusPublisher;
use eyre::{bail, Context as _};
use libvm::{
    MachineHostMemoryReclaim, MachineHostMemoryReclaimBacking,
    MachineHostMemoryReclaimQualification, MachineHostMemoryReclaimReason,
    MachineMemoryReclaimReport, MachineObservation, MachineReadinessOutcome, MachineRunId,
    MachineStatus,
};
use nix::fcntl::{Flock, FlockArg};
use silod_spec::status::{MemoryReclaimOutcome, SystemPhase, SystemStatus};
use std::sync::Arc;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::daemon::engine::{
    activate, ensure_docker_socket_parent, probe_docker_socket, stop_engine, wait_docker_socket,
    wait_service_manager, ENGINE_REACHABLE_TIMEOUT, READY_TIMEOUT,
};
use crate::daemon::provision::ensure_system_machine;
use crate::daemon::record::DaemonRecord;
use crate::daemon::runtime::{SystemMachine, SystemRuntime};
use crate::daemon::system_config::{DesiredSystem, SystemBackend};
use silod_spec::paths::DaemonPaths;

/// Engine health probe cadence.
const HEALTH_INTERVAL: Duration = Duration::from_secs(10);
/// Supervisor tick: refreshes status from silo-vmm metrics (the guest agent reports
/// every 5 seconds) and, every `HEALTH_INTERVAL`, probes the Docker socket.
const TICK_INTERVAL: Duration = Duration::from_secs(5);
/// How often the daemon asks the registry whether the configured image moved. The first
/// check follows the first Ready so a changed image applies promptly.
const UPDATE_CHECK_INTERVAL: Duration = Duration::from_secs(60 * 60);

pub(crate) struct LifetimeLock {
    _file: Flock<File>,
}

impl LifetimeLock {
    pub(crate) fn acquire(path: &Path) -> eyre::Result<Self> {
        let parent = path
            .parent()
            .ok_or_else(|| eyre::eyre!("daemon lock path has no parent"))?;
        std::fs::create_dir_all(parent)?;
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(path)?;
        match Flock::lock(file, FlockArg::LockExclusiveNonblock) {
            Ok(file) => Ok(Self { _file: file }),
            Err((_, error @ nix::errno::Errno::EWOULDBLOCK)) => {
                Err(error).context("another Silo system daemon owns this installation")
            }
            Err((_, error)) => Err(error).context("lock system daemon installation"),
        }
    }
}

/// The main process owns signals and retains cancellation through long operations.
struct Shutdown(CancellationToken);

impl Shutdown {
    async fn recv(&mut self) {
        self.0.cancelled().await;
    }
}

/// The running system VM the supervisor started or adopted, and the run it activated.
struct Active {
    machine: SystemMachine,
    machine_id: String,
    run_id: MachineRunId,
}

enum Next {
    Shutdown,
    /// The VM was replaced by an upgrade, restored by a rollback, or restarted or
    /// stopped behind the supervisor's back; boot or adopt it and activate again.
    Restart,
}

enum UpdateOutcome {
    Unchanged,
    Restart,
    Shutdown,
}

/// A fresh status for this process, before any configuration is known.
pub(crate) fn initial_status(docker_socket: &Path) -> eyre::Result<SystemStatus> {
    Ok(SystemStatus {
        phase: SystemPhase::PreparingStorage,
        machine_id: None,
        run_id: None,
        image_digest: None,
        configured_image: None,
        memory_bytes: None,
        actual_backend: None,
        live: None,
        prospective_live: None,
        docker_socket: docker_socket.display().to_string(),
        updated_at: now(),
        last_error: None,
        restart_count: 0,
        update_checked_at: None,
        update_error: None,
        memory_reclaim_outcome: None,
        memory_reclaim_mode: None,
        memory_reclaim_observed_cache_delta_bytes: None,
        memory_reclaim_at: None,
        memory_reclaim_runs: None,
        host_memory_reclaim_requested: false,
        host_memory_reclaim_effective: None,
        host_memory_reclaim_qualification: None,
        host_memory_reclaim_released_bytes: None,
        host_memory_reclaim_failed_operations: None,
        host_memory_reclaim_backing: None,
        host_memory_reclaim_reason: None,
        host_memory_reclaim_mapping_limit_skips: None,
        host_memory_reclaim_replaced_islands: None,
    })
}

/// Reports a failure that ends this daemon process.
pub(crate) fn publish_failure(
    paths: &DaemonPaths,
    publisher: &StatusPublisher,
    status: &mut SystemStatus,
    error: &eyre::Report,
) -> eyre::Result<()> {
    status.phase = SystemPhase::Failed;
    status.last_error = Some(error_summary(&error_causes(error)));
    publish(publisher, status)?;
    append_log(paths, &format!("system daemon failed: {error:#}"))
}

struct Supervisor {
    paths: DaemonPaths,
    publisher: Arc<StatusPublisher>,
    desired: DesiredSystem,
    runtime_config: libvm::RuntimeConfig,
    /// Connected on the first startup attempt that gets that far; kept thereafter.
    runtime: Option<SystemRuntime>,
    status: SystemStatus,
    /// Manifests that failed qualification, validation, or their first boot in this
    /// process. Not retried until the daemon restarts.
    rejected: BTreeSet<String>,
    next_update_check: Instant,
}

/// Runs until the daemon owner requests detachment. The caller holds the lifetime lock.
pub(crate) async fn serve(
    paths: DaemonPaths,
    desired: DesiredSystem,
    mut status: SystemStatus,
    cancellation: CancellationToken,
    publisher: Arc<StatusPublisher>,
    image_registries: libvm::ImageRegistryConfig,
) -> eyre::Result<()> {
    let mut shutdown = Shutdown(cancellation);
    let host_reclaim = desired.config.backend == SystemBackend::Krun;
    status.configured_image = Some(desired.image.clone());
    status.memory_bytes = Some(desired.config.memory_bytes);
    status.docker_socket = desired.config.docker_socket.display().to_string();
    status.host_memory_reclaim_requested = host_reclaim;
    status.host_memory_reclaim_effective = initial_host_memory_reclaim_effective(host_reclaim);
    publish(&publisher, &mut status)?;
    append_log(&paths, "preparing installation storage")?;
    let mut supervisor = Supervisor {
        runtime_config: libvm::RuntimeConfig::local(paths.home())
            .with_virt_backend(desired.config.backend.runtime_override())
            .with_image_registries(image_registries),
        paths,
        publisher,
        desired,
        runtime: None,
        status,
        rejected: BTreeSet::new(),
        next_update_check: Instant::now(),
    };
    let result = supervisor.run(&mut shutdown).await;
    if let Err(error) = &result {
        publish_failure(
            &supervisor.paths,
            &supervisor.publisher,
            &mut supervisor.status,
            error,
        )?;
    }
    result
}

impl Supervisor {
    async fn run(&mut self, shutdown: &mut Shutdown) -> eyre::Result<()> {
        loop {
            let Some(active) = self.start(shutdown).await? else {
                return self.detach();
            };
            match self.supervise(&active, shutdown).await? {
                Next::Shutdown => return self.detach(),
                Next::Restart => {}
            }
        }
    }

    /// Retries startup with backoff until the engine is Ready or shutdown is requested.
    async fn start(&mut self, shutdown: &mut Shutdown) -> eyre::Result<Option<Active>> {
        let mut failed_attempts = 0_u32;
        loop {
            let outcome = {
                let attempt = attempt(
                    &mut self.runtime,
                    &self.runtime_config,
                    &self.paths,
                    &self.desired,
                    &mut self.status,
                    &self.publisher,
                );
                tokio::pin!(attempt);
                tokio::select! {
                    result = &mut attempt => Some(result),
                    () = shutdown.recv() => None,
                }
            };
            let error = match outcome {
                None => return Ok(None),
                Some(Ok(active)) => {
                    self.after_ready().await?;
                    return Ok(Some(active));
                }
                Some(Err(error)) => error,
            };
            self.roll_back_unproven_upgrade().await?;
            // Startup problems such as an unavailable system image are often
            // transient. Stay alive, publish the failure for `daemon status`, and
            // retry with backoff instead of exiting and leaving the service manager
            // to relaunch the process in a loop.
            failed_attempts = failed_attempts.saturating_add(1);
            let delay = startup_retry_delay(failed_attempts);
            let causes = error_causes(&error);
            self.status.phase = SystemPhase::Retrying;
            self.status.last_error = Some(error_summary(&causes));
            self.status.restart_count = failed_attempts;
            publish(&self.publisher, &mut self.status)?;
            append_log(
                &self.paths,
                &format!(
                    "startup attempt {failed_attempts} failed: {}; retrying in {}s",
                    causes.join(": "),
                    delay.as_secs()
                ),
            )?;
            tokio::select! {
                () = tokio::time::sleep(delay) => {}
                () = shutdown.recv() => return Ok(None),
            }
        }
    }

    /// A committed upgrade becomes permanent once its VM reached Ready.
    async fn after_ready(&mut self) -> eyre::Result<()> {
        let runtime = connected(&mut self.runtime)?;
        if let Err(error) = crate::daemon::upgrade::finalize(runtime, &self.paths).await {
            append_log(
                &self.paths,
                &format!("could not finalize the system image upgrade: {error:#}"),
            )?;
        }
        Ok(())
    }

    /// A committed upgrade whose VM cannot reach Ready is rolled back to the
    /// previous VM rather than retried forever.
    async fn roll_back_unproven_upgrade(&mut self) -> eyre::Result<()> {
        let Some(runtime) = self.runtime.as_mut() else {
            return Ok(());
        };
        let Some(record) = DaemonRecord::load(&self.paths)? else {
            return Ok(());
        };
        let Some(upgrade) = record.upgrade.filter(|upgrade| upgrade.complete) else {
            return Ok(());
        };
        if let Some(candidate) = &upgrade.candidate_machine_id {
            let observed = runtime.inspect_machine(candidate).await.ok();
            if observed.as_ref().is_some_and(|machine| {
                machine.run_id.is_some()
                    && !machine.status.is_running()
                    && !matches!(
                        machine.status,
                        MachineStatus::Starting { .. } | MachineStatus::Stopping { .. }
                    )
            }) {
                return Ok(());
            }
            if let Some(digest) = observed
                .and_then(|machine| machine.rootfs)
                .and_then(|rootfs| rootfs.selected_manifest_digest)
            {
                self.rejected.insert(digest);
            }
        }
        append_log(
            &self.paths,
            "the upgraded system VM did not become ready; rolling back",
        )?;
        crate::daemon::upgrade::recover(runtime, &self.paths).await
    }

    async fn supervise(&mut self, active: &Active, shutdown: &mut Shutdown) -> eyre::Result<Next> {
        let mut consecutive_failures = 0_u8;
        let mut ticks = 0_u64;
        loop {
            tokio::select! {
                () = shutdown.recv() => return Ok(Next::Shutdown),
                () = tokio::time::sleep(TICK_INTERVAL) => {}
            }
            ticks += 1;
            self.observe_metrics(&active.machine).await?;
            if Instant::now() >= self.next_update_check {
                self.next_update_check = Instant::now() + UPDATE_CHECK_INTERVAL;
                match self.update(active, shutdown).await? {
                    UpdateOutcome::Unchanged => {}
                    UpdateOutcome::Restart => return Ok(Next::Restart),
                    UpdateOutcome::Shutdown => return Ok(Next::Shutdown),
                }
            }
            if !ticks.is_multiple_of(HEALTH_INTERVAL.as_secs() / TICK_INTERVAL.as_secs()) {
                continue;
            }
            if self.run_replaced(active).await {
                append_log(
                    &self.paths,
                    &format!(
                        "system VM run {} is no longer current; reactivating the engine",
                        active.run_id
                    ),
                )?;
                return Ok(Next::Restart);
            }
            match probe_docker_socket(&self.desired.config.docker_socket) {
                Ok(()) => {
                    consecutive_failures = 0;
                    if self.status.phase != SystemPhase::Ready {
                        self.status.phase = SystemPhase::Ready;
                        self.status.last_error = None;
                        publish(&self.publisher, &mut self.status)?;
                    }
                }
                Err(error) => {
                    consecutive_failures = consecutive_failures.saturating_add(1);
                    self.status.phase = SystemPhase::Degraded;
                    self.status.last_error = Some(error.to_string());
                    publish(&self.publisher, &mut self.status)?;
                    if consecutive_failures >= 3 {
                        append_log(&self.paths, "Docker health failed three consecutive probes")?;
                    }
                }
            }
        }
    }

    /// Engine activation belongs to one guest boot. Nothing forbids `silo restart`
    /// or `silo stop` on the system VM, and the guest can reboot itself, so a new or
    /// missing run leaves Docker down until the supervisor activates it again.
    async fn run_replaced(&mut self, active: &Active) -> bool {
        let Ok(runtime) = connected(&mut self.runtime) else {
            return false;
        };
        match runtime.inspect_machine(&active.machine_id).await {
            Ok(observed) => observed_run_replaced(
                observed.observation,
                observed.run_id.as_ref(),
                &active.run_id,
            ),
            Err(_) => false,
        }
    }

    async fn observe_metrics(&mut self, machine: &SystemMachine) -> eyre::Result<()> {
        let Ok(metrics) = machine.metrics().await else {
            return Ok(());
        };
        let mut changed =
            apply_host_memory_reclaim(&mut self.status, metrics.host_memory_reclaim.as_ref());
        let guest_reclaim = metrics
            .metrics
            .as_ref()
            .and_then(|observation| observation.report.snapshot.memory_reclaim.as_ref());
        if let Some(report) = guest_reclaim {
            if apply_guest_memory_reclaim(&mut self.status, report) {
                changed = true;
                append_log(&self.paths, &describe_guest_memory_reclaim(report))?;
            }
        }
        if changed {
            publish(&self.publisher, &mut self.status)?;
        }
        Ok(())
    }

    /// Checks the registry and, when the configured image moved, replaces the VM.
    /// Only a failed rollback is fatal; every other failure leaves a working VM.
    async fn update(
        &mut self,
        active: &Active,
        shutdown: &mut Shutdown,
    ) -> eyre::Result<UpdateOutcome> {
        let runtime = connected(&mut self.runtime)?;
        let checked = async {
            let current = runtime.inspect_machine(&active.machine_id).await?;
            if !current.status.is_running() {
                return Ok(None);
            }
            crate::daemon::upgrade::check(runtime, &self.desired.image, &current).await
        }
        .await;
        self.status.update_checked_at = Some(now());
        let image = match checked {
            Ok(image) => image.filter(|image| !self.rejected.contains(&image.manifest_digest)),
            Err(error) => {
                return self
                    .update_failed(None, "system image update check failed", &error)
                    .map(|()| UpdateOutcome::Unchanged);
            }
        };
        self.status.update_error = None;
        publish(&self.publisher, &mut self.status)?;
        let Some(image) = image else {
            return Ok(UpdateOutcome::Unchanged);
        };

        let digest = image.manifest_digest.clone();
        // An upgrade record still present here belongs to an earlier upgrade whose
        // cleanup failed. Finish it first, so a failure below can only ever roll
        // back the upgrade this call starts.
        if let Err(error) = crate::daemon::upgrade::finalize(runtime, &self.paths).await {
            return self
                .update_failed(None, "could not finalize the previous upgrade", &error)
                .map(|()| UpdateOutcome::Unchanged);
        }
        append_log(
            &self.paths,
            &format!("qualifying system image {}", image.selected_reference),
        )?;
        let qualified = {
            let qualify = crate::daemon::upgrade::qualify(runtime, &self.desired, image.clone());
            tokio::pin!(qualify);
            tokio::select! {
                result = &mut qualify => Some(result),
                () = shutdown.recv() => None,
            }
        };
        match qualified {
            None => {
                // Best effort: the next
                // start removes whatever is left.
                if let Err(error) =
                    crate::daemon::upgrade::remove_abandoned_qualifications(runtime).await
                {
                    append_log(
                        &self.paths,
                        &format!("could not remove the cancelled qualification VM: {error:#}"),
                    )?;
                }
                return Ok(UpdateOutcome::Shutdown);
            }
            Some(Err(error)) => {
                return self
                    .update_failed(Some(digest), "system image qualification failed", &error)
                    .map(|()| UpdateOutcome::Unchanged);
            }
            Some(Ok(())) => {}
        }

        // From here the engine is down until the new or the restored VM is Ready.
        self.status.phase = SystemPhase::Upgrading;
        publish(&self.publisher, &mut self.status)?;
        append_log(
            &self.paths,
            &format!("upgrading the system VM to {}", image.selected_reference),
        )?;
        stop_engine(&active.machine).await;
        if let Err(error) = active.machine.stop().await {
            self.update_failed(
                Some(digest),
                "could not stop the system VM for its upgrade",
                &error.into(),
            )?;
            return Ok(UpdateOutcome::Restart);
        }
        let runtime = connected(&mut self.runtime)?;
        match crate::daemon::upgrade::replace(runtime, &self.paths, &self.desired, image).await {
            Ok(()) => {
                append_log(&self.paths, "system VM upgraded; starting it")?;
                Ok(UpdateOutcome::Restart)
            }
            Err(error) => {
                self.update_failed(Some(digest), "system image upgrade failed", &error)?;
                // Nothing to restore when it failed before recording the transaction.
                if DaemonRecord::load(&self.paths)?.is_some_and(|record| record.upgrade.is_some()) {
                    let runtime = connected(&mut self.runtime)?;
                    crate::daemon::upgrade::recover(runtime, &self.paths)
                        .await
                        .context("restore the system VM after a failed upgrade")?;
                    append_log(&self.paths, "restored the previous system VM")?;
                }
                Ok(UpdateOutcome::Restart)
            }
        }
    }

    fn update_failed(
        &mut self,
        digest: Option<String>,
        what: &str,
        error: &eyre::Report,
    ) -> eyre::Result<()> {
        if let Some(digest) = digest {
            self.rejected.insert(digest);
        }
        self.status.update_error = Some(format!("{what}: {}", error_summary(&error_causes(error))));
        publish(&self.publisher, &mut self.status)?;
        append_log(&self.paths, &format!("{what}: {error:#}"))
    }

    fn detach(&mut self) -> eyre::Result<()> {
        // Restarting the management process is not a request to stop the VM.
        // `silo daemon down` separately stops the installation after service exit.
        self.status.phase = SystemPhase::Stopped;
        publish(&self.publisher, &mut self.status)?;
        append_log(&self.paths, "system daemon detached; VM remains running")
    }
}

/// Explicitly stops every live VM this installation owns after its management
/// process has detached. Ordinary daemon restarts do not call this operation.
/// The caller holds the lifetime lock.
pub(crate) async fn stop_installation(
    paths: &DaemonPaths,
    mut status: SystemStatus,
    publisher: &StatusPublisher,
) -> eyre::Result<()> {
    if let Some(record) = DaemonRecord::load(paths)? {
        let config = libvm::RuntimeConfig::local(paths.home())
            .with_virt_backend(record.config.backend.runtime_override());
        let mut runtime = SystemRuntime::connect(config).await?;
        crate::daemon::upgrade::remove_abandoned_qualifications(&mut runtime).await?;
        for machine in runtime.list_machines().await? {
            if !crate::daemon::provision::is_installation_machine(&machine, record.installation_id)
                || !crate::daemon::provision::is_live(&machine)
            {
                continue;
            }
            append_log(paths, &format!("stopping system VM {}", machine.name))?;
            runtime.machine(&machine.id).await?.stop().await?;
        }
    }
    status.phase = SystemPhase::Stopped;
    publish(publisher, &mut status)?;
    append_log(paths, "system VM stopped")
}

fn connected(runtime: &mut Option<SystemRuntime>) -> eyre::Result<&mut SystemRuntime> {
    runtime
        .as_mut()
        .ok_or_else(|| eyre::eyre!("the libvm runtime is not connected"))
}

fn live_report_for_run(
    report: Option<vm_spec::live::LiveMachineReport>,
    machine_id: &str,
    run_id: &str,
) -> eyre::Result<vm_spec::live::LiveMachineReport> {
    let report =
        report.ok_or_else(|| eyre::eyre!("system monitor live observation unavailable"))?;
    if !silo_vm_control::live::same_machine_identity(&report.machine_id, machine_id)
        || report.run_id != run_id
    {
        bail!("system monitor live observation belongs to a different machine/run");
    }
    Ok(report)
}

/// One startup attempt: recover an interrupted upgrade, ensure the VM exists, boot or
/// adopt it, and activate the engine.
fn attempt<'a>(
    runtime: &'a mut Option<SystemRuntime>,
    runtime_config: &'a libvm::RuntimeConfig,
    paths: &'a DaemonPaths,
    desired: &'a DesiredSystem,
    status: &'a mut SystemStatus,
    publisher: &'a StatusPublisher,
) -> impl Future<Output = eyre::Result<Active>> + 'a {
    // Construct the large provisioning future outside the caller's poll frame.
    // Boxing inside start still reserves its construction temporary on that
    // frame throughout every nested poll, overflowing a Tokio worker stack.
    Box::pin(async move {
        status.live = None;
        status.prospective_live = None;
        publish(publisher, status)?;
        status.prospective_live = Some(
            libvm::LiveCapabilityQuery::open(runtime_config)?
                .host_report()
                .await?,
        );
        publish(publisher, status)?;
        if runtime.is_none() {
            *runtime = Some(SystemRuntime::connect(runtime_config.clone()).await?);
        }
        let runtime = connected(runtime)?;
        crate::daemon::upgrade::remove_abandoned_qualifications(runtime).await?;
        if DaemonRecord::load(paths)?
            .and_then(|record| record.upgrade)
            .is_some_and(|upgrade| !upgrade.complete)
        {
            append_log(paths, "recovering an interrupted system image upgrade")?;
            Box::pin(crate::daemon::upgrade::recover(runtime, paths)).await?;
        }
        status.phase = SystemPhase::Creating;
        publish(publisher, status)?;
        ensure_docker_socket_parent(&desired.config.docker_socket)?;
        let (record, machine_data) =
            Box::pin(ensure_system_machine(runtime, paths, desired)).await?;
        status.machine_id = Some(machine_data.id.clone());
        status.image_digest = machine_data
            .rootfs
            .as_ref()
            .and_then(|rootfs| rootfs.selected_manifest_digest.clone());
        let machine = runtime.machine(&machine_data.id).await?;
        let run_id = match machine_data.status {
            MachineStatus::Running { .. } | MachineStatus::Starting { .. } => machine_data
                .run_id
                .clone()
                .ok_or_else(|| eyre::eyre!("the running system VM reports no run ID"))?,
            MachineStatus::Stopping { .. } => {
                bail!("recorded system VM is stopping; wait and retry")
            }
            MachineStatus::Pausing { .. }
            | MachineStatus::Paused { .. }
            | MachineStatus::Capturing { .. }
            | MachineStatus::Hibernating { .. }
            | MachineStatus::Hibernated { .. }
            | MachineStatus::Restoring { .. }
            | MachineStatus::Activating { .. }
            | MachineStatus::ActivationFailed { .. } => {
                bail!(
                    "recorded system VM is {}; explicit user action required",
                    machine_data.status.label()
                )
            }
            MachineStatus::Error { .. } if machine_data.run_id.is_some() => {
                bail!("recorded system VM is fenced in error; stop it explicitly")
            }
            _ => {
                status.phase = SystemPhase::StartingVm;
                publish(publisher, status)?;
                let options = libvm::MachineStartOptions::new();
                Box::pin(machine.start_with_options(options)).await?.run_id
            }
        };
        let live = live_report_for_run(
            machine.inspect().await?.live,
            &machine_data.id,
            run_id.as_str(),
        )?;
        status.run_id = Some(run_id.to_string());
        status.actual_backend = Some(live.backend.to_string());
        status.live = Some(live);
        status.phase = SystemPhase::WaitingGuest;
        publish(publisher, status)?;
        let readiness = machine.wait_ready(READY_TIMEOUT).await?;
        if readiness.outcome != MachineReadinessOutcome::Ready {
            bail!("system guest readiness ended with {:?}", readiness.outcome);
        }
        wait_service_manager(&machine, READY_TIMEOUT).await?;
        status.phase = SystemPhase::ActivatingEngine;
        publish(publisher, status)?;
        activate(
            &machine,
            &desired.config,
            &machine_data.spec,
            record.data_uuid,
        )
        .await?;
        // Activation returns once the guest units are up; the host-side socket forward
        // becomes live shortly after the guest half exists, so poll rather than probe once.
        wait_docker_socket(&desired.config.docker_socket, ENGINE_REACHABLE_TIMEOUT).await?;
        status.phase = SystemPhase::Ready;
        status.last_error = None;
        publish(publisher, status)?;
        append_log(paths, "system Docker engine ready")?;
        Ok(Active {
            machine,
            machine_id: machine_data.id,
            run_id,
        })
    })
}

/// Only an observed status proves which run is current; a last-known or
/// unavailable one says nothing, so keep supervising and look again later.
fn observed_run_replaced(
    observation: MachineObservation,
    current: Option<&MachineRunId>,
    activated: &MachineRunId,
) -> bool {
    observation == MachineObservation::Observed && current != Some(activated)
}

const fn initial_host_memory_reclaim_effective(requested: bool) -> Option<bool> {
    if requested {
        None
    } else {
        Some(false)
    }
}

fn parse_reclaim_outcome(value: &str) -> Option<MemoryReclaimOutcome> {
    Some(match value {
        "reclaimed" => MemoryReclaimOutcome::Reclaimed,
        "partial" => MemoryReclaimOutcome::Partial,
        "nothing" => MemoryReclaimOutcome::Nothing,
        "failed" => MemoryReclaimOutcome::Failed,
        _ => return None,
    })
}

fn publish(publisher: &StatusPublisher, status: &mut SystemStatus) -> eyre::Result<()> {
    status.updated_at = now();
    publisher.set_system(status.clone())
}

/// Copies the agent's latest guest memory reclaim report into the status. Returns
/// whether it describes a run the status did not have yet. Guest memory reclaim
/// itself runs inside the guest agent; the daemon only observes it.
fn apply_guest_memory_reclaim(
    status: &mut SystemStatus,
    report: &MachineMemoryReclaimReport,
) -> bool {
    let finished_at = chrono::DateTime::<chrono::Utc>::from(report.finished_at).to_rfc3339();
    if status.memory_reclaim_runs == Some(report.runs)
        && status.memory_reclaim_at.as_deref() == Some(finished_at.as_str())
    {
        return false;
    }
    status.memory_reclaim_outcome = parse_reclaim_outcome(&report.outcome);
    status.memory_reclaim_mode = Some(report.mode.clone());
    status.memory_reclaim_observed_cache_delta_bytes = Some(report.cached_delta_bytes());
    status.memory_reclaim_at = Some(finished_at);
    status.memory_reclaim_runs = Some(report.runs);
    true
}

fn describe_guest_memory_reclaim(report: &MachineMemoryReclaimReport) -> String {
    format!(
        "guest memory reclaim run {}: mode {} outcome {} requested {} MiB, guest cached memory fell by {} MiB{}",
        report.runs,
        report.mode,
        report.outcome,
        report.requested_bytes / (1024 * 1024),
        report.cached_delta_bytes() / (1024 * 1024),
        if report.compacted { ", compacted" } else { "" }
    )
}

/// Copies the backend's host memory reclaim report into the status. Returns
/// whether anything changed. A missing report leaves the status untouched, so
/// backends that never report keep the initial "unknown" state.
fn apply_host_memory_reclaim(
    status: &mut SystemStatus,
    report: Option<&MachineHostMemoryReclaim>,
) -> bool {
    let Some(report) = report else {
        return false;
    };
    let backing = match report.backing {
        MachineHostMemoryReclaimBacking::Boot => "boot",
        MachineHostMemoryReclaimBacking::RestoredPrivate => "restored-private",
    };
    let reason = match report.reason {
        MachineHostMemoryReclaimReason::None => "none",
        MachineHostMemoryReclaimReason::TrackedCapture => "tracked-capture",
        MachineHostMemoryReclaimReason::RestoredPrivateMapping => "restored-private-mapping",
    };
    let qualification = match report.qualification {
        MachineHostMemoryReclaimQualification::NotRun => "not-run",
        MachineHostMemoryReclaimQualification::Passed => "passed",
        MachineHostMemoryReclaimQualification::Failed => "failed",
        MachineHostMemoryReclaimQualification::Inconclusive => "inconclusive",
    };
    let changed = status.host_memory_reclaim_requested != report.requested
        || status.host_memory_reclaim_backing.as_deref() != Some(backing)
        || status.host_memory_reclaim_reason.as_deref() != Some(reason)
        || status.host_memory_reclaim_effective != Some(report.effective)
        || status.host_memory_reclaim_qualification.as_deref() != Some(qualification)
        || status.host_memory_reclaim_released_bytes != Some(report.released_bytes)
        || status.host_memory_reclaim_failed_operations != Some(report.failed_operations)
        || status.host_memory_reclaim_mapping_limit_skips != Some(report.mapping_limit_skips)
        || status.host_memory_reclaim_replaced_islands != Some(report.replaced_islands);
    if changed {
        status.host_memory_reclaim_requested = report.requested;
        status.host_memory_reclaim_backing = Some(backing.to_string());
        status.host_memory_reclaim_reason = Some(reason.to_string());
        status.host_memory_reclaim_effective = Some(report.effective);
        status.host_memory_reclaim_qualification = Some(qualification.to_string());
        status.host_memory_reclaim_released_bytes = Some(report.released_bytes);
        status.host_memory_reclaim_failed_operations = Some(report.failed_operations);
        status.host_memory_reclaim_mapping_limit_skips = Some(report.mapping_limit_skips);
        status.host_memory_reclaim_replaced_islands = Some(report.replaced_islands);
    }
    changed
}

/// Renders an error as its distinct causes, outermost first, skipping causes whose text
/// the previous cause already repeats.
fn error_causes(error: &eyre::Report) -> Vec<String> {
    let mut causes: Vec<String> = Vec::new();
    for cause in error.chain() {
        let text = cause.to_string();
        let text = text.trim();
        if text.is_empty() {
            continue;
        }
        if causes
            .last()
            .is_some_and(|previous| previous.contains(text))
        {
            continue;
        }
        causes.push(text.to_string());
    }
    if causes.is_empty() {
        causes.push("unknown failure".to_string());
    }
    causes
}

/// One-line operator summary of a cause chain: what failed, and the root cause.
fn error_summary(causes: &[String]) -> String {
    match (causes.first(), causes.last()) {
        (Some(first), Some(last)) if causes.len() > 1 => format!("{first}: {last}"),
        (Some(first), _) => first.clone(),
        (None, _) => "unknown failure".to_string(),
    }
}

/// Exponential backoff between failed startup attempts: 5s, 10s, 20s, 40s, then 60s.
fn startup_retry_delay(failed_attempts: u32) -> Duration {
    const BASE: Duration = Duration::from_secs(5);
    const MAX: Duration = Duration::from_secs(60);
    let exponent = failed_attempts.saturating_sub(1).min(8);
    BASE.saturating_mul(1 << exponent).min(MAX)
}

pub(crate) fn append_log(paths: &DaemonPaths, message: &str) -> eyre::Result<()> {
    let path = paths.log();
    libvm::HostPaths::ensure_log_dir(paths.home(), "daemon")?;
    if std::fs::metadata(&path)
        .map(|metadata| metadata.len() > 1024 * 1024)
        .unwrap_or(false)
    {
        let _ = std::fs::rename(&path, path.with_extension("log.1"));
    }
    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    writeln!(file, "{} {}", now(), message)?;
    Ok(())
}

pub(crate) fn now() -> String {
    chrono::Utc::now().to_rfc3339()
}

pub(crate) fn process_start_identity() -> eyre::Result<String> {
    silod_spec::process::start_time(std::process::id())?
        .ok_or_else(|| eyre::eyre!("missing own process start time"))
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use silod_spec::status::{MemoryReclaimOutcome, SystemStatus};

    use crate::daemon::supervisor::{
        apply_guest_memory_reclaim, describe_guest_memory_reclaim, error_causes, error_summary,
        initial_host_memory_reclaim_effective, startup_retry_delay, LifetimeLock,
    };

    #[test]
    fn host_reclaim_updates_mapping_counters_without_policy_changes() {
        let mut status = crate::daemon::supervisor::initial_status(std::path::Path::new(
            "/tmp/silo-test-docker.sock",
        ))
        .expect("initial status");
        let mut report = libvm::MachineHostMemoryReclaim {
            backing: libvm::MachineHostMemoryReclaimBacking::RestoredPrivate,
            reason: libvm::MachineHostMemoryReclaimReason::None,
            requested: true,
            qualification: libvm::MachineHostMemoryReclaimQualification::NotRun,
            effective: true,
            released_bytes: 4_194_304,
            released_extents: 2,
            retried_faults: 0,
            skipped_reports: 0,
            failed_operations: 0,
            mapping_limit_skips: 0,
            replaced_islands: 2,
            observed_at: std::time::UNIX_EPOCH,
        };
        assert!(!crate::daemon::supervisor::apply_host_memory_reclaim(
            &mut status,
            None
        ));
        assert!(crate::daemon::supervisor::apply_host_memory_reclaim(
            &mut status,
            Some(&report)
        ));
        assert!(!crate::daemon::supervisor::apply_host_memory_reclaim(
            &mut status,
            Some(&report)
        ));
        report.mapping_limit_skips = 3;
        report.replaced_islands = 7;
        assert!(crate::daemon::supervisor::apply_host_memory_reclaim(
            &mut status,
            Some(&report)
        ));
        assert_eq!(status.host_memory_reclaim_mapping_limit_skips, Some(3));
        assert_eq!(status.host_memory_reclaim_replaced_islands, Some(7));
        let json = serde_json::to_value(&status).expect("status JSON");
        let decoded: SystemStatus = serde_json::from_value(json).expect("decode status JSON");
        assert_eq!(decoded.host_memory_reclaim_mapping_limit_skips, Some(3));
        assert_eq!(decoded.host_memory_reclaim_replaced_islands, Some(7));
    }

    #[test]
    fn manager_detach_preserves_the_vm_generation_without_a_runtime() {
        let temp = tempfile::tempdir().expect("temp");
        let paths = silod_spec::paths::DaemonPaths::new(temp.path().join("home"));
        let desired = crate::daemon::system_config::resolve(
            &silod_spec::arguments::SystemOverrides::default(),
            temp.path(),
            &paths.docker_socket(),
            None,
        )
        .expect("config");
        let mut status =
            crate::daemon::supervisor::initial_status(&paths.docker_socket()).expect("status");
        status.machine_id = Some("existing-vm".into());
        status.run_id = Some("existing-run".into());
        let host = libvm::HostPaths::new(paths.home().to_path_buf(), temp.path().join("config"));
        let publisher = std::sync::Arc::new(
            crate::daemon::status::StatusPublisher::new(
                &host,
                uuid::Uuid::new_v4(),
                "test".into(),
                Some(status.clone()),
            )
            .expect("publisher"),
        );
        let mut supervisor = crate::daemon::supervisor::Supervisor {
            runtime_config: libvm::RuntimeConfig::local(paths.home()),
            paths,
            publisher,
            desired,
            runtime: None,
            status,
            rejected: std::collections::BTreeSet::new(),
            next_update_check: tokio::time::Instant::now(),
        };
        supervisor
            .detach()
            .expect("detach does not require or mutate a VM runtime");
        assert_eq!(supervisor.status.machine_id.as_deref(), Some("existing-vm"));
        assert_eq!(supervisor.status.run_id.as_deref(), Some("existing-run"));
        assert_eq!(
            supervisor.status.phase,
            silod_spec::status::SystemPhase::Stopped
        );
    }

    #[test]
    fn error_causes_list_each_distinct_cause_once() {
        use eyre::WrapErr as _;
        let inner = std::io::Error::other("Not authorized: url https://example/manifests/dev");
        let wrapped: eyre::Result<()> = Err(inner)
            .wrap_err("registry request failed")
            .wrap_err("image operation for example:dev failed");
        assert_eq!(
            error_causes(&wrapped.unwrap_err()),
            vec![
                "image operation for example:dev failed",
                "registry request failed",
                "Not authorized: url https://example/manifests/dev",
            ]
        );
        let duplicated = eyre::eyre!("outer: inner detail").wrap_err("outer: inner detail");
        assert_eq!(error_causes(&duplicated), vec!["outer: inner detail"]);
    }

    #[test]
    fn error_summary_keeps_only_what_failed_and_why() {
        let causes = [
            "could not fetch the system image",
            "image operation failed",
            "denied",
        ]
        .map(str::to_string);
        assert_eq!(
            error_summary(&causes),
            "could not fetch the system image: denied"
        );
        assert_eq!(
            error_summary(&causes[..1]),
            "could not fetch the system image"
        );
        assert_eq!(error_summary(&[]), "unknown failure");
    }

    #[test]
    fn guest_reclaim_report_is_applied_once_per_run() {
        let mut status: SystemStatus = serde_json::from_value(serde_json::json!({
            "phase": "ready",
            "machine_id": null,
            "run_id": null,
            "image_digest": null,
            "docker_socket": "/tmp/silo.sock",
            "updated_at": "2026-09-14T00:00:00Z",
            "last_error": null,
            "live": null, "prospective_live": null,
            "restart_count": 0
        }))
        .expect("status");
        let report = libvm::MachineMemoryReclaimReport {
            finished_at: std::time::UNIX_EPOCH + Duration::from_secs(1_800_000_000),
            mode: "gradual".to_string(),
            outcome: "partial".to_string(),
            requested_bytes: 256 * 1024 * 1024,
            cached_before_bytes: 1024 * 1024 * 1024,
            cached_after_bytes: 960 * 1024 * 1024,
            compacted: true,
            runs: 4,
        };
        assert!(apply_guest_memory_reclaim(&mut status, &report));
        assert_eq!(
            status.memory_reclaim_outcome,
            Some(MemoryReclaimOutcome::Partial)
        );
        assert_eq!(status.memory_reclaim_mode.as_deref(), Some("gradual"));
        assert_eq!(
            status.memory_reclaim_observed_cache_delta_bytes,
            Some(64 * 1024 * 1024)
        );
        assert_eq!(status.memory_reclaim_runs, Some(4));
        assert_eq!(
            status.memory_reclaim_at.as_deref(),
            Some("2027-01-15T08:00:00+00:00")
        );
        // The same run seen again is not a change.
        assert!(!apply_guest_memory_reclaim(&mut status, &report));
        assert_eq!(
            describe_guest_memory_reclaim(&report),
            "guest memory reclaim run 4: mode gradual outcome partial requested 256 MiB, guest cached memory fell by 64 MiB, compacted"
        );
        let unknown = libvm::MachineMemoryReclaimReport {
            outcome: "surprising".to_string(),
            runs: 5,
            ..report
        };
        assert!(apply_guest_memory_reclaim(&mut status, &unknown));
        assert_eq!(status.memory_reclaim_outcome, None);
    }

    #[test]
    fn host_memory_reclaim_auto_does_not_invent_an_effective_backend_state() {
        assert_eq!(initial_host_memory_reclaim_effective(true), None);
        assert_eq!(initial_host_memory_reclaim_effective(false), Some(false));
    }

    #[test]
    fn startup_retries_back_off_and_cap() {
        assert_eq!(startup_retry_delay(1), Duration::from_secs(5));
        assert_eq!(startup_retry_delay(2), Duration::from_secs(10));
        assert_eq!(startup_retry_delay(4), Duration::from_secs(40));
        assert_eq!(startup_retry_delay(5), Duration::from_secs(60));
        assert_eq!(startup_retry_delay(u32::MAX), Duration::from_secs(60));
    }

    #[test]
    fn only_an_observed_different_or_missing_run_needs_reactivation() {
        use crate::daemon::supervisor::observed_run_replaced;
        use libvm::{MachineObservation, MachineRunId};
        let activated: MachineRunId = "b010fb2f-a27c-412c-952f-347bb43d4d89".parse().unwrap();
        let restarted: MachineRunId = "c174c573-9cda-4743-8dc9-e34bc975bd83".parse().unwrap();
        let observed = MachineObservation::Observed;
        assert!(!observed_run_replaced(
            observed,
            Some(&activated),
            &activated
        ));
        // `silo restart`: same machine, new boot, engine never activated.
        assert!(observed_run_replaced(
            observed,
            Some(&restarted),
            &activated
        ));
        // `silo stop` or a crash: nothing runs.
        assert!(observed_run_replaced(observed, None, &activated));
        for unproven in [
            MachineObservation::LastKnown,
            MachineObservation::Unavailable,
        ] {
            assert!(!observed_run_replaced(
                unproven,
                Some(&restarted),
                &activated
            ));
            assert!(!observed_run_replaced(unproven, None, &activated));
        }
    }

    #[test]
    fn lifetime_lock_is_exclusive_and_file_is_stable() {
        let temp = tempfile::tempdir().expect("temp");
        let path = temp.path().join("daemon.lock");
        let first = LifetimeLock::acquire(&path).expect("first");
        assert!(LifetimeLock::acquire(&path).is_err());
        drop(first);
        assert!(path.exists());
        LifetimeLock::acquire(&path).expect("released");
    }

    #[test]
    fn appliance_live_report_must_match_selected_machine_and_run() {
        use vm_spec::live::*;
        let report = LiveMachineReport {
            schema_version: 1,
            scope: LiveScope::Machine,
            machine_id: "12345678-1234-4234-8234-123456789abc".into(),
            run_id: "22345678-1234-4234-8234-123456789abc".into(),
            monitor_id: "32345678-1234-4234-8234-123456789abc".into(),
            backend: LiveBackend::Mock,
            lane: LiveLane::NotApplicable,
            topology_revision: 1,
            live: LiveCapabilityVector::all_unsupported(LiveReasonCode::BackendExcluded),
            same_machine_activation: false,
        };
        assert!(crate::daemon::supervisor::live_report_for_run(
            None,
            &report.machine_id,
            &report.run_id
        )
        .is_err());
        assert!(crate::daemon::supervisor::live_report_for_run(
            Some(report.clone()),
            "other-machine",
            &report.run_id
        )
        .is_err());
        assert!(crate::daemon::supervisor::live_report_for_run(
            Some(report.clone()),
            &report.machine_id,
            "other-run"
        )
        .is_err());
        assert!(crate::daemon::supervisor::live_report_for_run(
            Some(report.clone()),
            "42345678123442348234123456789abc",
            &report.run_id
        )
        .is_err());
        assert_eq!(
            crate::daemon::supervisor::live_report_for_run(
                Some(report.clone()),
                "12345678123442348234123456789abc",
                &report.run_id
            )
            .unwrap(),
            report
        );
        assert_eq!(
            crate::daemon::supervisor::live_report_for_run(
                Some(report.clone()),
                &report.machine_id,
                &report.run_id
            )
            .unwrap(),
            report
        );
    }

    #[tokio::test]
    async fn failed_appliance_discovery_clears_previously_published_prospective_report() {
        let root = tempfile::tempdir().unwrap();
        let paths = silod_spec::paths::DaemonPaths::new(root.path().join("home"));
        let host = libvm::HostPaths::new(paths.home(), root.path().join("config"));
        let query = libvm::LiveCapabilityQuery::open(
            &libvm::RuntimeConfig::local(paths.home())
                .with_supervisor_path(test_utils::mock_vmm_binary())
                .with_virt_backend(libvm::VirtBackendOverride::Vz),
        )
        .unwrap();
        let mut status = crate::daemon::supervisor::initial_status(&paths.docker_socket()).unwrap();
        status.prospective_live = Some(query.host_report().await.unwrap());
        let publisher = crate::daemon::status::StatusPublisher::new(
            &host,
            uuid::Uuid::new_v4(),
            "test".into(),
            Some(status.clone()),
        )
        .unwrap();
        publisher.set_system(status.clone()).unwrap();
        assert!(publisher.wire().unwrap().appliance_live.is_some());
        let desired = crate::daemon::system_config::resolve(
            &silod_spec::arguments::SystemOverrides::default(),
            root.path(),
            &paths.docker_socket(),
            None,
        )
        .unwrap();
        let config = libvm::RuntimeConfig::local(paths.home())
            .with_supervisor_path(root.path().join("missing-monitor"));
        let mut runtime = None;
        assert!(crate::daemon::supervisor::attempt(
            &mut runtime,
            &config,
            &paths,
            &desired,
            &mut status,
            &publisher,
        )
        .await
        .is_err());
        assert!(runtime.is_none());
        assert!(status.prospective_live.is_none());
        let wire = publisher.wire().unwrap();
        assert!(wire.appliance_live.is_none());
        assert!(wire.system.unwrap().prospective_live.is_none());
    }
}
