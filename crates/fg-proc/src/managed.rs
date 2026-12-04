use std::{
    num::NonZeroU32,
    sync::{Arc, Mutex, Weak},
    time::SystemTime,
};

use fg_core::settings::Settings;
use tokio::sync::watch;

use crate::{LogHandle, Spec, SuperviseError, Supervisor};

/// A single startup-configured process that is stopped while outbound is restricted.
pub struct ManagedProcess {
    spec: Spec,
    logs: LogHandle,
    active: Mutex<Option<Active>>,
}

#[derive(Clone)]
struct Active {
    supervisor: Weak<Supervisor>,
    outbound: watch::Receiver<Arc<Settings>>,
    drain: watch::Receiver<bool>,
}

/// Process metadata safe to publish without child output or launch settings.
#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessStatus {
    pub running: bool,
    pub pid: Option<u32>,
    pub restarts: u32,
    pub failed: bool,
}

/// Why an observed managed generation could not be restarted.
#[derive(Debug, PartialEq, Eq)]
pub enum ObservedRestartError {
    /// Outbound policy or shutdown has paused the supervisor.
    Unavailable,
    /// The supplied PID and start time no longer identify a running child.
    Stale,
    /// The supervisor could not stop or spawn the child.
    Failed,
}

impl ManagedProcess {
    pub fn new(spec: Spec) -> Self {
        Self::with_observer(spec, LogHandle::new(|_, _| {}))
    }

    /// Receives child output for local parsing. Callers must avoid publishing raw lines.
    pub fn with_observer(spec: Spec, logs: LogHandle) -> Self {
        Self {
            spec,
            logs,
            active: Mutex::new(None),
        }
    }

    pub fn status(&self) -> ProcessStatus {
        self.observed_status().0
    }

    /// Returns process metadata and its matching start time from one supervisor snapshot.
    pub fn observed_status(&self) -> (ProcessStatus, Option<SystemTime>) {
        let state = self
            .active
            .lock()
            .expect("managed supervisor")
            .as_ref()
            .and_then(|active| active.supervisor.upgrade())
            .map(|supervisor| supervisor.state())
            .unwrap_or_default();
        (
            ProcessStatus {
                running: state.running,
                pid: state.pid,
                restarts: state.restarts,
                failed: state.failed.is_some(),
            },
            state.since,
        )
    }

    /// Restarts only a running generation that matches the given observation.
    ///
    /// # Errors
    /// Returns an error for a stale observation, a lifecycle pause or a supervisor failure.
    pub async fn restart_observed(
        &self,
        pid: NonZeroU32,
        since: SystemTime,
    ) -> Result<(), ObservedRestartError> {
        let mut active = self
            .active
            .lock()
            .expect("managed supervisor")
            .clone()
            .ok_or(ObservedRestartError::Unavailable)?;
        let supervisor = active
            .supervisor
            .upgrade()
            .ok_or(ObservedRestartError::Unavailable)?;
        tokio::select! {
            biased;
            _ = active.drain.wait_for(|stopping| *stopping) => Err(ObservedRestartError::Unavailable),
            _ = active.outbound.wait_for(|settings| settings.restrict_outbound) => Err(ObservedRestartError::Unavailable),
            result = supervisor.restart_if_current(pid, since) => match result {
                Ok(true) => Ok(()),
                Ok(false) => Err(ObservedRestartError::Stale),
                Err(_) => Err(ObservedRestartError::Failed),
            },
        }
    }

    pub async fn run(
        &self,
        mut outbound: watch::Receiver<Arc<Settings>>,
        mut drain: watch::Receiver<bool>,
    ) -> Result<(), SuperviseError> {
        while drain.has_changed().is_ok()
            && !*drain.borrow_and_update()
            && outbound.has_changed().is_ok()
        {
            let restricted = outbound.borrow_and_update().restrict_outbound;
            if restricted {
                tokio::select! {
                    biased;
                    _ = drain.wait_for(|stopping| *stopping) => break,
                    _ = outbound.changed() => {}
                }
                continue;
            }
            // Child output may contain credentials. Only process state is exposed.
            let supervisor = Supervisor::new(self.spec.clone(), self.logs.clone());
            *self.active.lock().expect("managed supervisor") = Some(Active {
                supervisor: Arc::downgrade(&supervisor),
                outbound: outbound.clone(),
                drain: drain.clone(),
            });
            tokio::select! {
                biased;
                _ = drain.wait_for(|stopping| *stopping) => {}
                _ = outbound.wait_for(|settings| settings.restrict_outbound) => {}
                () = async {
                    let _ = supervisor.start().await;
                    std::future::pending().await
                } => {}
            }
            supervisor.stop().await?;
            *self.active.lock().expect("managed supervisor") = None;
        }
        Ok(())
    }
}
