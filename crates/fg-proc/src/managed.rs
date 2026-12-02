use std::sync::{Arc, Mutex, Weak};

use fg_core::settings::Settings;
use tokio::sync::watch;

use crate::{LogHandle, Spec, SuperviseError, Supervisor};

/// A single startup-configured process that is stopped while outbound is restricted.
pub struct ManagedProcess {
    spec: Spec,
    logs: LogHandle,
    active: Mutex<Weak<Supervisor>>,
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

impl ManagedProcess {
    pub fn new(spec: Spec) -> Self {
        Self::with_observer(spec, LogHandle::new(|_, _| {}))
    }

    /// Receives child output for local parsing. Callers must avoid publishing raw lines.
    pub fn with_observer(spec: Spec, logs: LogHandle) -> Self {
        Self {
            spec,
            logs,
            active: Mutex::new(Weak::new()),
        }
    }

    pub fn status(&self) -> ProcessStatus {
        let state = self
            .active
            .lock()
            .expect("managed supervisor")
            .upgrade()
            .map(|supervisor| supervisor.state())
            .unwrap_or_default();
        ProcessStatus {
            running: state.running,
            pid: state.pid,
            restarts: state.restarts,
            failed: state.failed.is_some(),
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
            *self.active.lock().expect("managed supervisor") = Arc::downgrade(&supervisor);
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
        }
        Ok(())
    }
}
