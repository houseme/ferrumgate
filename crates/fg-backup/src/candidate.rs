//! One short-lived, process-local restore candidate. The original archive is private.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use axum::body::Bytes;
use tokio::time::{Instant, sleep_until};
use tokio_util::sync::{CancellationToken, DropGuard};

use crate::{archive, restore::RestorePreflight, runtime::ManagerError};

/// The observed archive and configuration identities plus redacted file classifications.
#[derive(Clone, Debug, serde::Serialize, schemars::JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct RestoreCandidate {
    pub candidate_id: String,
    pub expires_in_seconds: u64,
    #[serde(flatten)]
    pub preview: RestorePreflight,
}

struct Pending {
    id: String,
    deadline: Instant,
    preview: RestorePreflight,
    archive: Bytes,
    cancel: CancellationToken,
    _cancel_on_drop: DropGuard,
}

impl Pending {
    fn receipt(&self) -> RestoreCandidate {
        let remaining = self.deadline.saturating_duration_since(Instant::now());
        RestoreCandidate {
            candidate_id: self.id.clone(),
            expires_in_seconds: remaining.as_secs() + u64::from(remaining.subsec_nanos() != 0),
            preview: self.preview.clone(),
        }
    }
}

#[derive(Default)]
pub(crate) struct CandidateSlot(Arc<Mutex<Option<Pending>>>);

impl CandidateSlot {
    fn active(&self) -> MutexGuard<'_, Option<Pending>> {
        let mut slot = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if slot.as_ref().is_some_and(|candidate| {
            candidate.deadline <= Instant::now() || candidate.cancel.is_cancelled()
        }) {
            slot.take();
        }
        slot
    }

    pub(crate) fn receipt(&self) -> Option<RestoreCandidate> {
        self.active().as_ref().map(Pending::receipt)
    }

    pub(crate) fn contains(&self, id: &str) -> bool {
        self.active()
            .as_ref()
            .is_some_and(|candidate| candidate.id == id)
    }

    pub(crate) fn retain(
        &self,
        archive: Bytes,
        preview: RestorePreflight,
        deadline: Instant,
        cancel: CancellationToken,
    ) -> Result<RestoreCandidate, ManagerError> {
        let mut slot = self.active();
        if slot.is_some() {
            return Err(ManagerError::Conflict(
                "a restore candidate is already staged".into(),
            ));
        }
        if cancel.is_cancelled() {
            return Err(ManagerError::Conflict("backup runtime is draining".into()));
        }
        let mut id = [0_u8; 16];
        getrandom::fill(&mut id).map_err(|_| {
            ManagerError::Io("could not generate restore candidate identity".into())
        })?;
        let id = archive::encode_hex(&id);
        let pending = Pending {
            id: id.clone(),
            deadline,
            preview,
            archive,
            cancel: cancel.clone(),
            _cancel_on_drop: cancel.clone().drop_guard(),
        };
        let receipt = pending.receipt();
        *slot = Some(pending);
        let slot = Arc::downgrade(&self.0);
        tokio::spawn(async move {
            tokio::select! {
                () = sleep_until(deadline) => {}
                () = cancel.cancelled() => {}
            }
            if let Some(slot) = slot.upgrade() {
                let mut slot = slot.lock().unwrap_or_else(PoisonError::into_inner);
                if slot.as_ref().is_some_and(|pending| pending.id == id) {
                    slot.take();
                }
            }
        });
        Ok(receipt)
    }

    pub(crate) fn archive(&self, id: &str) -> Option<(Bytes, RestorePreflight, CancellationToken)> {
        let slot = self.active();
        let pending = slot.as_ref().filter(|pending| pending.id == id)?;
        Some((
            pending.archive.clone(),
            pending.preview.clone(),
            pending.cancel.clone(),
        ))
    }

    pub(crate) fn discard(&self, id: &str) -> bool {
        let mut slot = self.active();
        if slot.as_ref().is_some_and(|candidate| candidate.id == id) {
            slot.take();
            true
        } else {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test]
    async fn expiration_releases_candidate_without_an_api_access() -> anyhow::Result<()> {
        let slot = CandidateSlot::default();
        let cancel = CancellationToken::new();
        slot.retain(
            Bytes::from_static(b"fixture"),
            RestorePreflight::default(),
            Instant::now() + Duration::from_millis(10),
            cancel.clone(),
        )?;
        tokio::time::timeout(Duration::from_secs(2), cancel.cancelled()).await?;
        assert!(slot.0.lock().unwrap().is_none());
        Ok(())
    }

    #[tokio::test]
    async fn stale_cancellation_does_not_remove_a_new_candidate() -> anyhow::Result<()> {
        let slot = CandidateSlot::default();
        let runtime = CancellationToken::new();
        let stage = || {
            slot.retain(
                Bytes::from_static(b"fixture"),
                RestorePreflight::default(),
                Instant::now() + Duration::from_secs(300),
                runtime.child_token(),
            )
        };
        let old = stage()?;
        let (_, _, old_cancel) = slot.archive(&old.candidate_id).unwrap();
        assert!(slot.discard(&old.candidate_id));
        assert!(old_cancel.is_cancelled());

        let new = stage()?;
        let (_, _, new_cancel) = slot.archive(&new.candidate_id).unwrap();
        tokio::task::yield_now().await;
        assert!(!slot.discard(&old.candidate_id));
        assert_eq!(slot.receipt().unwrap().candidate_id, new.candidate_id);

        runtime.cancel();
        tokio::time::timeout(Duration::from_secs(2), async {
            while slot.0.lock().unwrap().is_some() {
                tokio::task::yield_now().await;
            }
        })
        .await?;
        assert!(new_cancel.is_cancelled());
        Ok(())
    }
}
