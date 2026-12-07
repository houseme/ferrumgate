use leptos::prelude::*;
use serde::{Deserialize, Serialize};
use wasm_bindgen_futures::spawn_local;

use crate::{
    api::{self, Error},
    confirm_view::is_direct_origin,
};

use super::{
    CERTIFICATES_PATH, CERTIFICATES_UNAVAILABLE, CertList, Certificate, LocalDeployment,
    LocalTargetResult, ReadState, Source, deployment_target_list, key_is_unambiguous,
    read_snapshot, status, valid_deployment_counts, valid_fingerprint,
};

#[derive(Clone, PartialEq, Eq)]
struct Selection {
    key: String,
    label: String,
    fingerprint: String,
    checked_at: i64,
    targets: usize,
}

impl Selection {
    fn new(certificates: &[Certificate], index: usize) -> Option<Self> {
        let cert = certificates.get(index)?;
        if !key_is_unambiguous(certificates, &cert.key) {
            return None;
        }
        let (fingerprint, checked_at, targets, _) = checked_identity(cert)?;
        Some(Self {
            key: cert.key.clone(),
            label: cert.label().to_owned(),
            fingerprint: fingerprint.to_owned(),
            checked_at,
            targets,
        })
    }

    fn current<'a>(
        &self,
        certificates: &'a [Certificate],
    ) -> Option<(&'a Certificate, i64, usize)> {
        if !key_is_unambiguous(certificates, &self.key) {
            return None;
        }
        let cert = certificates.iter().find(|cert| cert.key == self.key)?;
        let (fingerprint, checked_at, targets, verified) = checked_identity(cert)?;
        (fingerprint == self.fingerprint && targets == self.targets)
            .then_some((cert, checked_at, verified))
    }

    fn readback(&self, certificates: &[Certificate]) -> Readback {
        match self.current(certificates) {
            Some((cert, checked_at, verified)) if checked_at > self.checked_at => Readback::Newer {
                verified,
                target_results: cert
                    .local_deployment
                    .as_ref()
                    .and_then(LocalDeployment::target_results),
            },
            Some(_) => Readback::Waiting,
            None => Readback::Changed,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Readback {
    Newer {
        verified: usize,
        target_results: Option<Vec<LocalTargetResult>>,
    },
    Waiting,
    Changed,
}

fn checked_identity(cert: &Certificate) -> Option<(&str, i64, usize, usize)> {
    if !cert.enable || cert.source != Source::Acme {
        return None;
    }
    let LocalDeployment::Checked {
        targets,
        verified,
        checked_at_unix: Some(checked_at),
        fingerprint: Some(fingerprint),
        ..
    } = cert.local_deployment.as_ref()?
    else {
        return None;
    };
    (valid_deployment_counts(*targets, *verified)
        && *checked_at >= 0
        && valid_fingerprint(fingerprint))
    .then_some((fingerprint.as_str(), *checked_at, *targets, *verified))
}

#[derive(Serialize)]
struct Request<'a> {
    fingerprint: &'a str,
}

#[derive(Deserialize)]
struct Receipt {
    queued: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Review,
    Sending,
    Queued,
    Notice(&'static str),
}

impl Phase {
    fn from_response(response: Result<Receipt, Error>) -> Self {
        match response {
            Ok(Receipt { queued: true }) => Self::Queued,
            Err(Error::Http(401 | 403)) => {
                Self::Notice("本机部署复核要求直连回环管理地址并使用管理员会话。")
            }
            Err(Error::Http(409 | 412)) => {
                Self::Notice("证书或本机部署状态已变化。请重新读取并确认。")
            }
            Err(Error::Http(404)) => Self::Notice("证书条目或本机部署复核接口不可用。"),
            Err(Error::Http(400 | 429 | 503)) => {
                Self::Notice("本机部署复核请求未受理。请重新读取后再确认。")
            }
            _ => Self::Notice("无法确认请求是否受理。请先读取本机部署状态。"),
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct Editor {
    selected: RwSignal<Option<Selection>>,
    phase: RwSignal<Phase>,
    certificates: RwSignal<Option<CertList>>,
    read: RwSignal<ReadState>,
}

impl Editor {
    pub(super) fn direct(
        administrator: bool,
        certificates: RwSignal<Option<CertList>>,
        read: RwSignal<ReadState>,
    ) -> Option<Self> {
        (administrator
            && web_sys::window()
                .and_then(|window| window.location().origin().ok())
                .is_some_and(|origin| is_direct_origin(&origin)))
        .then(|| Self {
            selected: RwSignal::new(None),
            phase: RwSignal::new(Phase::Review),
            certificates,
            read,
        })
    }

    pub(super) fn busy(self) -> bool {
        self.phase.get() == Phase::Sending
    }

    pub(super) fn dismiss(self) {
        if self.phase.get_untracked() != Phase::Sending {
            self.selected.set(None);
        }
    }

    pub(super) fn retain_visible(self, visible: impl FnOnce(&str) -> bool) {
        if !self.busy()
            && self.selected.with(|selection| {
                selection
                    .as_ref()
                    .is_some_and(|selection| !visible(&selection.key))
            })
        {
            self.dismiss();
        }
    }

    pub(super) fn button(
        self,
        certificates: &[Certificate],
        index: usize,
    ) -> Option<impl IntoView> {
        let selection = StoredValue::new(Selection::new(certificates, index)?);
        let label = selection.with_value(|current| format!("复核本机部署 · {}", current.label));
        Some(view! {
            <button type="button" class="quiet" aria-label=label
                disabled=move || self.busy() || self.read.get() != ReadState::Ready
                    || self.selected.with(|current| current.as_ref().is_some_and(|current|
                        selection.with_value(|candidate| current.key == candidate.key)))
                on:click=move |_| {
                    if self.phase.get_untracked() == Phase::Sending || self.read.get_untracked() != ReadState::Ready {
                        return;
                    }
                    let selection = selection.get_value();
                    if self.observes(&selection) {
                        batch(|| {
                            self.phase.set(Phase::Review);
                            self.selected.set(Some(selection));
                        });
                    }
                }>"复核本机部署"</button>
        })
    }

    fn observes(self, selection: &Selection) -> bool {
        self.certificates.with_untracked(|snapshot| {
            snapshot
                .as_ref()
                .is_some_and(|list| selection.current(&list.certs).is_some())
        })
    }

    fn submit(self) {
        if self.phase.get_untracked() != Phase::Review
            || self.read.get_untracked() != ReadState::Ready
        {
            return;
        }
        let Some(selection) = self.selected.get_untracked() else {
            return;
        };
        if !self.observes(&selection) {
            self.phase.set(Phase::Notice(
                "证书或本机部署状态已变化。请重新读取并确认。",
            ));
            return;
        }
        self.phase.set(Phase::Sending);
        spawn_local(async move {
            let response = api::post_accepted(
                &format!("{CERTIFICATES_PATH}/{}/deploy-local", selection.key),
                &Request {
                    fingerprint: &selection.fingerprint,
                },
            )
            .await;
            // Leaving the certificate page disposes these signals. An accepted
            // request belongs to the server even when the view is gone.
            if self.phase.try_get_untracked() == Some(Phase::Sending) {
                batch(|| {
                    self.phase.set(Phase::from_response(response));
                    self.refresh();
                });
            }
        });
    }

    fn refresh(self) {
        read_snapshot(
            self.certificates,
            self.read,
            CERTIFICATES_PATH,
            CERTIFICATES_UNAVAILABLE,
        );
    }

    pub(super) fn panel(self) -> impl IntoView {
        move || {
            self.selected.with(|target| target.as_ref().map(|target| {
            let name = target.label.clone();
            let fingerprint = target.fingerprint.clone();
            view! {
                <section class="module-panel configuration-panel" aria-labelledby="cert-deployment-heading">
                    <div class="overview-heading">
                        <h2 id="cert-deployment-heading">"本机部署复核 · "{name}</h2>
                        <button type="button" class="quiet" disabled=move || self.busy()
                            on:click=move |_| self.dismiss()>"关闭"</button>
                    </div>
                    <p>"证书 SHA-256 指纹 "<code>{fingerprint}</code></p>
                    {move || match self.phase.get() {
                        Phase::Review => view! {
                            <p>"确认复核此证书的本机部署目标。"</p>
                            <button type="button" disabled=move || self.read.get() != ReadState::Ready
                                on:click=move |_| self.submit()>"确认提交复核"</button>
                        }.into_any(),
                        Phase::Sending => status("正在提交本机部署复核请求…").into_any(),
                        Phase::Queued => {
                            let update = self.selected.with(|target| {
                                let target = target.as_ref()?;
                                if self.read.get() != ReadState::Ready {
                                    return None;
                                }
                                self.certificates.with(|snapshot| {
                                    let list = snapshot.as_ref()?;
                                    Some(match target.readback(&list.certs) {
                                        Readback::Newer { verified, target_results } => view! {
                                            <p role="status">{format!("较新的核对结果为 {verified}/{} 项通过。", target.targets)}</p>
                                            {target_results.map(deployment_target_list)}
                                        }.into_any(),
                                        Readback::Waiting => status("尚未读到更新的核对结果。").into_any(),
                                        Readback::Changed => status("当前证书或部署状态已变化。请核对最新条目。").into_any(),
                                    })
                                })
                            });
                            view! {
                                {status("复核请求已受理。")}
                                {update}
                            }.into_any()
                        }
                        Phase::Notice(message) => status(message).into_any(),
                    }}
                    {move || matches!(self.phase.get(), Phase::Queued | Phase::Notice(_)).then(|| view! {
                        <button type="button" class="quiet" disabled=move || self.read.get() == ReadState::Pending
                            on:click=move |_| self.refresh()>"读取最新部署状态"</button>
                    })}
                </section>
            }
        }))
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    fn certificate(deployment: Value) -> Certificate {
        serde_json::from_value(json!({
            "key": "issuer", "remark": "Fixture", "source": "acme", "enable": true,
            "domains": [], "notAfter": "", "needsRenewal": false, "localDeployment": deployment,
        }))
        .unwrap()
    }

    fn checked(fingerprint: &str, timestamp: i64, verified: usize) -> Certificate {
        certificate(json!({
            "state": "checked", "targets": 2, "verified": verified,
            "checkedAtUnix": timestamp, "fingerprint": fingerprint,
        }))
    }

    #[test]
    fn only_unambiguous_enabled_current_acme_deployments_are_eligible() {
        let fingerprint = "ab".repeat(32);
        assert!(Selection::new(&[checked(&fingerprint, 42, 0)], 0).is_some());
        for cert in [
            checked(&fingerprint.to_uppercase(), 42, 0),
            checked(&fingerprint, -1, 0),
            checked(&fingerprint, 42, 3),
            certificate(json!({"state":"checked","targets":1,"verified":1})),
            certificate(json!({"state":"pending","targets":1})),
        ] {
            assert!(Selection::new(&[cert], 0).is_none());
        }
        let mut disabled = checked(&fingerprint, 42, 0);
        disabled.enable = false;
        assert!(Selection::new(&[disabled], 0).is_none());
        let mut uploaded = checked(&fingerprint, 42, 0);
        uploaded.source = Source::Upload;
        assert!(Selection::new(&[uploaded], 0).is_none());
        let mut duplicate = checked(&fingerprint, 42, 0);
        duplicate.key = " issuer ".into();
        assert!(Selection::new(&[checked(&fingerprint, 42, 0), duplicate], 0).is_none());
        let mut unsafe_key = checked(&fingerprint, 42, 0);
        unsafe_key.key = "issuer/other".into();
        assert!(Selection::new(&[unsafe_key], 0).is_none());
    }

    #[test]
    fn fresh_readback_requires_a_newer_check_for_the_same_fingerprint_and_targets() {
        let fingerprint = "ab".repeat(32);
        let selection = Selection::new(&[checked(&fingerprint, 42, 1)], 0).unwrap();
        assert_eq!(selection.fingerprint, fingerprint);
        assert_eq!(
            selection.readback(&[checked(&fingerprint, 43, 2)]),
            Readback::Newer {
                verified: 2,
                target_results: None
            }
        );
        for time in [41, 42] {
            assert_eq!(
                selection.readback(&[checked(&fingerprint, time, 2)]),
                Readback::Waiting
            );
        }
        assert_eq!(
            selection.readback(&[checked(&"cd".repeat(32), 43, 2)]),
            Readback::Changed
        );
        assert_eq!(selection.readback(&[]), Readback::Changed);
        let changed_targets = certificate(json!({
            "state": "checked", "targets": 3, "verified": 2,
            "checkedAtUnix": 43, "fingerprint": fingerprint,
        }));
        assert_eq!(selection.readback(&[changed_targets]), Readback::Changed);
    }

    #[test]
    fn readback_reports_target_results_only_for_a_new_matching_observation() {
        let fingerprint = "ab".repeat(32);
        let first = checked(&fingerprint, 42, 1);
        let selection = Selection::new(&[first], 0).unwrap();
        let observation = |fingerprint: &str, time| {
            certificate(json!({
                "state": "checked", "targets": 2, "verified": 1,
                "checkedAtUnix": time, "fingerprint": fingerprint,
                "targetResults": ["unavailable", "verified"],
            }))
        };
        assert_eq!(
            selection.readback(&[observation(&fingerprint, 43)]),
            Readback::Newer {
                verified: 1,
                target_results: Some(vec![
                    LocalTargetResult::Unavailable,
                    LocalTargetResult::Verified
                ]),
            }
        );
        assert_eq!(
            selection.readback(&[observation(&fingerprint, 42)]),
            Readback::Waiting
        );
        assert_eq!(
            selection.readback(&[observation(&"cd".repeat(32), 43)]),
            Readback::Changed
        );
    }

    #[test]
    fn only_a_positive_queue_receipt_is_accepted() {
        assert_eq!(
            Phase::from_response(Ok(Receipt { queued: true })),
            Phase::Queued
        );
        for result in [
            Ok(Receipt { queued: false }),
            Err(Error::Http(409)),
            Err(Error::Http(412)),
            Err(Error::BadResponse),
            Err(Error::Connection),
        ] {
            assert!(matches!(Phase::from_response(result), Phase::Notice(_)));
        }
    }
}
