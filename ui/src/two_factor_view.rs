use leptos::{html, prelude::*};
use serde::{Deserialize, Serialize};
use wasm_bindgen_futures::spawn_local;

use crate::{
    api::{self, Error},
    take_secret,
};

const MAX_PASSWORD_BYTES: usize = 72;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TotpStatus {
    enabled: bool,
}

#[derive(Deserialize)]
struct Pairing {
    secret: String,
}

#[derive(Serialize)]
struct EnableRequest<'a> {
    password: &'a str,
    code: &'a str,
}

#[derive(Deserialize)]
struct Enabled {
    ok: bool,
}

enum Enrollment {
    Idle,
    Preparing,
    Pairing(String),
    Enabling,
    Complete,
}

impl Enrollment {
    fn is_idle(&self) -> bool {
        matches!(self, Self::Idle)
    }

    fn is_busy(&self) -> bool {
        matches!(self, Self::Preparing | Self::Enabling)
    }
}

#[component]
pub fn TwoFactorView(on_enrolled: Callback<()>) -> impl IntoView {
    let status = Action::new_local(|_: &()| api::get::<TotpStatus>("api/account/totp"));
    let enrollment = RwSignal::new(Enrollment::Idle);
    let notice = RwSignal::new(None);
    let clear_status = Callback::new(move |()| status.clear());
    let begin_setup = move |_| {
        if enrollment.try_with_untracked(Enrollment::is_idle) != Some(true)
            || status.pending().get_untracked()
            || !status
                .value()
                .with_untracked(|value| matches!(value, Some(Ok(TotpStatus { enabled: false }))))
        {
            return;
        }
        notice.set(None);
        enrollment.set(Enrollment::Preparing);
        spawn_local(async move {
            let result = api::post_without_body::<Pairing>("api/account/totp/setup").await;
            let failure = match result {
                Ok(pairing) if valid_setup_secret(&pairing.secret) => {
                    let _ = enrollment.try_set(Enrollment::Pairing(pairing.secret));
                    return;
                }
                Ok(_) => "管理服务未返回可用的配对密钥。",
                Err(Error::Http(401)) => {
                    let _ = clear_status.try_run(());
                    "会话已失效，请重新登录。"
                }
                Err(error) => read_notice(&error),
            };
            let _ = enrollment.try_set(Enrollment::Idle);
            let _ = notice.try_set(Some(failure));
        });
    };

    view! {
        <section id="two-factor-panel" class="module-panel configuration-panel"
            aria-labelledby="two-factor-heading"
            aria-busy=move || (status.pending().get() || enrollment.with(Enrollment::is_busy)).to_string()>
            <div class="overview-heading">
                <h2 id="two-factor-heading">"两步验证（TOTP）"</h2>
                <button type="button" class="quiet"
                    disabled=move || status.pending().get() || !enrollment.with(Enrollment::is_idle)
                    on:click=move |_| {
                        if enrollment.try_with_untracked(Enrollment::is_idle) == Some(true)
                            && !status.pending().get_untracked()
                        {
                            notice.set(None);
                            status.dispatch(());
                        }
                    }>{move || if status.value().with(Option::is_some) {
                        "刷新两步验证状态"
                    } else {
                        "读取两步验证状态"
                    }}</button>
            </div>
            {move || notice.get().map(|notice| view! { <p class="list-empty" role="status">{notice}</p> })}
            {move || {
                if status.pending().get() {
                    return view! {
                        <p class="list-empty" role="status">"正在读取两步验证状态…"</p>
                    }.into_any();
                }
                enrollment.with(|current| match current {
                    Enrollment::Idle => status.value().with(|value| match value.as_ref() {
                        None => ().into_any(),
                        Some(Ok(status)) => {
                            let enabled = status.enabled;
                            view! {
                                <p class="list-empty" role="status">
                                    <span class="module-status" class:enabled=enabled>
                                        {if enabled { "已启用" } else { "未启用" }}
                                    </span>
                                </p>
                                {(!enabled).then(|| view! {
                                    <button type="button" class="quiet" on:click=begin_setup>"设置两步验证"</button>
                                })}
                            }.into_any()
                        }
                        Some(Err(error)) => view! {
                            <p class="list-empty" role="status">{read_notice(error)}</p>
                        }.into_any(),
                    }),
                    Enrollment::Preparing => view! {
                        <p class="list-empty" role="status">"正在准备两步验证配对…"</p>
                    }.into_any(),
                    Enrollment::Pairing(secret) => pairing_form(secret, enrollment, notice, clear_status, on_enrolled).into_any(),
                    Enrollment::Enabling => view! {
                        <p class="list-empty" role="status">"正在启用两步验证…"</p>
                    }.into_any(),
                    Enrollment::Complete => view! {
                        <p class="list-empty" role="status">"两步验证已启用。现有会话已失效，请重新登录。"</p>
                    }.into_any(),
                })
            }}
        </section>
    }
}

fn pairing_form(
    secret: &str,
    enrollment: RwSignal<Enrollment>,
    notice: RwSignal<Option<&'static str>>,
    clear_status: Callback<()>,
    on_enrolled: Callback<()>,
) -> impl IntoView + use<> {
    let secret = secret.to_owned();
    let password = NodeRef::<html::Input>::new();
    let code = NodeRef::<html::Input>::new();
    let awaiting_code = move || {
        enrollment.try_with_untracked(|state| matches!(state, Enrollment::Pairing(_))) == Some(true)
    };
    let submit = move |event: leptos::ev::SubmitEvent| {
        event.prevent_default();
        if !awaiting_code() {
            return;
        }
        let current_password = take_secret(password).unwrap_or_default();
        let verification_code = take_secret(code).unwrap_or_default();
        if current_password.is_empty()
            || current_password.len() > MAX_PASSWORD_BYTES
            || !valid_code(&verification_code)
        {
            enrollment.set(Enrollment::Idle);
            notice.set(Some("请重新开始设置，并输入当前管理员密码和六位验证码。"));
            return;
        }
        notice.set(None);
        enrollment.set(Enrollment::Enabling);
        spawn_local(async move {
            let result = api::post::<Enabled>(
                "api/account/totp/enable",
                &EnableRequest {
                    password: &current_password,
                    code: &verification_code,
                },
            )
            .await;
            drop(current_password);
            drop(verification_code);
            let failure = match result {
                Ok(Enabled { ok: true }) => {
                    let _ = enrollment.try_set(Enrollment::Complete);
                    let _ = on_enrolled.try_run(());
                    return;
                }
                Err(Error::Http(400)) => "密码、验证码或配对状态无效，请重新开始设置。",
                Err(Error::Http(401)) => {
                    let _ = clear_status.try_run(());
                    "会话已失效，请重新登录。"
                }
                Err(Error::Http(403)) => {
                    let _ = clear_status.try_run(());
                    "当前会话无权启用两步验证。"
                }
                _ => {
                    let _ = clear_status.try_run(());
                    "无法确认启用结果，请核对两步验证状态或重新登录。"
                }
            };
            let _ = enrollment.try_set(Enrollment::Idle);
            let _ = notice.try_set(Some(failure));
        });
    };

    view! {
        <section id="totp-enrollment" class="configuration-panel" aria-labelledby="totp-enrollment-heading">
            <h3 id="totp-enrollment-heading">"设置身份验证器"</h3>
            <p class="help">"在身份验证器中手动添加 FerrumGate 的时间型验证码，输入下方密钥。"
                "使用 SHA-1、六位数字和 30 秒周期，配对密钥有效期为 5 分钟。"</p>
            <dl class="metrics">
                <div><dt>"配对密钥"</dt><dd><code id="totp-setup-secret">{secret}</code></dd></div>
            </dl>
            <p class="help">"启用后，现有会话会失效。请使用密码和新的验证码重新登录。"</p>
            <form method="post" autocomplete="off" on:submit=submit>
                <label for="totp-enrollment-password">"当前管理员密码"</label>
                <input id="totp-enrollment-password" type="password" maxlength="72"
                    autocomplete="off" node_ref=password required/>
                <label for="totp-enrollment-code">"六位验证码"</label>
                <input id="totp-enrollment-code" type="text" inputmode="numeric" pattern="[0-9]{6}"
                    minlength="6" maxlength="6" autocomplete="off" node_ref=code required/>
                <div class="overview-heading">
                    <button type="button" class="quiet" on:click=move |_| {
                        if awaiting_code() {
                            drop(take_secret(password));
                            drop(take_secret(code));
                            enrollment.set(Enrollment::Idle);
                        }
                    }>"取消设置"</button>
                    <button type="submit">"启用两步验证"</button>
                </div>
            </form>
        </section>
    }
}

fn valid_setup_secret(secret: &str) -> bool {
    secret.len() == 32
        && secret
            .bytes()
            .all(|byte| matches!(byte, b'A'..=b'Z' | b'2'..=b'7'))
}

fn valid_code(code: &str) -> bool {
    code.len() == 6 && code.bytes().all(|byte| byte.is_ascii_digit())
}

fn read_notice(error: &Error) -> &'static str {
    match error {
        Error::Http(401) => "会话已失效，请重新登录。",
        Error::Http(403) => "两步验证设置需要管理员会话。",
        Error::Http(404) => "此实例未提供两步验证接口。",
        _ => error.notice(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enrollment_projects_the_manual_key_and_sends_exact_credentials() {
        let pairing: Pairing = serde_json::from_value(serde_json::json!({
            "secret":"A".repeat(32),
            "url":"otpauth://totp/ignored"
        }))
        .unwrap();
        assert!(valid_setup_secret(&pairing.secret));
        assert!(!valid_setup_secret(&"A".repeat(31)));
        assert!(!valid_setup_secret(&"1".repeat(32)));
        assert!(valid_code("012345"));
        assert!(!valid_code("12345"));
        assert!(!valid_code("１２３４５６"));
        assert_eq!(
            serde_json::to_value(EnableRequest {
                password: "fixture",
                code: "012345"
            })
            .unwrap(),
            serde_json::json!({"password":"fixture","code":"012345"})
        );
    }
}
