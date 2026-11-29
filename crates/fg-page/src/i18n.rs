//! Visitor locale negotiation (`Accept-Language`) and localized copy dictionary
//! integrated with `fg-i18n`.

use axum::http::{HeaderMap, header};
use serde::{Deserialize, Serialize};

/// Supported visitor display locales for server-side rendered pages.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Locale {
    #[default]
    #[serde(rename = "en-US", alias = "en")]
    EnUs,
    #[serde(rename = "zh-CN", alias = "zh")]
    ZhCn,
}

impl Locale {
    /// Standard BCP-47 language tag emitted in `<html lang="...">`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EnUs => "en-US",
            Self::ZhCn => "zh-CN",
        }
    }

    /// Corresponding `fg-i18n` catalog tag.
    pub const fn catalog_tag(self) -> &'static str {
        match self {
            Self::EnUs => "en",
            Self::ZhCn => fg_i18n::SOURCE,
        }
    }

    /// Parses an explicit language tag (e.g. `"zh-CN"`, `"zh-HK"`, `"en-US"`).
    pub fn from_tag(tag: &str) -> Self {
        let trimmed = tag.trim();
        if trimmed.is_empty() {
            return Self::EnUs;
        }
        if let Some(normalized) = fg_i18n::lang::normalize(trimmed)
            && matches!(normalized, "zh-CN" | "zh-TW")
        {
            return Self::ZhCn;
        }
        if trimmed
            .split(['-', '_'])
            .next()
            .is_some_and(|lang| lang.eq_ignore_ascii_case("zh"))
        {
            return Self::ZhCn;
        }
        Self::EnUs
    }

    /// Negotiates `zh-CN` vs `en-US` from an HTTP `Accept-Language` header value,
    /// honoring RFC 9110 quality weights (`q=...`) via `fg-i18n`.
    pub fn from_accept_language(accept_language: Option<&str>) -> Self {
        const VISITOR_BUILT: &[&str] = &["zh-CN", "zh-TW", "en"];
        let Some(raw) = accept_language else {
            return Self::EnUs;
        };
        match fg_i18n::lang::from_accept_language(raw, VISITOR_BUILT) {
            Some("zh-CN" | "zh-TW") => Self::ZhCn,
            Some(_) => Self::EnUs,
            None => Self::EnUs,
        }
    }

    /// Negotiates `Locale` directly from request `HeaderMap`.
    pub fn from_headers(headers: &HeaderMap) -> Self {
        let combined: String = headers
            .get_all(header::ACCEPT_LANGUAGE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .collect::<Vec<_>>()
            .join(", ");
        if combined.is_empty() {
            Self::EnUs
        } else {
            Self::from_accept_language(Some(&combined))
        }
    }
}

/// Negotiates the full `fg-i18n` built catalog tag from `HeaderMap`.
pub fn negotiate_catalog_lang(headers: &HeaderMap) -> &'static str {
    let combined: String = headers
        .get_all(header::ACCEPT_LANGUAGE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect::<Vec<_>>()
        .join(", ");
    if combined.is_empty() {
        return fg_i18n::lang::fallback(fg_i18n::BUILT);
    }
    fg_i18n::lang::from_accept_language(&combined, fg_i18n::BUILT)
        .unwrap_or_else(|| fg_i18n::lang::fallback(fg_i18n::BUILT))
}

/// Localized HTTP error status title, description, and actionable visitor hint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StatusCopy {
    pub status: u16,
    pub title: &'static str,
    pub description: &'static str,
    pub hint: &'static str,
}

/// All standard HTTP error status codes with dedicated visitor copy.
pub const SUPPORTED_ERROR_STATUSES: [u16; 12] = [
    400, 401, 403, 404, 405, 408, 413, 429, 500, 502, 503, 504,
];

/// Returns localized title, description, and hint for an HTTP status code.
pub const fn status_copy(locale: Locale, status: u16) -> StatusCopy {
    match (locale, status) {
        (Locale::ZhCn, 400) => StatusCopy {
            status,
            title: "请求无效",
            description: "服务器无法理解该请求的格式或参数。",
            hint: "请检查网址或表单内容后重试。",
        },
        (Locale::EnUs, 400) => StatusCopy {
            status,
            title: "Bad Request",
            description: "The server could not understand the request syntax or parameters.",
            hint: "Check the URL or submitted data and try again.",
        },
        (Locale::ZhCn, 401) => StatusCopy {
            status,
            title: "需要身份验证",
            description: "访问此页面前需要先完成登录认证。",
            hint: "请提供有效凭据或重新登录后再试。",
        },
        (Locale::EnUs, 401) => StatusCopy {
            status,
            title: "Authentication Required",
            description: "You must sign in before accessing this resource.",
            hint: "Sign in with valid credentials and try again.",
        },
        (Locale::ZhCn, 403) => StatusCopy {
            status,
            title: "访问被拒绝",
            description: "当前请求没有权限访问该资源。",
            hint: "如确认应有访问权限，请联系站点管理员核实访问策略。",
        },
        (Locale::EnUs, 403) => StatusCopy {
            status,
            title: "Access Denied",
            description: "You do not have permission to access this resource.",
            hint: "Contact the site administrator if you believe this is an error.",
        },
        (Locale::ZhCn, 404) => StatusCopy {
            status,
            title: "页面未找到",
            description: "所请求的页面不存在、已被移动或地址输入有误。",
            hint: "请核对访问地址，或返回站点首页。",
        },
        (Locale::EnUs, 404) => StatusCopy {
            status,
            title: "Page Not Found",
            description: "The requested resource does not exist or may have been moved.",
            hint: "Verify the URL spelling or return to the home page.",
        },
        (Locale::ZhCn, 405) => StatusCopy {
            status,
            title: "请求方法不被允许",
            description: "目标资源不支持当前使用的 HTTP 请求方法。",
            hint: "请从正常页面链接重新发起访问。",
        },
        (Locale::EnUs, 405) => StatusCopy {
            status,
            title: "Method Not Allowed",
            description: "The HTTP method used is not supported for this resource.",
            hint: "Navigate to the page using a standard link and try again.",
        },
        (Locale::ZhCn, 408) => StatusCopy {
            status,
            title: "请求超时",
            description: "服务器在等待完整请求发送时超时。",
            hint: "请检查网络连接后刷新页面重试。",
        },
        (Locale::EnUs, 408) => StatusCopy {
            status,
            title: "Request Timeout",
            description: "The server timed out waiting for the request to complete.",
            hint: "Check your network connection and reload the page.",
        },
        (Locale::ZhCn, 413) => StatusCopy {
            status,
            title: "请求内容过大",
            description: "上传的数据或请求体超出了站点允许的大小上限。",
            hint: "请减小上传文件体积或分批提交后再试。",
        },
        (Locale::EnUs, 413) => StatusCopy {
            status,
            title: "Payload Too Large",
            description: "The request body or uploaded file exceeds the configured limit.",
            hint: "Reduce the upload size and submit again.",
        },
        (Locale::ZhCn, 429) => StatusCopy {
            status,
            title: "请求过于频繁",
            description: "短时间内发起的请求次数已达到速率限制。",
            hint: "请稍候片刻后再重新访问。",
        },
        (Locale::EnUs, 429) => StatusCopy {
            status,
            title: "Too Many Requests",
            description: "You have sent too many requests in a short period of time.",
            hint: "Wait a moment before retrying your request.",
        },
        (Locale::ZhCn, 500) => StatusCopy {
            status,
            title: "服务器内部错误",
            description: "处理请求时发生了意外错误，暂时无法完成操作。",
            hint: "请稍后刷新重试；若问题持续，请联系站点管理员。",
        },
        (Locale::EnUs, 500) => StatusCopy {
            status,
            title: "Internal Server Error",
            description: "An unexpected condition prevented the server from fulfilling the request.",
            hint: "Reload the page shortly or contact the site administrator if the issue persists.",
        },
        (Locale::ZhCn, 502) => StatusCopy {
            status,
            title: "上游网关错误",
            description: "网关从后端服务收到了无效响应或无法建立连接。",
            hint: "后端服务可能正在重启，请稍后重试。",
        },
        (Locale::EnUs, 502) => StatusCopy {
            status,
            title: "Bad Gateway",
            description: "The gateway received an invalid response from the upstream server.",
            hint: "The upstream service may be restarting; please try again shortly.",
        },
        (Locale::ZhCn, 503) => StatusCopy {
            status,
            title: "服务暂时不可用",
            description: "当前站点正在维护或负载较高，暂时无法处理请求。",
            hint: "请稍等片刻后重新加载页面。",
        },
        (Locale::EnUs, 503) => StatusCopy {
            status,
            title: "Service Unavailable",
            description: "The service is temporarily unavailable due to maintenance or high load.",
            hint: "Wait a moment and reload the page.",
        },
        (Locale::ZhCn, 504) => StatusCopy {
            status,
            title: "上游响应超时",
            description: "网关等待后端服务响应的时间超出了限制。",
            hint: "请求的操作可能耗时较长，请稍后重试。",
        },
        (Locale::EnUs, 504) => StatusCopy {
            status,
            title: "Gateway Timeout",
            description: "The upstream server did not respond in time.",
            hint: "Try reloading the page in a few moments.",
        },
        (Locale::ZhCn, code) if code >= 500 => StatusCopy {
            status: code,
            title: "服务异常",
            description: "处理当前请求时服务端返回了异常状态。",
            hint: "请稍后重新加载页面。",
        },
        (Locale::EnUs, code) if code >= 500 => StatusCopy {
            status: code,
            title: "Server Error",
            description: "The server encountered an error while processing your request.",
            hint: "Please try again in a few moments.",
        },
        (Locale::ZhCn, code) => StatusCopy {
            status: code,
            title: "请求无法完成",
            description: "当前请求未能通过站点检查。",
            hint: "请检查访问地址后再试。",
        },
        (Locale::EnUs, code) => StatusCopy {
            status: code,
            title: "Request Failed",
            description: "The request could not be completed.",
            hint: "Verify the request URL and try again.",
        },
    }
}

/// Built-in English fallback table for Chinese source literals when `fg-i18n`'s
/// embedded catalog does not yet define an override.
const EN_FALLBACK: &[(&str, &str)] = &[
    // Error page labels
    ("重新加载", "Reload"),
    ("返回首页", "Back to Home"),
    ("状态码", "Status"),
    ("请求编号", "Request ID"),
    ("主机", "Host"),
    ("路径", "Path"),
    ("时间", "Timestamp"),
    ("发生了什么？", "What happened?"),
    ("我该怎么办？", "What can I do?"),
    ("浏览器", "Browser"),
    ("网关", "Gateway"),
    ("源站", "Origin"),
    ("正常", "OK"),
    ("异常", "Error"),
    ("受阻", "Blocked"),
    // Login page labels
    ("登录", "Sign In"),
    ("受保护的站点", "Protected Site"),
    ("请登录以继续访问此站点", "Sign in to continue to this site"),
    ("用户名", "Username"),
    ("请输入用户名", "Enter your username"),
    ("密码", "Password"),
    ("请输入密码", "Enter your password"),
    ("记住登录状态", "Keep me signed in"),
    ("继续", "Continue"),
    ("两步验证", "Two-Factor Verification"),
    ("验证码", "Verification Code"),
    (
        "请输入身份验证器中的 6 位动态口令",
        "Enter the 6-digit code from your authenticator app",
    ),
    ("验证并登录", "Verify & Sign In"),
    ("返回密码登录", "Back to password sign-in"),
    ("使用通行密钥登录", "Sign in with Passkey"),
    (
        "正在调用浏览器通行密钥验证…",
        "Waiting for browser Passkey verification…",
    ),
    ("当前浏览器不支持通行密钥", "Passkey is not supported in this browser"),
    ("通行密钥验证已取消或失败", "Passkey verification was cancelled or failed"),
    ("或通过以下方式继续", "Or continue with"),
    // Navigation panel labels
    ("导航面板", "Navigation Panel"),
    ("搜索链接或输入关键词…", "Search links or enter keywords…"),
    ("搜索", "Search"),
    ("本站", "This Panel"),
    ("全部", "All"),
    ("暂无可显示的导航链接", "No navigation links available"),
    ("未找到匹配的链接", "No matching links found"),
    ("内网", "LAN"),
    ("外网", "WAN"),
    ("自动识别", "Auto"),
    ("当前使用内网地址", "Using LAN addresses"),
    ("当前使用外网地址", "Using WAN addresses"),
    ("退出登录", "Sign Out"),
    ("登录后可查看更多链接", "Sign in to view more links"),
    ("预览模式", "Preview Mode"),
    ("预览模式（脚本已禁用）", "Preview Mode (scripts disabled)"),
    ("亮色", "Light"),
    ("暗色", "Dark"),
    ("跟随系统", "System"),
];

/// Translates a Chinese source string into `locale`, consulting `fg-i18n` first
/// and falling back to the built-in visitor page dictionary.
pub fn tr(locale: Locale, zh_key: &str) -> String {
    if locale == Locale::ZhCn {
        return zh_key.to_owned();
    }
    if let Some(found) = fg_i18n::catalog::lookup(locale.catalog_tag(), zh_key) {
        return found.to_owned();
    }
    for &(k, v) in EN_FALLBACK {
        if k == zh_key {
            return v.to_owned();
        }
    }
    fg_i18n::tr(locale.catalog_tag(), zh_key)
}

/// Formats a localized OIDC/OAuth sign-in button label for `provider_name`.
pub fn oidc_continue_label(locale: Locale, provider_name: &str) -> String {
    match locale {
        Locale::ZhCn => fg_i18n::tr_args(
            locale.catalog_tag(),
            "使用 {provider} 继续",
            &[("provider", provider_name.to_owned())],
        ),
        Locale::EnUs => {
            if fg_i18n::catalog::lookup("en", "使用 {provider} 继续").is_some() {
                fg_i18n::tr_args(
                    "en",
                    "使用 {provider} 继续",
                    &[("provider", provider_name.to_owned())],
                )
            } else {
                format!("Continue with {provider_name}")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    #[test]
    fn negotiates_zh_and_en_with_q_weights() {
        assert_eq!(Locale::from_accept_language(None), Locale::EnUs);
        assert_eq!(
            Locale::from_accept_language(Some("zh-CN,zh;q=0.9,en-US;q=0.8")),
            Locale::ZhCn
        );
        assert_eq!(
            Locale::from_accept_language(Some("en-US,en;q=0.9,zh-CN;q=0.5")),
            Locale::EnUs
        );
        assert_eq!(
            Locale::from_accept_language(Some("zh-CN;q=0.4, en;q=0.9")),
            Locale::EnUs
        );
        assert_eq!(
            Locale::from_accept_language(Some("zh-HK, en;q=0.7")),
            Locale::ZhCn
        );

        let mut headers = HeaderMap::new();
        headers.insert(
            header::ACCEPT_LANGUAGE,
            HeaderValue::from_static("zh-CN,en;q=0.5"),
        );
        assert_eq!(Locale::from_headers(&headers), Locale::ZhCn);
        assert_eq!(negotiate_catalog_lang(&headers), "zh-CN");
    }

    #[test]
    fn covers_all_twelve_standard_error_statuses() {
        for code in SUPPORTED_ERROR_STATUSES {
            let zh = status_copy(Locale::ZhCn, code);
            let en = status_copy(Locale::EnUs, code);
            assert_eq!(zh.status, code);
            assert_eq!(en.status, code);
            assert!(!zh.title.is_empty());
            assert!(!en.title.is_empty());
            assert_ne!(zh.title, en.title);
            assert!(!zh.hint.is_empty());
            assert!(!en.hint.is_empty());
        }
    }
}
