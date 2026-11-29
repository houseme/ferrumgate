//! Built-in representative OWASP Core Rule Set (CRS) v4 catalog (WP-55 §4).
//!
//! Exposes real SecLang rule files parseable by [`fg_waf_engine`] and serves
//! `/api/waf/crs` (catalog listing) and `/api/waf/crs/{file}` (source viewer).

use serde::Serialize;

/// Fixed OWASP CRS version tracked by FerrumGate (WP-55 §3.4).
pub const CRS_VERSION: &str = "4.25.0";

/// One built-in OWASP CRS rule file.
#[derive(Clone, Copy, Debug)]
pub struct CrsFile {
    pub name: &'static str,
    pub description: &'static str,
    pub category: &'static str,
    pub content: &'static str,
}

/// Summary metadata returned by `GET /api/waf/crs`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CrsFileMeta {
    pub name: String,
    pub description: String,
    pub category: String,
    pub size: usize,
}

/// Built-in representative OWASP CRS v4 rule files in evaluation order.
pub const CRS_FILES: &[CrsFile] = &[
    CrsFile {
        name: "REQUEST-901-INITIALIZATION.conf",
        description: "Initializes OWASP CRS default actions and anomaly scoring variables.",
        category: "initialization",
        content: r#"# OWASP CRS v4.25.0 — REQUEST-901-INITIALIZATION
SecComponentSignature "OWASP_CRS/4.25.0"
SecDefaultAction "phase:1,log,auditlog,pass"
SecDefaultAction "phase:2,log,auditlog,pass"
"#,
    },
    CrsFile {
        name: "REQUEST-911-METHOD-ENFORCEMENT.conf",
        description: "Enforces allowed HTTP request methods (respects WebDAV mode).",
        category: "method-enforcement",
        content: r#"# OWASP CRS v4.25.0 — REQUEST-911-METHOD-ENFORCEMENT
SecRule REQUEST_METHOD "!@within %{tx.allowed_methods}" \
    "id:911100,phase:1,block,t:none,msg:'Method is not allowed by policy',logdata:'%{MATCHED_VAR}',tag:'application-multi',tag:'attack-generic',tag:'paranoia-level/1',severity:'CRITICAL',setvar:'tx.inbound_anomaly_score_pl1=+%{tx.critical_anomaly_score}',setvar:'tx.inbound_anomaly_score=+%{tx.critical_anomaly_score}'"
"#,
    },
    CrsFile {
        name: "REQUEST-920-PROTOCOL-ENFORCEMENT.conf",
        description: "HTTP protocol enforcement (Expect: 100-continue allowed; WebDAV headers and upload Content-Type gated by WebDAV mode).",
        category: "protocol-enforcement",
        content: r#"# OWASP CRS v4.25.0 — REQUEST-920-PROTOCOL-ENFORCEMENT
# Always allow Expect: 100-continue; only flag unexpected Expect header values.
SecRule REQUEST_HEADERS:Expect "!@rx (?i)^100-continue$" \
    "id:920280,phase:1,block,t:none,msg:'Unexpected Expect header value',logdata:'%{MATCHED_VAR}',tag:'attack-protocol',tag:'paranoia-level/1',severity:'CRITICAL',setvar:'tx.inbound_anomaly_score_pl1=+%{tx.critical_anomaly_score}',setvar:'tx.inbound_anomaly_score=+%{tx.critical_anomaly_score}'"

# Reject NUL bytes in URI and arguments.
SecRule REQUEST_URI|ARGS "@validateByteRange 1-255" \
    "id:920270,phase:2,block,t:none,msg:'Invalid character in request (null byte)',tag:'attack-protocol',tag:'paranoia-level/1',severity:'CRITICAL',setvar:'tx.inbound_anomaly_score_pl1=+%{tx.critical_anomaly_score}',setvar:'tx.inbound_anomaly_score=+%{tx.critical_anomaly_score}'"

# Restrict non-standard upload Content-Type when WebDAV mode is off.
SecRule TX:webdav_mode "@eq 0" \
    "id:920420,phase:1,block,t:none,msg:'Request content type is not allowed by policy',tag:'attack-protocol',tag:'paranoia-level/1',severity:'CRITICAL',chain"
    SecRule REQUEST_HEADERS:Content-Type "!@rx (?i)^(application/(x-www-form-urlencoded|xml|soap\+xml|json|cloudevents(-batch)?\+json)|multipart/(form-data|related)|text/(xml|plain))(\s*;.*)?$" \
        "t:none,setvar:'tx.inbound_anomaly_score_pl1=+%{tx.critical_anomaly_score}',setvar:'tx.inbound_anomaly_score=+%{tx.critical_anomaly_score}'"

# Restrict Lock-Token, If, and Content-Range headers when WebDAV mode is off.
SecRule TX:webdav_mode "@eq 0" \
    "id:920450,phase:1,block,t:none,msg:'HTTP header is restricted by policy',tag:'attack-protocol',tag:'paranoia-level/1',severity:'CRITICAL',chain"
    SecRule REQUEST_HEADERS_NAMES "@rx (?i)^(lock-token|if|content-range)$" \
        "t:none,setvar:'tx.inbound_anomaly_score_pl1=+%{tx.critical_anomaly_score}',setvar:'tx.inbound_anomaly_score=+%{tx.critical_anomaly_score}'"
"#,
    },
    CrsFile {
        name: "REQUEST-930-APPLICATION-ATTACK-LFI.conf",
        description: "Detects Path Traversal and Local File Inclusion (LFI) payloads.",
        category: "lfi",
        content: r#"# OWASP CRS v4.25.0 — REQUEST-930-APPLICATION-ATTACK-LFI
SecRule REQUEST_URI_RAW|ARGS|REQUEST_HEADERS "@rx (?i)(?:\.\./|\.\.\\|%2e%2e%2f|%2e%2e/|%2e%2e\\)" \
    "id:930100,phase:2,block,t:none,t:urlDecodeUni,msg:'Path Traversal Attack (/../)',logdata:'%{MATCHED_VAR}',tag:'attack-lfi',tag:'paranoia-level/1',severity:'CRITICAL',setvar:'tx.inbound_anomaly_score_pl1=+%{tx.critical_anomaly_score}',setvar:'tx.inbound_anomaly_score=+%{tx.critical_anomaly_score}'"

SecRule REQUEST_URI|ARGS|REQUEST_BODY "@pm /etc/passwd /etc/shadow /proc/self/environ boot.ini win.ini" \
    "id:930120,phase:2,block,t:none,t:urlDecodeUni,t:normalizePath,t:lowercase,msg:'OS File Access Attempt',logdata:'%{MATCHED_VAR}',tag:'attack-lfi',tag:'paranoia-level/1',severity:'CRITICAL',setvar:'tx.inbound_anomaly_score_pl1=+%{tx.critical_anomaly_score}',setvar:'tx.inbound_anomaly_score=+%{tx.critical_anomaly_score}'"
"#,
    },
    CrsFile {
        name: "REQUEST-932-APPLICATION-ATTACK-RCE.conf",
        description: "Detects OS Command Injection and Remote Code Execution (RCE) payloads.",
        category: "rce",
        content: r#"# OWASP CRS v4.25.0 — REQUEST-932-APPLICATION-ATTACK-RCE
SecRule ARGS|REQUEST_BODY|QUERY_STRING "@rx (?i)(?:;|\||&&|\$\(|\x60)\s*(?:cat|ls|id|whoami|uname|sh|bash|nc|curl|wget|python|perl)\b" \
    "id:932100,phase:2,block,t:none,t:urlDecodeUni,msg:'Remote Command Execution: Unix Command Injection',logdata:'%{MATCHED_VAR}',tag:'attack-rce',tag:'paranoia-level/1',severity:'CRITICAL',setvar:'tx.inbound_anomaly_score_pl1=+%{tx.critical_anomaly_score}',setvar:'tx.inbound_anomaly_score=+%{tx.critical_anomaly_score}'"

SecRule ARGS|REQUEST_BODY|REQUEST_URI "@pm /bin/sh /bin/bash /bin/zsh cmd.exe powershell.exe" \
    "id:932160,phase:2,block,t:none,t:urlDecodeUni,t:lowercase,msg:'Remote Command Execution: Unix/Windows Shell Invocation',logdata:'%{MATCHED_VAR}',tag:'attack-rce',tag:'paranoia-level/1',severity:'CRITICAL',setvar:'tx.inbound_anomaly_score_pl1=+%{tx.critical_anomaly_score}',setvar:'tx.inbound_anomaly_score=+%{tx.critical_anomaly_score}'"
"#,
    },
    CrsFile {
        name: "REQUEST-941-APPLICATION-ATTACK-XSS.conf",
        description: "Detects Cross-Site Scripting (XSS) attacks via libinjection and regex rules.",
        category: "xss",
        content: r#"# OWASP CRS v4.25.0 — REQUEST-941-APPLICATION-ATTACK-XSS
SecRule REQUEST_COOKIES|ARGS_NAMES|ARGS|REQUEST_BODY "@detectXSS" \
    "id:941100,phase:2,block,t:none,t:urlDecodeUni,t:htmlEntityDecode,msg:'XSS Attack Detected via libinjection',logdata:'%{MATCHED_VAR}',tag:'attack-xss',tag:'paranoia-level/1',severity:'CRITICAL',setvar:'tx.inbound_anomaly_score_pl1=+%{tx.critical_anomaly_score}',setvar:'tx.inbound_anomaly_score=+%{tx.critical_anomaly_score}'"

SecRule ARGS|REQUEST_BODY|REQUEST_URI "@rx (?i)(?:<script\b|javascript\s*:|on(?:error|load|click|mouseover|focus)\s*=|<iframe\b|<svg\b[^>]*on)" \
    "id:941110,phase:2,block,t:none,t:urlDecodeUni,t:htmlEntityDecode,msg:'XSS Filter - Category 1: Script Tag or Event Handler Vector',logdata:'%{MATCHED_VAR}',tag:'attack-xss',tag:'paranoia-level/1',severity:'CRITICAL',setvar:'tx.inbound_anomaly_score_pl1=+%{tx.critical_anomaly_score}',setvar:'tx.inbound_anomaly_score=+%{tx.critical_anomaly_score}'"
"#,
    },
    CrsFile {
        name: "REQUEST-942-APPLICATION-ATTACK-SQLI.conf",
        description: "Detects SQL Injection (SQLi) attacks via libinjection and pattern rules.",
        category: "sqli",
        content: r#"# OWASP CRS v4.25.0 — REQUEST-942-APPLICATION-ATTACK-SQLI
SecRule REQUEST_COOKIES|ARGS_NAMES|ARGS|REQUEST_BODY "@detectSQLi" \
    "id:942100,phase:2,block,t:none,t:urlDecodeUni,msg:'SQL Injection Attack Detected via libinjection',logdata:'%{MATCHED_VAR}',tag:'attack-sqli',tag:'paranoia-level/1',severity:'CRITICAL',setvar:'tx.inbound_anomaly_score_pl1=+%{tx.critical_anomaly_score}',setvar:'tx.inbound_anomaly_score=+%{tx.critical_anomaly_score}'"

SecRule ARGS|REQUEST_BODY|QUERY_STRING "@rx (?i)(?:\bunion\b[\s/*]+(?:all[\s/*]+)?\bselect\b|'\s*(?:or|and)\s*(?:'1'='1'|1=1)|\bsleep\s*\(\s*\d+\s*\)|\bbenchmark\s*\(|\binformation_schema\b)" \
    "id:942190,phase:2,block,t:none,t:urlDecodeUni,msg:'Detects classic SQL injection probings',logdata:'%{MATCHED_VAR}',tag:'attack-sqli',tag:'paranoia-level/1',severity:'CRITICAL',setvar:'tx.inbound_anomaly_score_pl1=+%{tx.critical_anomaly_score}',setvar:'tx.inbound_anomaly_score=+%{tx.critical_anomaly_score}'"

SecRule ARGS|REQUEST_BODY "@rx (?i)(?:;\s*drop\s+table\b|/\*!)" \
    "id:942200,phase:2,block,t:none,t:urlDecodeUni,msg:'Detects SQL comment or stacked DDL (PL2)',logdata:'%{MATCHED_VAR}',tag:'attack-sqli',tag:'paranoia-level/2',severity:'CRITICAL',setvar:'tx.inbound_anomaly_score_pl2=+%{tx.critical_anomaly_score}',setvar:'tx.inbound_anomaly_score=+%{tx.critical_anomaly_score}'"
"#,
    },
    CrsFile {
        name: "REQUEST-949-BLOCKING-EVALUATION.conf",
        description: "Evaluates accumulated inbound anomaly score against the configured threshold.",
        category: "blocking-evaluation",
        content: r#"# OWASP CRS v4.25.0 — REQUEST-949-BLOCKING-EVALUATION
SecRule TX:INBOUND_ANOMALY_SCORE "@ge %{tx.inbound_anomaly_score_threshold}" \
    "id:949110,phase:2,deny,status:403,t:none,msg:'Inbound Anomaly Score Exceeded (Total Score: %{TX.INBOUND_ANOMALY_SCORE})',tag:'anomaly-evaluation',severity:'CRITICAL'"
"#,
    },
    CrsFile {
        name: "RESPONSE-959-BLOCKING-EVALUATION.conf",
        description: "Evaluates accumulated outbound anomaly score against the configured threshold.",
        category: "blocking-evaluation",
        content: r#"# OWASP CRS v4.25.0 — RESPONSE-959-BLOCKING-EVALUATION
SecRule TX:OUTBOUND_ANOMALY_SCORE "@ge %{tx.outbound_anomaly_score_threshold}" \
    "id:959100,phase:4,deny,status:403,t:none,msg:'Outbound Anomaly Score Exceeded (Total Score: %{TX.OUTBOUND_ANOMALY_SCORE})',tag:'anomaly-evaluation',severity:'CRITICAL'"
"#,
    },
];

/// Lists metadata for every built-in CRS rule file.
pub fn list_files() -> Vec<CrsFileMeta> {
    CRS_FILES
        .iter()
        .map(|f| CrsFileMeta {
            name: f.name.to_owned(),
            description: f.description.to_owned(),
            category: f.category.to_owned(),
            size: f.content.len(),
        })
        .collect()
}

/// Looks up one built-in CRS rule file by exact filename.
///
/// Rejects path separators and traversal components.
pub fn get_file(name: &str) -> Option<&'static CrsFile> {
    let trimmed = name.trim();
    if trimmed.is_empty()
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains("..")
    {
        return None;
    }
    CRS_FILES.iter().find(|f| f.name == trimmed)
}

/// Resolves a `RuleSet.param` selector into concatenated SecLang source.
///
/// - Empty or `"*"` loads all built-in CRS rule files in evaluation order.
/// - Otherwise treats `param` as newline- or comma-separated filenames and
///   returns an error if any requested file is unknown.
pub fn resolve_selector(param: &str) -> Result<String, String> {
    let trimmed = param.trim();
    if trimmed.is_empty() || trimmed == "*" {
        let mut combined = String::new();
        for file in CRS_FILES {
            combined.push_str(file.content);
            combined.push('\n');
        }
        return Ok(combined);
    }

    let mut combined = String::new();
    for raw_name in trimmed.split(['\n', ',']) {
        let name = raw_name.trim();
        if name.is_empty() || name.starts_with('#') {
            continue;
        }
        let Some(file) = get_file(name) else {
            return Err(format!("unknown CRS rule file {name:?}"));
        };
        combined.push_str(file.content);
        combined.push('\n');
    }
    Ok(combined)
}

#[cfg(test)]
mod tests {
    use fg_waf_engine::{Waf, WafConfig};

    use super::*;

    #[test]
    fn all_builtin_crs_files_compile_cleanly_with_zero_warnings() {
        let src = resolve_selector("*").expect("all crs files");
        let waf = Waf::from_seclang(WafConfig::default(), &src)
            .expect("built-in CRS rules must parse and compile cleanly");
        assert!(
            waf.warnings().is_empty(),
            "unexpected CRS compile warnings: {:?}",
            waf.warnings()
        );
        assert!(waf.rule_count() >= 10);
    }

    #[test]
    fn lookup_rejects_traversal() {
        assert!(get_file("REQUEST-942-APPLICATION-ATTACK-SQLI.conf").is_some());
        assert!(get_file("../etc/passwd").is_none());
        assert!(get_file("sub/REQUEST-942-APPLICATION-ATTACK-SQLI.conf").is_none());
        assert!(get_file("NONEXISTENT.conf").is_none());
    }
}
