//! 阿里云云解析 DNS（上游 alidns.go）：RPC 风格接口，签名算法 HMAC-SHA1
//! （Signature Version 1.0），文档 help.aliyun.com/document_detail/29745.html。
//!
//! 契约（端点 `https://alidns.aliyuncs.com/`，全部动作 GET，参数与签名在查询
//! 串里）：公共参数 Format=JSON、Version=2015-01-09、AccessKeyId、
//! SignatureMethod=HMAC-SHA1、SignatureVersion=1.0、SignatureNonce（12 字节
//! 随机 hex）、Timestamp（UTC `YYYY-MM-DDTHH:MM:SSZ`）、Action，末尾
//! `Signature=`。
//!
//! - 动作：`DescribeSubDomainRecords`（SubDomain=FQDN/DomainName/Type/PageSize=100），
//!   最多读取 10 页。列表完整后才执行变更。
//!   `AddDomainRecord`（`DomainName/RR/Type/Value[/TTL][/Line]`）、
//!   `UpdateDomainRecord`（RecordId + 同上）、`UpdateDomainRecordRemark`、
//!   `DeleteDomainRecord`（RecordId）。
//! - 线路（LINE）：Line，空对应默认线路 `default`；未指定线路时只处理默认
//!   线路的记录，避免误改分线路记录。
//! - TTL：>0 时按值发送；未指定时新建不发送，更新发送 600。
//! - 备注（REMARK）：格式受限（数字/中文/字母与 `_ -,.`，最多 50 字符），
//!   其他字符换成 `_` 并合并连续 `_`；新增接口不接受备注，创建成功后用
//!   返回的 RecordId 调 UpdateDomainRecordRemark。
//! - TXT：AddDomainRecord（TTL 600）新增；清理匹配域、主机、TXT 类型、
//!   默认线路及值（去引号）后按 RecordId 删除。
//! - 删除（DEL）：DescribeSubDomainRecords 按类型与线路过滤后按值挑选，
//!   DeleteDomainRecord 逐条。
//! - 业务错误：响应体 {Code, Message}，SignatureDoesNotMatch 等认证类错误
//!   归类 Auth，其余按 HTTP 状态或无效输入。

use std::{collections::HashSet, sync::Arc};

use hyper::Method;

use crate::{
    Credentials, Meta, ProviderError, ProviderErrorKind, Record, RecordType, RemoteRecord,
    UpsertAction, msg, sign, simple,
};

pub static META: Meta = Meta::new("alidns", "阿里云 DNS")
    .labels("AccessKey ID", "AccessKey Secret")
    .doc("https://ram.console.aliyun.com/manage/ak")
    .line()
    .remark()
    .acme()
    .delete();

/// 阿里云解析记录备注的最大字符数。
const REMARK_MAX: usize = 50;
const PAGE_SIZE: usize = 100;
const MAX_PAGES: usize = 10;

pub struct AliDns {
    id: String,
    secret: String,
    http: Arc<crate::http::OutboundHttp>,
    endpoint: String,
}

/// 通过所属域、主机、类型和线路核对的服务商记录。
struct AliRecord {
    id: String,
    value: String,
    ttl: u32,
    remark: String,
}

impl AliDns {
    pub fn new(
        creds: Credentials,
        http: Arc<crate::http::OutboundHttp>,
    ) -> Result<Self, ProviderError> {
        Self::with_endpoint(creds, http, "https://alidns.aliyuncs.com/")
    }

    /// 端点可替换（本地假服务器测试）。
    pub fn with_endpoint(
        creds: Credentials,
        http: Arc<crate::http::OutboundHttp>,
        endpoint: &str,
    ) -> Result<Self, ProviderError> {
        crate::require_creds(&META, &creds, true, true)?;
        Ok(Self {
            id: creds.id.trim().to_owned(),
            secret: creds.secret.trim().to_owned(),
            http,
            endpoint: endpoint.trim_end_matches('/').to_owned(),
        })
    }

    async fn call(
        &self,
        action: &str,
        params: &[(String, String)],
    ) -> Result<serde_json::Value, ProviderError> {
        let mut all = vec![
            ("Format".to_owned(), "JSON".to_owned()),
            ("Version".to_owned(), "2015-01-09".to_owned()),
            ("AccessKeyId".to_owned(), self.id.clone()),
            ("SignatureMethod".to_owned(), "HMAC-SHA1".to_owned()),
            ("SignatureVersion".to_owned(), "1.0".to_owned()),
            ("SignatureNonce".to_owned(), sign::nonce_hex()),
            ("Timestamp".to_owned(), sign::iso_z(sign::now_unix())),
            ("Action".to_owned(), action.to_owned()),
        ];
        all.extend(params.iter().cloned());
        let query = sign::aliyun::signed_query("GET", &all, &self.secret);
        let url = format!("{}/?{query}", self.endpoint);
        let reply = match self.http.send(Method::GET, &url, &[], None).await {
            Ok(reply) => reply,
            Err(fail) => return Err(ali_error(fail, action)),
        };
        simple::json(META.name, &reply.body)
    }

    async fn list_records(&self, rec: &Record) -> Result<Vec<AliRecord>, ProviderError> {
        let mut params = [
            ("SubDomain".to_owned(), rec.fqdn()),
            ("DomainName".to_owned(), rec.zone.clone()),
            ("Type".to_owned(), rec.typ.as_str().to_owned()),
            ("PageSize".to_owned(), PAGE_SIZE.to_string()),
            ("PageNumber".to_owned(), String::new()),
        ];
        let mut matching = Vec::new();
        let mut seen_ids = HashSet::new();
        let mut first_total = None;
        let line = if rec.line == "default" { "" } else { &rec.line };
        for page in 1..=MAX_PAGES {
            params[4].1 = page.to_string();
            let reply = self.call("DescribeSubDomainRecords", &params).await?;
            let parse_error = |detail| ProviderError::parse(META.name, detail);
            let total = reply
                .get("TotalCount")
                .map(|value| {
                    value
                        .as_u64()
                        .ok_or_else(|| parse_error("阿里云记录总数无效"))
                })
                .transpose()?;
            if page == 1 {
                first_total = total;
            }
            if total != first_total
                || reply
                    .get("PageNumber")
                    .is_some_and(|number| number.as_u64() != Some(page as u64))
            {
                return Err(parse_error("阿里云记录列表分页已变化"));
            }
            if total.is_some_and(|count| count > (PAGE_SIZE * MAX_PAGES) as u64) {
                return Err(parse_error("阿里云记录列表超过分页上限"));
            }
            let rows: &[serde_json::Value] = match &reply["DomainRecords"]["Record"] {
                serde_json::Value::Array(rows) => rows,
                serde_json::Value::Null if total == Some(0) => &[],
                _ => return Err(parse_error("阿里云记录列表无效")),
            };
            if rows.len() > PAGE_SIZE {
                return Err(parse_error("阿里云记录列表单页超过上限"));
            }
            for row in rows {
                let id = match &row["RecordId"] {
                    serde_json::Value::String(id) if !id.trim().is_empty() => id.clone(),
                    serde_json::Value::Number(id) if id.is_u64() => id.to_string(),
                    _ => return Err(parse_error("阿里云记录 ID 无效")),
                };
                if !seen_ids.insert(id.clone()) {
                    return Err(parse_error("阿里云记录列表中包含重复 ID"));
                }
                let owner = row["RR"]
                    .as_str()
                    .ok_or_else(|| parse_error("阿里云记录缺少主机名"))?;
                let typ = row["Type"]
                    .as_str()
                    .ok_or_else(|| parse_error("阿里云记录缺少类型"))?;
                let zone_matches = match row.get("DomainName") {
                    Some(zone) => zone
                        .as_str()
                        .ok_or_else(|| parse_error("阿里云记录所属域无效"))?
                        .trim_end_matches('.')
                        .eq_ignore_ascii_case(rec.zone.trim_end_matches('.')),
                    // The request explicitly scopes older responses omitting DomainName.
                    None => true,
                };
                let record_line = row
                    .get("Line")
                    .map(|value| {
                        value
                            .as_str()
                            .ok_or_else(|| parse_error("阿里云记录线路无效"))
                    })
                    .transpose()?
                    .unwrap_or_default();
                if !zone_matches
                    || !super::same_host(owner, rec.rr())
                    || !typ.eq_ignore_ascii_case(rec.typ.as_str())
                    || !crate::delete::line_match(record_line, line, "default")
                {
                    continue;
                }
                matching.push(AliRecord {
                    id,
                    value: simple::value_str(&row["Value"]),
                    ttl: simple::value_str(&row["TTL"]).parse().unwrap_or(0),
                    remark: simple::value_str(&row["Remark"]),
                });
            }
            match total {
                Some(count) if count == seen_ids.len() as u64 => return Ok(matching),
                Some(count) if !rows.is_empty() && count > seen_ids.len() as u64 => {}
                None if rows.len() < PAGE_SIZE => return Ok(matching),
                _ => return Err(parse_error("阿里云记录列表不完整")),
            }
        }
        Err(ProviderError::parse(
            META.name,
            "阿里云记录列表超过分页上限",
        ))
    }

    pub async fn upsert(&self, rec: &Record) -> Result<UpsertAction, ProviderError> {
        let records = self.list_records(rec).await?;
        let remark = ali_remark(&rec.remark);
        let mut params: Vec<(String, String)> = vec![
            ("RR".to_owned(), rec.rr().to_owned()),
            ("Type".to_owned(), rec.typ.as_str().to_owned()),
            ("Value".to_owned(), rec.value.clone()),
        ];
        if rec.ttl > 0 {
            params.push(("TTL".to_owned(), rec.ttl.to_string()));
        }
        if !rec.line.is_empty() {
            params.push(("Line".to_owned(), rec.line.clone()));
        }
        if let Some(cur) = records.first() {
            let value_same = cur.value == rec.value && (rec.ttl == 0 || cur.ttl == rec.ttl);
            let remark_same = rec.remark.is_empty() || cur.remark == remark;
            if value_same && remark_same {
                return Ok(UpsertAction::Unchanged);
            }
            // 值与 TTL 都没变时 UpdateDomainRecord 会报 DomainRecordDuplicate，
            // 只改备注时跳过更新。
            if !value_same {
                let mut upd = params.clone();
                if rec.ttl == 0 {
                    // 未指定 TTL 时更新为默认的 600。
                    set_param(&mut upd, "TTL", "600");
                }
                upd.push(("RecordId".to_owned(), cur.id.clone()));
                self.call("UpdateDomainRecord", &upd).await?;
            }
            if !remark_same {
                self.set_remark(&cur.id, &remark).await?;
            }
            return Ok(UpsertAction::Updated);
        }
        let mut add = params;
        add.push(("DomainName".to_owned(), rec.zone.clone()));
        let created = self.call("AddDomainRecord", &add).await?;
        // 新增接口不接受备注，创建后再单独设置。
        let id = simple::value_str(&created["RecordId"]);
        if !remark.is_empty()
            && !id.is_empty()
            && let Err(e) = self.set_remark(&id, &remark).await
        {
            let detail = format!("记录已创建，设置备注失败: {}", e.detail);
            return Err(e.with_detail(detail));
        }
        Ok(UpsertAction::Created)
    }

    async fn set_remark(&self, id: &str, remark: &str) -> Result<(), ProviderError> {
        self.call(
            "UpdateDomainRecordRemark",
            &[
                ("RecordId".to_owned(), id.to_owned()),
                ("Remark".to_owned(), remark.to_owned()),
            ],
        )
        .await
        .map(drop)
    }

    pub async fn add_txt(&self, zone: &str, sub: &str, value: &str) -> Result<(), ProviderError> {
        self.call(
            "AddDomainRecord",
            &[
                ("DomainName".to_owned(), zone.to_owned()),
                ("RR".to_owned(), crate::record::owner_rr(sub).to_owned()),
                ("Type".to_owned(), "TXT".to_owned()),
                ("Value".to_owned(), value.to_owned()),
                ("TTL".to_owned(), crate::txt::TXT_TTL.to_string()),
            ],
        )
        .await
        .map(drop)
    }

    pub async fn delete_txt(
        &self,
        zone: &str,
        sub: &str,
        value: &str,
    ) -> Result<(), ProviderError> {
        let record = Record {
            zone: zone.to_owned(),
            sub: sub.to_owned(),
            typ: RecordType::TXT,
            ..Record::default()
        };
        if let Some(cur) = self.list_records(&record).await?.into_iter().find(|cur| {
            let stored = cur.value.as_str();
            stored
                .strip_prefix('"')
                .and_then(|text| text.strip_suffix('"'))
                .unwrap_or(stored)
                == value
        }) {
            self.call("DeleteDomainRecord", &[("RecordId".to_owned(), cur.id)])
                .await?;
        }
        Ok(())
    }

    pub async fn find_records(&self, rec: &Record) -> Result<Vec<RemoteRecord>, ProviderError> {
        Ok(self
            .list_records(rec)
            .await?
            .into_iter()
            .map(|cur| RemoteRecord {
                id: cur.id,
                scope: rec.zone.clone(),
                values: vec![cur.value],
                ttl: cur.ttl,
            })
            .collect())
    }

    pub async fn remove_record(
        &self,
        rec: &Record,
        remote: &RemoteRecord,
    ) -> Result<(), ProviderError> {
        if remote.scope != rec.zone || remote.id.trim().is_empty() {
            return Err(ProviderError::invalid_input(
                META.name,
                "阿里云删除需要匹配所属域与记录 ID",
            ));
        }
        self.call(
            "DeleteDomainRecord",
            &[("RecordId".to_owned(), remote.id.clone())],
        )
        .await
        .map(drop)
    }
}

/// 传输层失败时把阿里云业务错误码（{Code, Message}）透出为详情；认证类
/// 错误码按认证失败归类（HTTP 状态可能不是 401/403），其余按 HTTP 状态。
fn ali_error(fail: crate::http::HttpFail, action: &str) -> ProviderError {
    if let crate::http::HttpFail::Status { status, body, .. } = &fail
        && let Ok(v) = serde_json::from_slice::<serde_json::Value>(body)
        && v.get("Code").map(|c| !c.is_null()).unwrap_or(false)
    {
        let code = simple::value_str(&v["Code"]);
        let message = simple::value_str(&v["Message"]);
        let (kind, key) = if code.contains("SignatureDoesNotMatch")
            || code.contains("InvalidAccessKeyId")
            || code.contains("InvalidSecurityToken")
        {
            (ProviderErrorKind::Auth, msg::AUTH_FAILED)
        } else {
            (crate::http::kind_for_status(*status), msg::API_ERROR)
        };
        return ProviderError::new(META.name, kind, key)
            .with_detail(format!("阿里云 {action}: {message} ({code})"));
    }
    ProviderError::from_http(META.name, fail)
}

fn set_param(form: &mut Vec<(String, String)>, key: &str, value: &str) {
    if let Some(entry) = form.iter_mut().find(|(k, _)| k == key) {
        entry.1 = value.to_owned();
    } else {
        form.push((key.to_owned(), value.to_owned()));
    }
}

/// 把备注转换为阿里云接受的格式：只能含数字、中文、英文字母与 `_ -,.`，最多
/// 50 个字符。其他字符换成 `_` 并合并连续的 `_`，避免因备注格式导致更新失败。
fn ali_remark(s: &str) -> String {
    let mut out = String::new();
    let mut last_underscore = false;
    for c in s.chars() {
        let ok = c.is_ascii_alphanumeric()
            || matches!(c, '_' | '-' | ',' | '.')
            || is_han(c)
            || c == '，'
            || c == '。';
        let replaced = if ok { c } else { '_' };
        if replaced == '_' && last_underscore {
            continue;
        }
        if out.chars().count() == REMARK_MAX {
            break;
        }
        last_underscore = replaced == '_';
        out.push(replaced);
    }
    out.trim_matches('_').to_owned()
}

/// 是否为汉字（Unicode Han 区段，与 Go unicode.Han 对齐的主要范围）。
fn is_han(c: char) -> bool {
    matches!(c, '\u{4E00}'..='\u{9FFF}' | '\u{3400}'..='\u{4DBF}' | '\u{F900}'..='\u{FAFF}')
}

crate::impl_provider!(AliDns, META);
crate::impl_txt!(AliDns);
crate::impl_deleter!(AliDns);

#[cfg(test)]
mod tests {
    use super::*;

    /// 备注格式转换（上游 TestAliRemarkFormat 的样例）：不接受的字符换成
    /// `_` 并合并连续 `_`，首尾 `_` 去掉。
    #[test]
    fn ali_remark_replaces_unsupported_characters() {
        assert_eq!(
            ali_remark("Gately 备注测试：阿里云"),
            "Gately_备注测试_阿里云"
        );
        assert_eq!(ali_remark("家里 NAS，书房。"), "家里_NAS，书房。");
        assert_eq!(ali_remark("  a  b  "), "a_b");
        assert_eq!(ali_remark("v1.2-test_ok,x"), "v1.2-test_ok,x");
        assert_eq!(ali_remark("!!!"), "");
    }

    /// 备注最多 50 个字符。
    #[test]
    fn ali_remark_truncated_to_max_chars() {
        let long = ali_remark(&"长".repeat(80));
        assert_eq!(long.chars().count(), REMARK_MAX);
    }
}
