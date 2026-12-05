//! Porkbun API v3（上游 simple.go）。
//!
//! 契约：`POST https://api.porkbun.com/api/json/v3/{path}`，请求体统一带
//! `apikey` 与 `secretapikey`，`Content-Type: application/json`；响应
//! `{status, message, records}`，`status == "SUCCESS"` 视为成功；非 2xx 时
//! 优先透出响应体里的 `message`。
//!
//! - 主机记录：根域名为空串、统一小写——Porkbun 保存记录时把名称转成小写，
//!   按名称查询却区分大小写，带大写字母的主机记录会查不到已有记录。
//! - 定位：`POST /dns/retrieveByNameType/{zone}/{type}[/{sub}]`；返回空时再
//!   `POST /dns/retrieve/{zone}` 列出整个域名按名称核对一次（该接口偶有查
//!   不到已有记录的情况，直接创建会报「记录已存在」并每轮重试，issue #99）。
//! - 更新：`POST /dns/edit/{zone}/{id}`。同名记录有多个值时，只更新与期望值
//!   匹配的唯一记录，无法确定目标时报错；创建：
//!   `POST /dns/create/{zone}`（name/type/content/ttl）。两次查询都没找到却
//!   提示同值记录已存在时按「无需更新」处理。
//! - TTL：最小 600；请求 TTL 为 0 时用 600。
//! - TXT：create 新增（TTL 600）；共用同名同类型查询，按值（去引号）
//!   `POST /dns/delete/{zone}/{id}`。
//! - 删除（DEL）：定位后逐条 `POST /dns/delete/{zone}/{id}`。
//!
//! 记录字段及按 ID 更新契约见 <https://porkbun.com/api/json/v3/spec>。

use std::collections::HashSet;
use std::sync::Arc;

use hyper::{Method, StatusCode};
use serde::{Deserialize, Deserializer, de};
use serde_json::{Value, json};

use crate::http::{HttpFail, OutboundHttp};
use crate::{
    Credentials, Meta, ProviderError, ProviderErrorKind, Record, RecordType, RemoteRecord,
    UpsertAction, delete::same_value, msg, record, simple, txt,
};

/// Porkbun 最小 TTL 为 600。
const MIN_TTL: u32 = 600;

pub static META: Meta = Meta::new("porkbun", "Porkbun")
    .labels("API Key", "Secret API Key")
    .doc("https://porkbun.com/account/api")
    .acme()
    .delete();

pub struct Porkbun {
    key: String,
    secret: String,
    http: Arc<OutboundHttp>,
    endpoint: String,
}

#[derive(Deserialize, Default)]
struct PorkbunResp {
    #[serde(default)]
    status: String,
    #[serde(default)]
    message: String,
    records: Option<Vec<PorkbunRecord>>,
}

#[derive(Deserialize)]
struct PorkbunRecord {
    #[serde(deserialize_with = "deserialize_record_id")]
    id: u64,
    /// 读取时返回完整域名（FQDN），写入时只传主机记录。
    name: String,
    #[serde(rename = "type")]
    typ: String,
    content: String,
    ttl: String,
}

fn parse_record_id(value: &str) -> Option<u64> {
    if !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    value.parse().ok().filter(|id| *id != 0)
}

fn deserialize_record_id<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u64, D::Error> {
    parse_record_id(&String::deserialize(deserializer)?)
        .ok_or_else(|| de::Error::custom("invalid numeric Porkbun record ID"))
}

impl Porkbun {
    pub fn new(creds: Credentials, http: Arc<OutboundHttp>) -> Result<Self, ProviderError> {
        Self::with_endpoint(creds, http, "https://api.porkbun.com/api/json/v3")
    }

    /// 端点可替换（本地假服务器测试）。
    pub fn with_endpoint(
        creds: Credentials,
        http: Arc<OutboundHttp>,
        endpoint: &str,
    ) -> Result<Self, ProviderError> {
        crate::require_creds(&META, &creds, true, true)?;
        Ok(Self {
            key: creds.id.trim().to_owned(),
            secret: creds.secret.trim().to_owned(),
            http,
            endpoint: endpoint.trim_end_matches('/').to_owned(),
        })
    }

    async fn post(
        &self,
        path: &str,
        extra: &[(&str, Value)],
    ) -> Result<PorkbunResp, ProviderError> {
        let mut body = serde_json::Map::new();
        body.insert("apikey".into(), json!(self.key));
        body.insert("secretapikey".into(), json!(self.secret));
        for (key, value) in extra {
            body.insert((*key).into(), value.clone());
        }
        let url = format!("{}{}", self.endpoint, path);
        let reply = match self
            .http
            .send(
                Method::POST,
                &url,
                &[("Content-Type", "application/json")],
                Some(simple::json_body(&Value::Object(body))),
            )
            .await
        {
            Ok(reply) => reply,
            Err(fail) => {
                // 非两百时优先透出响应体里的 message（如「记录已存在」）。
                if let HttpFail::Status { status, body, .. } = &fail
                    && let Ok(resp) = serde_json::from_slice::<PorkbunResp>(body)
                    && !resp.message.is_empty()
                {
                    return Err(
                        ProviderError::new(META.name, kind_for(*status), msg::API_ERROR)
                            .with_detail(format!("Porkbun: {}", resp.message)),
                    );
                }
                return Err(ProviderError::from_http(META.name, fail));
            }
        };
        let resp: PorkbunResp = serde_json::from_slice(&reply.body).map_err(|error| {
            ProviderError::parse(
                META.name,
                format!(
                    "invalid Porkbun response at line {} column {}",
                    error.line(),
                    error.column()
                ),
            )
        })?;
        if resp.status != "SUCCESS" {
            return Err(ProviderError::new(
                META.name,
                ProviderErrorKind::InvalidInput,
                msg::API_ERROR,
            )
            .with_detail(format!("Porkbun: {}", resp.message)));
        }
        Ok(resp)
    }

    /// Porkbun 接口使用的主机记录：根域名为空串，统一小写。
    fn sub_for(sub: &str) -> String {
        let sub = record::owner_rr(sub.trim());
        if sub == "@" {
            String::new()
        } else {
            sub.to_ascii_lowercase()
        }
    }

    async fn inventory(&self, path: &str) -> Result<Vec<PorkbunRecord>, ProviderError> {
        let records = self.post(path, &[]).await?.records.ok_or_else(|| {
            ProviderError::parse(META.name, "Porkbun DNS listing omitted records")
        })?;
        let mut ids = HashSet::with_capacity(records.len());
        if records.iter().any(|row| !ids.insert(row.id)) {
            return Err(ProviderError::parse(
                META.name,
                "Porkbun DNS listing contains duplicate record IDs",
            ));
        }
        Ok(records)
    }

    /// 先按名称查询，再用完整清单核对服务商遗漏的记录（issue #99）。
    async fn find(
        &self,
        zone: &str,
        typ: RecordType,
        sub: &str,
    ) -> Result<Vec<PorkbunRecord>, ProviderError> {
        let zone_path = simple::path_escape(zone);
        let mut path = format!("/dns/retrieveByNameType/{zone_path}/{}", typ.as_str());
        if !sub.is_empty() {
            path = format!("{path}/{}", simple::path_escape(sub));
        }
        let fqdn = record::owner_fqdn(zone.trim_end_matches('.'), sub);
        let matches = |row: &PorkbunRecord| {
            row.typ.eq_ignore_ascii_case(typ.as_str())
                && row.name.trim_end_matches('.').eq_ignore_ascii_case(&fqdn)
        };
        let records = self.inventory(&path).await?;
        if !records.iter().all(matches) {
            return Err(ProviderError::parse(
                META.name,
                "Porkbun DNS lookup returned a different owner or record type",
            ));
        }
        if !records.is_empty() {
            return Ok(records);
        }
        Ok(self
            .inventory(&format!("/dns/retrieve/{zone_path}"))
            .await?
            .into_iter()
            .filter(matches)
            .collect())
    }

    pub async fn upsert(&self, rec: &Record) -> Result<UpsertAction, ProviderError> {
        let sub = Self::sub_for(&rec.sub);
        let recs = self.find(&rec.zone, rec.typ, &sub).await?;
        let ttl = rec.ttl.max(MIN_TTL);
        let zone_path = simple::path_escape(&rec.zone);
        if !recs.is_empty() {
            let value_matches = |row: &PorkbunRecord| same_value(rec.typ, &row.content, &rec.value);
            if recs.iter().any(|row| {
                value_matches(row) && (rec.ttl == 0 || row.ttl.parse::<u32>().ok() == Some(ttl))
            }) {
                return Ok(UpsertAction::Unchanged);
            }
            let target = if let [only] = recs.as_slice() {
                only
            } else {
                let mut matching = recs.iter().filter(|row| value_matches(row));
                let (Some(target), None) = (matching.next(), matching.next()) else {
                    return Err(ProviderError::invalid_input(
                        META.name,
                        "Porkbun DNS upsert has no unique record to update",
                    ));
                };
                target
            };
            let mut changes = vec![("ttl", json!(ttl))];
            if !value_matches(target) {
                changes.push(("content", json!(rec.value)));
            }
            self.post(&format!("/dns/edit/{zone_path}/{}", target.id), &changes)
                .await?;
            return Ok(UpsertAction::Updated);
        }
        let created = self
            .post(
                &format!("/dns/create/{zone_path}"),
                &[
                    ("name", json!(sub)),
                    ("type", json!(rec.typ.as_str())),
                    ("content", json!(rec.value)),
                    ("ttl", json!(ttl.to_string())),
                ],
            )
            .await;
        // 两次查询都没找到却提示已存在：记录已经是目标值，按无需更新处理。
        if let Err(e) = created {
            if porkbun_duplicate(&e) {
                return Ok(UpsertAction::Unchanged);
            }
            return Err(e);
        }
        Ok(UpsertAction::Created)
    }

    pub async fn add_txt(&self, zone: &str, sub: &str, value: &str) -> Result<(), ProviderError> {
        self.post(
            &format!("/dns/create/{}", simple::path_escape(zone)),
            &[
                ("name", json!(Self::sub_for(sub))),
                ("type", json!("TXT")),
                ("content", json!(value)),
                ("ttl", json!(txt::TXT_TTL.to_string())),
            ],
        )
        .await?;
        Ok(())
    }

    pub async fn delete_txt(
        &self,
        zone: &str,
        sub: &str,
        value: &str,
    ) -> Result<(), ProviderError> {
        let records = self
            .find(zone, RecordType::TXT, &Self::sub_for(sub))
            .await?;
        // 服务商返回的 TXT 值可能带引号。
        let mut matching = records
            .iter()
            .filter(|row| txt::unquote(&row.content) == value);
        let Some(target) = matching.next() else {
            return Ok(());
        };
        if matching.next().is_some() {
            return Err(ProviderError::invalid_input(
                META.name,
                "Porkbun TXT cleanup has no unique record to delete",
            ));
        }
        self.remove_id(zone, target.id).await
    }

    pub async fn find_records(&self, rec: &Record) -> Result<Vec<RemoteRecord>, ProviderError> {
        let recs = self
            .find(&rec.zone, rec.typ, &Self::sub_for(&rec.sub))
            .await?;
        Ok(recs
            .into_iter()
            .map(|r| RemoteRecord {
                id: r.id.to_string(),
                scope: rec.zone.clone(),
                values: vec![r.content],
                ttl: r.ttl.parse().unwrap_or(0),
            })
            .collect())
    }

    pub async fn remove_record(
        &self,
        rec: &Record,
        remote: &RemoteRecord,
    ) -> Result<(), ProviderError> {
        let id = parse_record_id(&remote.id)
            .filter(|_| remote.scope == rec.zone)
            .ok_or_else(|| {
                ProviderError::invalid_input(META.name, "invalid Porkbun deletion target")
            })?;
        self.remove_id(&rec.zone, id).await
    }

    async fn remove_id(&self, zone: &str, id: u64) -> Result<(), ProviderError> {
        self.post(
            &format!("/dns/delete/{}/{id}", simple::path_escape(zone)),
            &[],
        )
        .await
        .map(drop)
    }
}

/// 判断创建失败是否因为同名同类型同值的记录已存在，此时服务商处已是目标值。
fn porkbun_duplicate(e: &ProviderError) -> bool {
    e.detail
        .to_lowercase()
        .contains("name, type, and content already exists")
}

fn kind_for(status: StatusCode) -> ProviderErrorKind {
    crate::http::kind_for_status(status)
}

crate::impl_provider!(Porkbun, META);
crate::impl_txt!(Porkbun);
crate::impl_deleter!(Porkbun);
