//! DNSPod API 3.0 operations for records with durable ACME ownership tags.

use anyhow::{Context, Result, ensure};
use http_body_util::{BodyExt, Full, Limited};
use hyper::{Method, Request, Uri, body::Bytes, header::HOST};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Value, json};
use tokio::time::timeout;

use super::{
    API_TIMEOUT, AUTHORIZATION, CONTENT_TYPE, HeaderValue, HttpsClient, Path, Pending, Zone,
    read_saved, unix_now,
};

pub(super) const DEFAULT_API: &str = "https://dnspod.tencentcloudapi.com";
const JSON_CONTENT_TYPE: &str = "application/json; charset=utf-8";
const RECORD_LIMIT: usize = 100;
const NO_RECORD: &str = "InvalidParameter.RecordIdInvalid";
const EMPTY_LIST: &str = "ResourceNotFound.NoDataOfRecord";

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
pub(super) struct Credentials {
    secret_id: String,
    secret_key: String,
}

pub(super) async fn read_credentials(path: &Path) -> Result<Credentials> {
    let bytes = read_saved(path)
        .await
        .context("read private DNSPod credentials file")?
        .context("missing DNSPod credentials file")?;
    ensure!(bytes.len() <= 4096, "DNSPod credentials file is too large");
    let credentials: Credentials = serde_json::from_slice(&bytes)
        .map_err(|_| anyhow::anyhow!("invalid DNSPod credentials JSON"))?;
    ensure!(
        (1..=1024).contains(&credentials.secret_id.len())
            && credentials
                .secret_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric())
            && (1..=1024).contains(&credentials.secret_key.len())
            && credentials.secret_key.bytes().all(|b| b.is_ascii_graphic()),
        "invalid DNSPod credentials"
    );
    Ok(credentials)
}

pub(super) struct TencentCloud {
    client: HttpsClient,
    credentials: Credentials,
    endpoint: Uri,
}

impl TencentCloud {
    pub(super) async fn new(client: HttpsClient, base: &str, path: &Path) -> Result<Self> {
        Ok(Self {
            client,
            credentials: read_credentials(path).await?,
            endpoint: format!("{base}/")
                .parse()
                .context("invalid DNSPod API URL")?,
        })
    }

    pub(super) async fn create(&self, zone: &Zone, record: &Pending) -> Result<String> {
        let result: Created = self
            .call(
                "CreateRecord",
                json!({
                    "Domain": zone.name,
                    "DomainId": id(&zone.id)?,
                    "SubDomain": subdomain(zone, record)?,
                    "RecordType": "TXT",
                    "RecordLine": "默认",
                    "RecordLineId": "0",
                    "Value": record.content,
                    "Remark": record.comment,
                    "TTL": 600,
                }),
                None,
            )
            .await?
            .context("missing DNSPod record ID")?;
        ensure!(result.record_id != 0, "invalid DNSPod record ID");
        Ok(result.record_id.to_string())
    }

    pub(super) async fn retire(&self, zone: &Zone, record: &Pending) -> Result<()> {
        self.check_zone(zone).await?;
        if let Some(record_id) = &record.record_id {
            return self.remove_if_owned(zone, id(record_id)?, record).await;
        }
        let subdomain = subdomain(zone, record)?;
        let result: Option<RecordList> = self
            .call(
                "DescribeRecordList",
                json!({
                    "Domain": zone.name,
                    "DomainId": id(&zone.id)?,
                    "SubDomain": subdomain,
                    "RecordType": "TXT",
                    "RecordLineId": "0",
                    "Limit": RECORD_LIMIT,
                    "ErrorOnEmpty": "no",
                }),
                Some(EMPTY_LIST),
            )
            .await?;
        let Some(result) = result else {
            return confirm_absence(record);
        };
        ensure!(
            result.record_list.len() < RECORD_LIMIT
                && result.record_count_info.list_count == result.record_list.len(),
            "DNSPod record list may be incomplete"
        );
        let mut found = false;
        for item in result
            .record_list
            .iter()
            .filter(|item| item.matches(subdomain, record))
        {
            ensure!(item.id != 0, "invalid DNSPod record ID");
            self.remove_if_owned(zone, item.id, record).await?;
            found = true;
        }
        if !found {
            confirm_absence(record)?;
        }
        Ok(())
    }

    pub(super) async fn check_zone(&self, zone: &Zone) -> Result<()> {
        // Resolve by name, since DomainId takes precedence when both are sent.
        let result: Domain = self
            .call("DescribeDomain", json!({"Domain": zone.name}), None)
            .await?
            .context("missing DNSPod domain information")?;
        ensure!(
            result.domain_info.domain_id == id(&zone.id)?
                && result.domain_info.domain.eq_ignore_ascii_case(&zone.name),
            "DNSPod domain does not match the configured zone"
        );
        Ok(())
    }

    async fn remove_if_owned(&self, zone: &Zone, record_id: u64, pending: &Pending) -> Result<()> {
        let domain_id = id(&zone.id)?;
        let target = json!({"Domain": zone.name, "DomainId": domain_id, "RecordId": record_id});
        let result: Option<RecordInfo> = self
            .call("DescribeRecord", target.clone(), Some(NO_RECORD))
            .await?;
        let Some(info) = result else {
            return confirm_absence(pending);
        };
        let record = info.record_info;
        ensure!(
            record.id == record_id && record.domain_id == Some(domain_id),
            "DNSPod returned another record or zone"
        );
        if record.matches(subdomain(zone, pending)?, pending) {
            let _: Option<Value> = self.call("DeleteRecord", target, Some(NO_RECORD)).await?;
        }
        Ok(())
    }

    async fn call<T: DeserializeOwned>(
        &self,
        action: &'static str,
        params: Value,
        missing_code: Option<&str>,
    ) -> Result<Option<T>> {
        let body = serde_json::to_vec(&params)?;
        let host = self
            .endpoint
            .authority()
            .context("DNSPod API host is missing")?
            .as_str();
        let now = unix_now();
        let mut auth = HeaderValue::from_str(&fg_dns::sign::tc3::authorization(
            &self.credentials.secret_id,
            &self.credentials.secret_key,
            "dnspod",
            host,
            action,
            &body,
            now,
        ))
        .map_err(|_| anyhow::anyhow!("invalid DNSPod authorization"))?;
        auth.set_sensitive(true);
        let request = Request::builder()
            .method(Method::POST)
            .uri(self.endpoint.clone())
            .header(HOST, host)
            .header(AUTHORIZATION, auth)
            .header(CONTENT_TYPE, JSON_CONTENT_TYPE)
            .header("X-TC-Action", action)
            .header("X-TC-Version", "2021-03-23")
            .header("X-TC-Timestamp", now)
            .body(Full::new(Bytes::from(body)))?;
        timeout(API_TIMEOUT, async {
            let response = self
                .client
                .request(request)
                .await
                .map_err(|_| anyhow::anyhow!("DNSPod HTTPS request failed"))?;
            ensure!(
                response.status().is_success(),
                "DNSPod returned HTTP {}",
                response.status()
            );
            let bytes = Limited::new(response.into_body(), 64 * 1024)
                .collect()
                .await
                .map_err(|_| anyhow::anyhow!("invalid DNSPod response body"))?
                .to_bytes();
            let envelope: Envelope =
                serde_json::from_slice(&bytes).map_err(|_| invalid_response())?;
            if let Some(error) = envelope.response.get("Error") {
                if missing_code.is_some()
                    && error.get("Code").and_then(Value::as_str) == missing_code
                {
                    return Ok(None);
                }
                anyhow::bail!("DNSPod {action} returned an API error");
            }
            ensure!(
                envelope
                    .response
                    .get("RequestId")
                    .and_then(Value::as_str)
                    .is_some_and(|id| !id.is_empty()),
                "invalid DNSPod API response"
            );
            serde_json::from_value(envelope.response)
                .map(Some)
                .map_err(|_| invalid_response())
        })
        .await
        .context("DNSPod request timed out")?
    }
}

fn invalid_response() -> anyhow::Error {
    anyhow::anyhow!("invalid DNSPod API response")
}

fn confirm_absence(record: &Pending) -> Result<()> {
    // Newly created records can take 30 seconds to enter the provider's index.
    ensure!(
        unix_now().saturating_sub(record.created_at) >= 60,
        "awaiting DNSPod record read-back"
    );
    Ok(())
}

pub(super) fn id(value: &str) -> Result<u64> {
    ensure!(
        (1..=20).contains(&value.len()) && value.bytes().all(|byte| byte.is_ascii_digit()),
        "invalid DNSPod identifier"
    );
    let id = value
        .parse::<u64>()
        .map_err(|_| anyhow::anyhow!("invalid DNSPod identifier"))?;
    ensure!(id != 0, "invalid DNSPod identifier");
    Ok(id)
}

fn subdomain<'a>(zone: &Zone, record: &'a Pending) -> Result<&'a str> {
    if record.name == zone.name {
        return Ok("@");
    }
    record
        .name
        .strip_suffix(&zone.name)
        .and_then(|name| name.strip_suffix('.'))
        .context("DNS-01 challenge name is outside the DNSPod zone")
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Envelope {
    response: Value,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Created {
    record_id: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Domain {
    domain_info: DomainInfo,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct DomainInfo {
    domain_id: u64,
    domain: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct RecordList {
    record_count_info: RecordCount,
    record_list: Vec<Record>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct RecordCount {
    list_count: usize,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct RecordInfo {
    record_info: Record,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Record {
    #[serde(alias = "RecordId")]
    id: u64,
    #[serde(alias = "SubDomain")]
    name: String,
    #[serde(alias = "RecordType")]
    r#type: String,
    #[serde(alias = "RecordLineId")]
    line_id: String,
    value: String,
    remark: Option<String>,
    domain_id: Option<u64>,
}

impl Record {
    fn matches(&self, subdomain: &str, pending: &Pending) -> bool {
        let value = self
            .value
            .strip_prefix('"')
            .and_then(|value| value.strip_suffix('"'))
            .unwrap_or(&self.value);
        self.name.eq_ignore_ascii_case(subdomain)
            && self.r#type == "TXT"
            && self.line_id == "0"
            && value == pending.content
            && self.remark.as_deref() == Some(pending.comment.as_str())
    }
}
