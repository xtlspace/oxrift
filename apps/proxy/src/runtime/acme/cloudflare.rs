use std::time::Duration;

use anyhow::{Context, Result, ensure};
use reqwest::{Client, Response, Url};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::json;
use tokio::time::{Instant, sleep};
use tokio_util::task::TaskTracker;

const API: &str = "https://api.cloudflare.com/client/v4/";
const DNS: &str = "https://cloudflare-dns.com/dns-query";

#[derive(Clone, PartialEq, Eq)]
pub(super) struct Credentials {
    pub token: String,
    pub zone_token: String,
}

pub(super) struct DnsLease {
    client: Client,
    token: String,
    record: Url,
    tasks: TaskTracker,
}

#[derive(Deserialize)]
struct ApiResponse<T> {
    success: bool,
    result: Option<T>,
}

#[derive(Deserialize)]
struct Record {
    id: String,
}

#[derive(Deserialize)]
struct DnsResponse {
    #[serde(default, rename = "Answer")]
    answers: Vec<DnsAnswer>,
}

#[derive(Deserialize)]
struct DnsAnswer {
    #[serde(rename = "type")]
    kind: u16,
    data: String,
}

pub(super) async fn prepare(
    client: &Client,
    credentials: &Credentials,
    domain: &str,
    value: &str,
    tasks: &TaskTracker,
) -> Result<DnsLease> {
    let domain = domain.trim_start_matches("*.");
    let api = Url::parse(API)?;
    let zones = api.join("zones")?;
    let labels: Vec<_> = domain.split('.').collect();
    let mut zone = None;
    for offset in 0..labels.len().saturating_sub(1) {
        let name = labels[offset..].join(".");
        let response = client
            .get(zones.clone())
            .bearer_auth(&credentials.zone_token)
            .query(&[("name", name.as_str())])
            .send()
            .await
            .map_err(reqwest::Error::without_url)?;
        let records: Vec<Record> = result(response, "find zone").await?;
        if let Some(record) = records.into_iter().next() {
            zone = Some(record.id);
            break;
        }
    }
    let zone = zone.context("no Cloudflare zone is readable for this domain")?;
    let mut records_url = api;
    records_url
        .path_segments_mut()
        .expect("Cloudflare API base URL")
        .pop_if_empty()
        .push("zones")
        .push(&zone)
        .push("dns_records");
    let name = format!("_acme-challenge.{domain}");
    let response = client
        .post(records_url.clone())
        .bearer_auth(&credentials.token)
        .json(&json!({"type":"TXT", "name":name, "content":value, "ttl":120}))
        .send()
        .await
        .map_err(reqwest::Error::without_url)?;
    let created: Record = result(response, "create challenge TXT record").await?;
    records_url
        .path_segments_mut()
        .expect("Cloudflare DNS record URL")
        .push(&created.id);
    let lease = DnsLease {
        client: client.clone(),
        token: credentials.token.clone(),
        record: records_url,
        tasks: tasks.clone(),
    };
    let deadline = Instant::now() + Duration::from_secs(180);
    loop {
        let reply = client
            .get(DNS)
            .header(reqwest::header::ACCEPT, "application/dns-json")
            .query(&[("name", name.as_str()), ("type", "TXT")])
            .send()
            .await;
        if let Ok(reply) = reply
            && let Ok(answer) = reply.json::<DnsResponse>().await
            && answer
                .answers
                .iter()
                .any(|answer| answer.kind == 16 && answer.data.trim_matches('"') == value)
        {
            return Ok(lease);
        }
        ensure!(
            Instant::now() < deadline,
            "Cloudflare ACME TXT record did not propagate within 180 seconds"
        );
        sleep(Duration::from_secs(5)).await;
    }
}

async fn result<T: DeserializeOwned>(response: Response, operation: &str) -> Result<T> {
    ensure!(
        response.status().is_success(),
        "Cloudflare {operation}: HTTP {}",
        response.status()
    );
    let response = response
        .json::<ApiResponse<T>>()
        .await
        .map_err(reqwest::Error::without_url)?;
    ensure!(
        response.success,
        "Cloudflare rejected request to {operation}"
    );
    response
        .result
        .with_context(|| format!("Cloudflare response missing result for {operation}"))
}

impl Drop for DnsLease {
    fn drop(&mut self) {
        let request = self
            .client
            .delete(self.record.clone())
            .bearer_auth(&self.token);
        self.tasks.spawn(async move {
            let deleted = async {
                let response = request.send().await.map_err(reqwest::Error::without_url)?;
                result::<Record>(response, "remove challenge TXT record").await
            }
            .await;
            if let Err(error) = deleted {
                log::warn!("remove Cloudflare ACME TXT record: {error:#}");
            }
        });
    }
}
