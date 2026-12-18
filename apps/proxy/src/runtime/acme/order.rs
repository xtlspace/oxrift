use std::{collections::HashMap, fs::OpenOptions, future::Future, path::PathBuf, pin::Pin};

use anyhow::{Context, Result, bail, ensure};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use instant_acme::{
    Account, AuthorizationStatus, BodyWrapper, BytesResponse, ChallengeType, Error, HttpClient,
    Identifier, NewAccount, NewOrder, OrderStatus, RetryPolicy,
};
use reqwest::{Client, Url};
use tokio::sync::Mutex;

use super::{Inner, Pem, Requested, cloudflare, store_json};

pub(super) struct Accounts {
    cache: PathBuf,
    accounts: Mutex<HashMap<Option<String>, Account>>,
}

impl Accounts {
    pub(super) fn new(cache: PathBuf) -> Self {
        Self {
            cache,
            accounts: Mutex::default(),
        }
    }

    async fn get(&self, client: &Client, directory: &Url, email: Option<&str>) -> Result<Account> {
        let email_key = email.map(str::to_owned);
        let mut accounts = self.accounts.lock().await;
        if let Some(account) = accounts.get(&email_key) {
            return Ok(account.clone());
        }
        let key = blake3::hash(email.unwrap_or("").as_bytes()).to_hex();
        let dir = self.cache.join(key.as_str());
        tokio::fs::create_dir_all(&dir).await?;
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(dir.join("writer.lock"))?;
        lock.try_lock().context("lock ACME account cache")?;
        let path = dir.join("account.json");
        let builder = Account::builder_with_http(Box::new(AcmeClient(client.clone())));
        let account = match tokio::fs::read(&path).await {
            Ok(bytes) => builder
                .from_credentials(
                    serde_json::from_slice(&bytes).context("invalid ACME account cache")?,
                )
                .await
                .context("restore ACME account")?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let contact = email.map(|email| format!("mailto:{email}"));
                let contact: Vec<_> = contact.as_deref().into_iter().collect();
                let (account, credentials) = builder
                    .create(
                        &NewAccount {
                            contact: &contact,
                            terms_of_service_agreed: true,
                            only_return_existing: false,
                        },
                        directory.to_string(),
                        None,
                    )
                    .await
                    .context("create ACME account")?;
                store_json(path, serde_json::to_vec(&credentials)?).await?;
                account
            }
            Err(error) => return Err(error).context("read ACME account cache"),
        };
        accounts.insert(email_key, account.clone());
        Ok(account)
    }
}

impl Inner {
    pub(super) async fn issue(&self, request: &Requested) -> Result<Pem> {
        let account = self
            .accounts
            .get(&self.client, &self.directory, request.email.as_deref())
            .await?;
        let identifiers: Vec<_> = request
            .domains
            .iter()
            .cloned()
            .map(Identifier::Dns)
            .collect();
        let mut order = account
            .new_order(&NewOrder::new(&identifiers))
            .await
            .context("create ACME order")?;
        let mut http_leases = Vec::new();
        let mut dns_leases = Vec::new();
        let mut authorizations = order.authorizations();
        while let Some(authorization) = authorizations.next().await {
            let mut authorization = authorization.context("read ACME authorization")?;
            match authorization.status {
                AuthorizationStatus::Valid => continue,
                AuthorizationStatus::Pending => {}
                status => bail!("unexpected ACME authorization status {status:?}"),
            }
            let kind = if request.dns.is_some() {
                ChallengeType::Dns01
            } else {
                ChallengeType::Http01
            };
            let mut challenge = authorization
                .challenge(kind)
                .context("ACME server did not offer the requested challenge")?;
            let domain = challenge.identifier().to_string();
            let response = challenge.key_authorization();
            if let Some(credentials) = &request.dns {
                dns_leases.push(
                    cloudflare::prepare(
                        &self.client,
                        credentials,
                        &domain,
                        &response.dns_value(),
                        &self.tasks,
                    )
                    .await?,
                );
            } else {
                http_leases.push(
                    self.http
                        .prepare(
                            &domain,
                            &challenge.token,
                            response.as_str(),
                            &self.tasks,
                            &self.stop,
                        )
                        .await?,
                );
            }
            challenge
                .set_ready()
                .await
                .context("submit ACME challenge")?;
        }
        let retry = RetryPolicy::default();
        let status = order
            .poll_ready(&retry)
            .await
            .context("validate ACME challenges")?;
        ensure!(
            status == OrderStatus::Ready,
            "ACME order was not ready: {status:?}"
        );
        let key = order.finalize().await.context("finalize ACME order")?;
        let chain = order
            .poll_certificate(&retry)
            .await
            .context("download ACME certificate")?;
        Ok(Pem { chain, key })
    }
}

struct AcmeClient(Client);

impl HttpClient for AcmeClient {
    fn request(
        &self,
        request: http::Request<BodyWrapper<Bytes>>,
    ) -> Pin<Box<dyn Future<Output = Result<BytesResponse, Error>> + Send>> {
        let client = self.0.clone();
        Box::pin(async move {
            let (parts, body) = request.into_parts();
            let url = Url::parse(&parts.uri.to_string())
                .map_err(|_| Error::from("invalid ACME request URL"))?;
            if !super::super::config_source::supports_url(&url) {
                return Err(Error::from("unsupported ACME request URL"));
            }
            let body = body
                .collect()
                .await
                .expect("infallible ACME HTTP body")
                .to_bytes();
            let request = client.request(parts.method, url).headers(parts.headers);
            let request = if body.is_empty() {
                request
            } else {
                request.body(body)
            };
            let mut response = request
                .send()
                .await
                .map_err(|error| Error::Other(Box::new(error.without_url())))?;
            let mut result = http::Response::builder()
                .status(response.status())
                .version(response.version());
            *result.headers_mut().expect("valid ACME response builder") =
                response.headers().clone();
            let mut response_body = Vec::new();
            while let Some(chunk) = response
                .chunk()
                .await
                .map_err(|error| Error::Other(Box::new(error.without_url())))?
            {
                if response_body.len() + chunk.len() > 256 * 1024 {
                    return Err(Error::from("ACME HTTP response exceeds 256 KiB"));
                }
                response_body.extend_from_slice(&chunk);
            }
            Ok(result.body(Full::new(Bytes::from(response_body)))?.into())
        })
    }
}
