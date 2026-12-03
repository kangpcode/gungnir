//! Automated ACME v2 (RFC 8555) issuance and renewal over HTTP-01.
//!
//! Certificates are requested with [`instant_acme`] and cached under
//! `<cert_dir>/acme/<host>/{cert.pem,key.pem>`; the account key lives in
//! `<cert_dir>/acme/account.json`. The challenge token is written to the
//! directory the HTTP listener serves from (`<cert_dir>/acme-challenges`) and
//! removed once the order finishes.
//!
//! Issuance is opportunistic: if the CA is unreachable the previously cached
//! certificate (or the self-signed fallback installed by [`TlsManager`]) keeps
//! serving, and the supervisor retries later.

use std::io::BufReader;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, bail, Context, Result};
use arc_swap::ArcSwap;
use dashmap::DashMap;
use instant_acme::{
    Account, ChallengeType, Identifier, NewAccount, NewOrder, OrderStatus, RetryPolicy,
};
use tokio::sync::Mutex;

use crate::config::{normalize_host, TlsMode};
use crate::controlplane::sanitize_host;
use crate::controlplane::tls::TlsManager;
use crate::dataplane::router::Router;

/// Renew once the certificate has less than 30 days of validity left.
pub const RENEW_BEFORE: Duration = Duration::from_secs(30 * 24 * 60 * 60);

/// How long the supervisor waits before retrying after a failed attempt.
const RETRY_AFTER_FAILURE: Duration = Duration::from_secs(5 * 60);

/// Result of [`AcmeManager::ensure`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// The cached certificate still has more than [`RENEW_BEFORE`] left.
    Fresh,
    /// A new certificate was issued and written to the cache.
    Issued,
}

/// Owns ACME account state, the certificate cache and per-host issue locks.
pub struct AcmeManager {
    directory_url: String,
    email: Option<String>,
    acme_dir: PathBuf,
    challenge_dir: PathBuf,
    renew_before: Duration,
    account_lock: Mutex<()>,
    host_locks: DashMap<String, Arc<Mutex<()>>>,
}

impl std::fmt::Debug for AcmeManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AcmeManager")
            .field("directory_url", &self.directory_url)
            .field("acme_dir", &self.acme_dir)
            .finish_non_exhaustive()
    }
}

impl AcmeManager {
    pub fn new(
        cert_dir: &Path,
        directory_url: String,
        email: Option<String>,
        challenge_dir: &Path,
    ) -> Result<Self> {
        let acme_dir = cert_dir.join("acme");
        std::fs::create_dir_all(&acme_dir)
            .with_context(|| format!("creating {}", acme_dir.display()))?;
        Ok(Self {
            directory_url,
            email,
            acme_dir,
            challenge_dir: challenge_dir.to_path_buf(),
            renew_before: RENEW_BEFORE,
            account_lock: Mutex::new(()),
            host_locks: DashMap::new(),
        })
    }

    pub fn cert_path(&self, host: &str) -> PathBuf {
        self.acme_dir.join(sanitize_host(host)).join("cert.pem")
    }

    pub fn key_path(&self, host: &str) -> PathBuf {
        self.acme_dir.join(sanitize_host(host)).join("key.pem")
    }

    pub fn account_path(&self) -> PathBuf {
        self.acme_dir.join("account.json")
    }

    /// UNIX timestamp of the cached certificate's `notAfter`, if readable.
    pub fn expires_at(&self, host: &str) -> Option<i64> {
        certificate_not_after(&self.cert_path(host)).ok()
    }

    /// True when a cached certificate exists and is outside the renewal window.
    pub fn is_fresh(&self, host: &str) -> bool {
        match self.expires_at(host) {
            Some(not_after) => !needs_renewal(not_after, now_unix(), self.renew_before),
            None => false,
        }
    }

    /// Issues a certificate when the cache is missing or close to expiry.
    pub async fn ensure(&self, host: &str) -> Result<Outcome> {
        let host = normalize_host(host);
        if !is_acme_eligible(&host) {
            bail!("`{host}` is not a public DNS name; HTTP-01 cannot validate it");
        }
        let lock = self
            .host_locks
            .entry(host.clone())
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone();
        let _guard = lock.lock().await;

        if self.is_fresh(&host) {
            return Ok(Outcome::Fresh);
        }
        self.issue(&host).await?;
        Ok(Outcome::Issued)
    }

    async fn issue(&self, host: &str) -> Result<()> {
        let account = self.account().await?;
        let identifiers = [Identifier::Dns(host.to_string())];
        let mut order = account
            .new_order(&NewOrder::new(&identifiers))
            .await
            .context("creating the ACME order")?;

        let mut staged = Vec::new();
        let result = self.complete_order(&mut order, host, &mut staged).await;
        for path in staged {
            let _ = tokio::fs::remove_file(path).await;
        }
        result?;

        tracing::info!(
            host,
            expires_at = self.expires_at(host).unwrap_or_default(),
            "ACME certificate stored"
        );
        Ok(())
    }

    async fn complete_order(
        &self,
        order: &mut instant_acme::Order,
        host: &str,
        staged: &mut Vec<PathBuf>,
    ) -> Result<()> {
        let mut authorizations = order.authorizations();
        while let Some(authorization) = authorizations.next().await {
            let mut authorization = authorization.context("loading an ACME authorization")?;
            if matches!(
                authorization.status,
                instant_acme::AuthorizationStatus::Valid
            ) {
                continue;
            }
            let Some(mut challenge) = authorization.challenge(ChallengeType::Http01) else {
                bail!("ACME server offered no HTTP-01 challenge for `{host}`");
            };
            let token = challenge.token.clone();
            if !valid_token(&token) {
                bail!("ACME server returned an unsafe challenge token");
            }
            let key_authorization = challenge.key_authorization();
            let path = self.challenge_dir.join(&token);
            tokio::fs::write(&path, key_authorization.as_str().as_bytes())
                .await
                .with_context(|| format!("writing challenge {}", path.display()))?;
            staged.push(path);
            challenge
                .set_ready()
                .await
                .context("arming the HTTP-01 challenge")?;
        }

        let status = order
            .poll_ready(&RetryPolicy::default())
            .await
            .context("waiting for the ACME order to become ready")?;
        if status != OrderStatus::Ready {
            bail!("ACME order ended in state `{status:?}` instead of `ready`");
        }

        let key_pem = order
            .finalize()
            .await
            .context("finalizing the ACME order")?;
        let cert_pem = order
            .poll_certificate(&RetryPolicy::default())
            .await
            .context("downloading the issued certificate")?;

        let dir = self.acme_dir.join(sanitize_host(host));
        tokio::fs::create_dir_all(&dir)
            .await
            .with_context(|| format!("creating {}", dir.display()))?;
        write_atomic(&self.key_path(host), key_pem.as_bytes(), 0o600).await?;
        write_atomic(&self.cert_path(host), cert_pem.as_bytes(), 0o644).await?;
        Ok(())
    }

    /// ACME clients default to HTTPS only; plain HTTP is accepted so local
    /// CAs (Pebble, integration tests) can be used via `acme_ca http://...`.
    fn account_builder(&self) -> Result<instant_acme::AccountBuilder> {
        if self.directory_url.starts_with("http://") {
            type PlainClient = hyper_util::client::legacy::Client<
                hyper_util::client::legacy::connect::HttpConnector,
                instant_acme::BodyWrapper<bytes::Bytes>,
            >;
            let client: PlainClient =
                hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
                    .build(hyper_util::client::legacy::connect::HttpConnector::new());
            Ok(Account::builder_with_http(Box::new(client)))
        } else {
            Ok(Account::builder()?)
        }
    }

    async fn account(&self) -> Result<Account> {
        let _guard = self.account_lock.lock().await;

        if let Ok(raw) = tokio::fs::read_to_string(self.account_path()).await {
            match serde_json::from_str::<instant_acme::AccountCredentials>(&raw) {
                Ok(credentials) => {
                    match self.account_builder()?.from_credentials(credentials).await {
                        Ok(account) => return Ok(account),
                        Err(err) => tracing::warn!(
                            error = %err,
                            "stored ACME account rejected; creating a new one"
                        ),
                    }
                }
                Err(err) => tracing::warn!(
                    error = %err,
                    "stored ACME account metadata is corrupt; creating a new account"
                ),
            }
        }

        let contacts: Vec<String> = self
            .email
            .iter()
            .map(|email| format!("mailto:{email}"))
            .collect();
        let contact_refs: Vec<&str> = contacts.iter().map(String::as_str).collect();
        let (account, credentials) = self
            .account_builder()?
            .create(
                &NewAccount {
                    contact: &contact_refs,
                    terms_of_service_agreed: true,
                    only_return_existing: false,
                },
                self.directory_url.clone(),
                None,
            )
            .await
            .context("creating the ACME account")?;

        let encoded = serde_json::to_vec_pretty(&credentials)
            .context("serializing ACME account credentials")?;
        write_atomic(&self.account_path(), &encoded, 0o600).await?;
        Ok(account)
    }
}

/// Normalizes host names that HTTP-01 can validate.
pub fn is_acme_eligible(host: &str) -> bool {
    let host = normalize_host(host);
    !host.is_empty()
        && !host.starts_with("*.")
        && host != "localhost"
        && host.contains('.')
        && host.parse::<std::net::IpAddr>().is_err()
}

fn valid_token(token: &str) -> bool {
    !token.is_empty()
        && token
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs() as i64)
        .unwrap_or_default()
}

/// True when `not_after` is in the past or within `renew_before`.
pub fn needs_renewal(not_after: i64, now: i64, renew_before: Duration) -> bool {
    not_after <= now || not_after - now <= renew_before.as_secs() as i64
}

fn certificate_not_after(path: &Path) -> Result<i64> {
    let pem = std::fs::read(path).with_context(|| path.display().to_string())?;
    let der = rustls_pemfile::certs(&mut BufReader::new(pem.as_slice()))
        .next()
        .ok_or_else(|| anyhow!("no certificate in {}", path.display()))?
        .map_err(|err| anyhow!("parsing {}: {err}", path.display()))?;
    let (_, certificate) = x509_parser::parse_x509_certificate(der.as_ref())
        .map_err(|err| anyhow!("parsing {}: {err}", path.display()))?;
    Ok(certificate.validity().not_after.timestamp())
}

async fn write_atomic(path: &Path, data: &[u8], mode: u32) -> Result<()> {
    let tmp = path.with_extension("tmp");
    tokio::fs::write(&tmp, data)
        .await
        .with_context(|| format!("writing {}", tmp.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tokio::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(mode))
            .await
            .with_context(|| format!("chmod {}", tmp.display()))?;
    }
    #[cfg(not(unix))]
    let _ = mode;
    tokio::fs::rename(&tmp, path)
        .await
        .with_context(|| format!("renaming {} into place", path.display()))?;
    Ok(())
}

/// Hosts from the routing table that are configured with `tls acme`.
pub fn acme_hosts(router: &Router) -> Vec<String> {
    router
        .sites()
        .filter(|site| matches!(site.tls, TlsMode::Acme))
        .map(|site| normalize_host(&site.name))
        .filter(|host| is_acme_eligible(host))
        .collect()
}

/// One renewal sweep: issue what is missing or due, then reinstall the
/// certificates into the SNI resolver. Returns `false` if any host failed.
pub async fn renew_once(tls: &TlsManager, router: &ArcSwap<Router>) -> bool {
    let Some(acme) = tls.acme() else {
        return true;
    };
    let hosts = acme_hosts(&router.load());
    let mut changed = false;
    let mut ok = true;
    for host in hosts {
        match acme.ensure(&host).await {
            Ok(Outcome::Issued) => {
                changed = true;
                tracing::info!(host = %host, "ACME certificate renewed");
            }
            Ok(Outcome::Fresh) => {}
            Err(err) => {
                ok = false;
                tracing::warn!(
                    host = %host,
                    error = %err,
                    "ACME issuance failed; keeping the current certificate"
                );
            }
        }
    }

    if changed {
        let router = router.load();
        match tls.sync(&router) {
            Ok(()) => tracing::info!("TLS certificates reloaded after ACME renewal"),
            Err(err) => {
                ok = false;
                tracing::error!(error = %err, "could not install renewed certificates");
            }
        }
    }
    ok
}

/// Background renewal: first pass shortly after startup, then once per
/// `interval`, retrying sooner when an attempt failed.
pub fn spawn_renewal(
    tls: Arc<TlsManager>,
    router: Arc<ArcSwap<Router>>,
    interval: Duration,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        // Let the listeners bind before the CA tries to fetch a challenge.
        tokio::time::sleep(Duration::from_secs(2)).await;
        loop {
            let ok = renew_once(&tls, &router).await;
            tokio::time::sleep(if ok { interval } else { RETRY_AFTER_FAILURE }).await;
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renewal_window_is_thirty_days() {
        let now = 1_700_000_000;
        assert!(needs_renewal(now + 29 * 86_400, now, RENEW_BEFORE));
        assert!(!needs_renewal(now + 31 * 86_400, now, RENEW_BEFORE));
        assert!(needs_renewal(now - 1, now, RENEW_BEFORE));
    }

    #[test]
    fn only_public_dns_names_are_eligible() {
        assert!(is_acme_eligible("example.com"));
        assert!(is_acme_eligible("WWW.Example.COM."));
        assert!(!is_acme_eligible("localhost"));
        assert!(!is_acme_eligible("127.0.0.1"));
        assert!(!is_acme_eligible("*.example.com"));
        assert!(!is_acme_eligible("nodot"));
    }

    #[test]
    fn rejects_unsafe_tokens() {
        assert!(valid_token("abc-123_X"));
        assert!(!valid_token("../etc/passwd"));
        assert!(!valid_token(""));
    }

    #[test]
    fn reads_cached_certificate_expiry() {
        let dir = tempfile::tempdir().expect("tempdir");
        let manager = AcmeManager::new(
            dir.path(),
            "http://127.0.0.1:1/directory".into(),
            None,
            &dir.path().join("acme-challenges"),
        )
        .expect("manager");
        let host_dir = dir.path().join("acme/example.com");
        std::fs::create_dir_all(&host_dir).expect("host dir");

        let key = rcgen::KeyPair::generate().expect("key");
        let mut params =
            rcgen::CertificateParams::new(vec!["example.com".to_string()]).expect("params");
        params.not_before = rcgen::date_time_ymd(2024, 1, 1);
        params.not_after = rcgen::date_time_ymd(2025, 1, 1);
        let cert = params.self_signed(&key).expect("cert");
        std::fs::write(host_dir.join("cert.pem"), cert.pem()).expect("cert file");
        std::fs::write(host_dir.join("key.pem"), key.serialize_pem()).expect("key file");

        let expires = manager.expires_at("example.com").expect("expiry");
        assert_eq!(expires, 1_735_689_600);
        assert!(!manager.is_fresh("example.com"));
    }
}
