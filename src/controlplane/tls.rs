//! TLS lifecycle: SNI certificate resolution, custom PEMs, locally generated
//! ECDSA certificates and ACME HTTP-01 challenge storage.

use std::collections::HashMap;
use std::fs::File;
use std::io::BufReader;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{anyhow, bail, Context, Result};
use arc_swap::ArcSwap;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::ServerConfig;

use crate::config::{normalize_host, TlsMode};
use crate::controlplane::acme::AcmeManager;
use crate::controlplane::sanitize_host;
use crate::dataplane::router::Router;

#[derive(Default)]
struct CertStore {
    by_host: HashMap<String, Arc<CertifiedKey>>,
    wildcard: HashMap<String, Arc<CertifiedKey>>,
    fallback: Option<Arc<CertifiedKey>>,
}

struct CertResolver {
    store: ArcSwap<CertStore>,
}

impl std::fmt::Debug for CertResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CertResolver").finish_non_exhaustive()
    }
}

impl ResolvesServerCert for CertResolver {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let store = self.store.load();
        if let Some(name) = hello.server_name() {
            let name = name.to_ascii_lowercase();
            if let Some(key) = store.by_host.get(&name) {
                return Some(Arc::clone(key));
            }
            let mut rest = name.as_str();
            while let Some((_, tail)) = rest.split_once('.') {
                if let Some(key) = store.wildcard.get(tail) {
                    return Some(Arc::clone(key));
                }
                rest = tail;
            }
        }
        store.fallback.clone()
    }
}

/// Owns the certificate cache and the on-disk certificate directory.
pub struct TlsManager {
    resolver: Arc<CertResolver>,
    cert_dir: PathBuf,
    challenge_dir: PathBuf,
    acme: Option<Arc<AcmeManager>>,
}

impl std::fmt::Debug for TlsManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsManager")
            .field("cert_dir", &self.cert_dir)
            .field("acme", &self.acme.is_some())
            .finish()
    }
}

impl TlsManager {
    pub fn new(cert_dir: PathBuf) -> Self {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let challenge_dir = cert_dir.join("acme-challenges");
        let _ = std::fs::create_dir_all(&challenge_dir);
        Self {
            resolver: Arc::new(CertResolver {
                store: ArcSwap::from_pointee(CertStore::default()),
            }),
            cert_dir,
            challenge_dir,
            acme: None,
        }
    }

    /// Builds a manager that can also request certificates over ACME HTTP-01.
    pub fn with_acme(
        cert_dir: PathBuf,
        directory_url: String,
        email: Option<String>,
    ) -> Result<Self> {
        let mut manager = Self::new(cert_dir);
        let acme = AcmeManager::new(
            &manager.cert_dir,
            directory_url,
            email,
            &manager.challenge_dir,
        )?;
        manager.acme = Some(Arc::new(acme));
        Ok(manager)
    }

    pub fn challenge_dir(&self) -> &Path {
        &self.challenge_dir
    }

    /// The ACME client, when automated issuance is enabled.
    pub fn acme(&self) -> Option<&Arc<AcmeManager>> {
        self.acme.as_ref()
    }

    pub fn resolver(&self) -> Arc<dyn ResolvesServerCert> {
        self.resolver.clone()
    }

    /// Builds a rustls server config with HTTP/2 + HTTP/1.1 ALPN.
    pub fn server_config(&self) -> Arc<ServerConfig> {
        let mut config = ServerConfig::builder()
            .with_no_client_auth()
            .with_cert_resolver(self.resolver());
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        Arc::new(config)
    }

    /// Builds a rustls server config for QUIC with the `h3` ALPN only.
    pub fn quic_server_config(&self) -> Result<rustls::ServerConfig> {
        let mut config = ServerConfig::builder()
            .with_no_client_auth()
            .with_cert_resolver(self.resolver());
        config.alpn_protocols = vec![b"h3".to_vec()];
        // 0-RTT is not enabled: replayed requests would bypass the usual
        // method/idempotency assumptions of the data plane.
        config.max_early_data_size = 0;
        Ok(config)
    }

    /// Reconciles the in-memory certificate cache with the routing table.
    pub fn sync(&self, router: &Router) -> Result<()> {
        let mut store = CertStore::default();
        for site in router.sites() {
            if !site.tls.enabled() {
                continue;
            }
            let host = normalize_host(&site.name);
            if host.is_empty() || host == "*" {
                continue;
            }
            let key = match &site.tls {
                TlsMode::Cert { cert, key } => load_pem(cert, key)
                    .with_context(|| format!("loading certificate for `{host}`"))?,
                TlsMode::Auto | TlsMode::Internal => self.load_or_generate(&host)?,
                TlsMode::Acme => self.load_acme(&host)?,
                TlsMode::Off => continue,
            };
            if let Some(suffix) = host.strip_prefix("*.") {
                store.wildcard.insert(suffix.to_string(), key);
            } else {
                store.by_host.insert(host, key);
            }
        }

        store.fallback = store
            .by_host
            .values()
            .next()
            .or_else(|| store.wildcard.values().next())
            .cloned()
            .or_else(|| self.load_or_generate("localhost").ok());

        self.resolver.store.store(Arc::new(store));
        Ok(())
    }

    /// Loads an ACME-issued certificate; falls back to a self-signed one while
    /// issuance is pending so the listener always has something to serve.
    fn load_acme(&self, host: &str) -> Result<Arc<CertifiedKey>> {
        if let Some(acme) = &self.acme {
            let cert = acme.cert_path(host);
            let key = acme.key_path(host);
            if cert.is_file() && key.is_file() {
                match load_pem(&cert, &key) {
                    Ok(certified) => return Ok(certified),
                    Err(err) => tracing::warn!(
                        host,
                        error = %err,
                        "stored ACME certificate unreadable; using a self-signed one"
                    ),
                }
            }
        }
        tracing::info!(
            host,
            "no ACME certificate yet; serving a self-signed certificate until issuance completes"
        );
        self.load_or_generate(host)
    }

    fn load_or_generate(&self, host: &str) -> Result<Arc<CertifiedKey>> {
        let dir = self.cert_dir.join(sanitize_host(host));
        let cert_path = dir.join("cert.pem");
        let key_path = dir.join("key.pem");
        if cert_path.is_file() && key_path.is_file() {
            if let Ok(key) = load_pem(&cert_path, &key_path) {
                return Ok(key);
            }
            tracing::warn!(host, "stored certificate unreadable; regenerating");
        }
        let (key, cert_pem, key_pem) = generate_self_signed(host)?;
        if std::fs::create_dir_all(&dir).is_ok() {
            if let Err(err) = std::fs::write(&cert_path, cert_pem) {
                tracing::warn!(host, error = %err, "could not persist certificate");
            }
            if let Err(err) = std::fs::write(&key_path, key_pem) {
                tracing::warn!(host, error = %err, "could not persist private key");
            }
        }
        Ok(key)
    }
}

fn load_pem(cert_path: &Path, key_path: &Path) -> Result<Arc<CertifiedKey>> {
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut BufReader::new(
        File::open(cert_path).with_context(|| cert_path.display().to_string())?,
    ))
    .collect::<Result<Vec<_>, _>>()?;
    if certs.is_empty() {
        bail!("no certificates found in {}", cert_path.display());
    }
    let key = rustls_pemfile::private_key(&mut BufReader::new(
        File::open(key_path).with_context(|| key_path.display().to_string())?,
    ))?
    .ok_or_else(|| anyhow!("no private key found in {}", key_path.display()))?;
    let signing_key = rustls::crypto::ring::sign::any_supported_type(&key)
        .context("unsupported private key algorithm")?;
    Ok(Arc::new(CertifiedKey::new(certs, signing_key)))
}

/// Generates a local ECDSA P-256 certificate for `host`.
fn generate_self_signed(host: &str) -> Result<(Arc<CertifiedKey>, String, String)> {
    let mut params = rcgen::CertificateParams::new(vec![host.to_string()])
        .context("invalid certificate subject")?;
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, host);
    params.is_ca = rcgen::IsCa::NoCa;
    let key_pair = rcgen::KeyPair::generate().context("generating ECDSA key")?;
    let certificate = params
        .self_signed(&key_pair)
        .context("signing self-signed certificate")?;

    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialize_der()));
    let signing_key = rustls::crypto::ring::sign::any_supported_type(&key_der)
        .context("converting generated key")?;
    let certified = Arc::new(CertifiedKey::new(
        vec![certificate.der().clone()],
        signing_key,
    ));

    Ok((certified, certificate.pem(), key_pair.serialize_pem()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_resolvable_certificate() {
        let dir = tempfile::tempdir().unwrap();
        let manager = TlsManager::new(dir.path().to_path_buf());
        let key = manager.load_or_generate("localhost").unwrap();
        assert!(!key.cert.is_empty());
        assert!(dir.path().join("localhost").join("cert.pem").is_file());
    }

    #[test]
    fn sanitizes_wildcard_directory_names() {
        assert_eq!(sanitize_host("*.example.com"), "_.example.com");
    }
}
