use std::collections::HashMap;
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Once};
use std::time::{SystemTime, UNIX_EPOCH};

use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, Ia5String, IsCa, KeyPair, KeyUsagePurpose, SanType,
};
use rustls::ServerConfig;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use sha2::{Digest, Sha256};
use time::{Duration as TimeDuration, OffsetDateTime};
use tokio::sync::RwLock;

static INIT_RUSTLS_PROVIDER: Once = Once::new();

#[allow(deprecated)]
pub(crate) fn ring_crypto_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

pub fn ensure_rustls_provider() {
    INIT_RUSTLS_PROVIDER.call_once(|| {
        let _ = ring_crypto_provider().install_default();
    });
}

fn build_ca_params() -> CertificateParams {
    let now = OffsetDateTime::now_utc();
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params.use_authority_key_identifier_extension = true;
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "KuroPass Local Proxy Root CA");
    dn.push(DnType::OrganizationName, "KuroPass Local");
    params.distinguished_name = dn;
    params.not_before = now - TimeDuration::days(1);
    params.not_after = now + TimeDuration::days(3650);
    params
}

pub fn default_ca_dir() -> PathBuf {
    #[cfg(target_os = "macos")]
    if let Some(home) = dirs::home_dir() {
        return home.join(".kuropass").join("ca");
    }
    dirs::data_local_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("kuropass")
        .join("ca")
}

struct CachedLeaf {
    config: Arc<ServerConfig>,
    expires_at: i64,
}

/// Persistent local Root CA and dynamic per-host leaf TLS generator for selective MITM.
pub struct LocalCa {
    ca_dir: PathBuf,
    cert_path: PathBuf,
    key_path: PathBuf,
    bundle_path: PathBuf,
    ca_cert_pem: String,
    ca_cert_der: CertificateDer<'static>,
    ca_signing_cert: Certificate,
    ca_key: KeyPair,
    fingerprint_sha256: String,
    leaf_cache: RwLock<HashMap<String, CachedLeaf>>,
}

impl LocalCa {
    pub fn load_or_create(ca_dir: &Path) -> Result<Arc<Self>, String> {
        ensure_rustls_provider();
        fs::create_dir_all(ca_dir)
            .map_err(|e| format!("failed to create CA dir {}: {e}", ca_dir.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(ca_dir, fs::Permissions::from_mode(0o700));
        }

        let cert_path = ca_dir.join("kuropass-root-ca.pem");
        let key_path = ca_dir.join("kuropass-root-ca-key.pem");
        let bundle_path = ca_dir.join("kuropass-ca-bundle.pem");

        let (ca_cert_pem, ca_cert_der, ca_signing_cert, ca_key) =
            if cert_path.is_file() && key_path.is_file() {
                let cert_pem = fs::read_to_string(&cert_path)
                    .map_err(|e| format!("failed to read {}: {e}", cert_path.display()))?;
                let key_pem = fs::read_to_string(&key_path)
                    .map_err(|e| format!("failed to read {}: {e}", key_path.display()))?;
                let ca_key = KeyPair::from_pem(&key_pem)
                    .map_err(|e| format!("invalid CA key PEM {}: {e}", key_path.display()))?;
                let ca_cert_der = CertificateDer::from_pem_slice(cert_pem.as_bytes())
                    .map_err(|e| format!("invalid CA cert PEM {}: {e}", cert_path.display()))?
                    .into_owned();
                let ca_signing_cert = build_ca_params()
                    .self_signed(&ca_key)
                    .map_err(|e| format!("failed to reconstruct CA signing cert: {e}"))?;
                (cert_pem, ca_cert_der, ca_signing_cert, ca_key)
            } else {
                let ca_key =
                    KeyPair::generate().map_err(|e| format!("failed to generate CA key: {e}"))?;
                let params = build_ca_params();

                let ca_signing_cert = params
                    .self_signed(&ca_key)
                    .map_err(|e| format!("failed to self-sign CA cert: {e}"))?;
                let cert_pem = ca_signing_cert.pem();
                let key_pem = ca_key.serialize_pem();
                let ca_cert_der = ca_signing_cert.der().clone();

                fs::write(&cert_path, &cert_pem)
                    .map_err(|e| format!("failed to write {}: {e}", cert_path.display()))?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = fs::set_permissions(&cert_path, fs::Permissions::from_mode(0o644));
                }

                fs::write(&key_path, &key_pem)
                    .map_err(|e| format!("failed to write {}: {e}", key_path.display()))?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600));
                }

                (cert_pem, ca_cert_der, ca_signing_cert, ca_key)
            };

        write_ca_bundle(&bundle_path, &ca_cert_pem)?;
        let fingerprint_sha256 = sha256_colon_hex(ca_cert_der.as_ref());

        Ok(Arc::new(Self {
            ca_dir: ca_dir.to_path_buf(),
            cert_path,
            key_path,
            bundle_path,
            ca_cert_pem,
            ca_cert_der,
            ca_signing_cert,
            ca_key,
            fingerprint_sha256,
            leaf_cache: RwLock::new(HashMap::new()),
        }))
    }

    pub fn ca_dir(&self) -> &Path {
        &self.ca_dir
    }

    pub fn cert_path(&self) -> &Path {
        &self.cert_path
    }

    pub fn key_path(&self) -> &Path {
        &self.key_path
    }

    pub fn bundle_path(&self) -> &Path {
        &self.bundle_path
    }

    pub fn ca_cert_pem(&self) -> &str {
        &self.ca_cert_pem
    }

    pub fn ca_cert_der(&self) -> &CertificateDer<'static> {
        &self.ca_cert_der
    }

    pub fn fingerprint_sha256(&self) -> &str {
        &self.fingerprint_sha256
    }

    pub async fn server_config_for_host(&self, host: &str) -> Result<Arc<ServerConfig>, String> {
        let host_norm = normalize_host_for_cert(host);
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);

        {
            let cache = self.leaf_cache.read().await;
            if let Some(cached) = cache.get(&host_norm) {
                if cached.expires_at > now_unix + 3600 {
                    return Ok(cached.config.clone());
                }
            }
        }

        let leaf_key =
            KeyPair::generate().map_err(|e| format!("failed to generate leaf key: {e}"))?;
        let now_dt = OffsetDateTime::now_utc();
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::ExplicitNoCa;
        params.use_authority_key_identifier_extension = true;
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, host_norm.clone());
        params.distinguished_name = dn;
        params.not_before = now_dt - TimeDuration::minutes(5);
        params.not_after = now_dt + TimeDuration::hours(24);
        params.subject_alt_names = vec![if let Ok(ip) = host_norm.parse::<IpAddr>() {
            SanType::IpAddress(ip)
        } else {
            let dns = Ia5String::try_from(host_norm.clone())
                .map_err(|e| format!("invalid DNS host `{host_norm}`: {e}"))?;
            SanType::DnsName(dns)
        }];

        let leaf_cert = params
            .signed_by(&leaf_key, &self.ca_signing_cert, &self.ca_key)
            .map_err(|e| format!("failed to sign leaf cert for `{host_norm}`: {e}"))?;

        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));
        let mut server_cfg = ServerConfig::builder_with_provider(Arc::new(ring_crypto_provider()))
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("rustls protocol versions failed: {e}"))?
        .with_no_client_auth()
        .with_single_cert(
            vec![leaf_cert.der().clone(), self.ca_cert_der.clone()],
            key_der,
        )
        .map_err(|e| format!("failed to construct rustls ServerConfig: {e}"))?;
        server_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];

        let config = Arc::new(server_cfg);
        self.leaf_cache.write().await.insert(
            host_norm,
            CachedLeaf {
                config: config.clone(),
                expires_at: now_unix + 86_400,
            },
        );
        Ok(config)
    }
}

fn normalize_host_for_cert(host: &str) -> String {
    let trimmed = host.trim().to_ascii_lowercase();
    if let Some(stripped) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        return stripped.to_string();
    }
    trimmed
}

fn write_ca_bundle(bundle_path: &Path, ca_cert_pem: &str) -> Result<(), String> {
    let system_candidates = [
        "/etc/ssl/cert.pem",
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/ssl/ca-bundle.pem",
    ];
    let mut bundle = String::new();
    for path in system_candidates {
        if let Ok(sys_pem) = fs::read_to_string(path) {
            bundle.push_str(&sys_pem);
            if !bundle.ends_with('\n') {
                bundle.push('\n');
            }
            break;
        }
    }
    bundle.push_str("# KuroPass Local Proxy Root CA\n");
    bundle.push_str(ca_cert_pem);
    if !bundle.ends_with('\n') {
        bundle.push('\n');
    }
    fs::write(bundle_path, bundle)
        .map_err(|e| format!("failed to write CA bundle {}: {e}", bundle_path.display()))
}

fn sha256_colon_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::client::ClientConfig;
    use rustls::RootCertStore;
    use rustls_pki_types::ServerName;
    use tempfile::tempdir;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio_rustls::{TlsAcceptor, TlsConnector};

    #[tokio::test]
    async fn local_ca_persists_across_reloads_and_chains_leaf_certs() {
        let dir = tempdir().unwrap();
        let ca1 = LocalCa::load_or_create(dir.path()).unwrap();
        assert!(ca1.cert_path().is_file());
        assert!(ca1.key_path().is_file());
        assert!(ca1.bundle_path().is_file());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(ca1.key_path()).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let original_pem = fs::read_to_string(ca1.cert_path()).unwrap();
        let fp1 = ca1.fingerprint_sha256().to_string();
        drop(ca1);

        let ca2 = LocalCa::load_or_create(dir.path()).unwrap();
        assert_eq!(ca2.fingerprint_sha256(), fp1);

        let server_cfg = ca2.server_config_for_host("127.0.0.1").await.unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = TlsAcceptor::from(server_cfg).accept(tcp).await.unwrap();
            let mut buf = [0u8; 4];
            tls.read_exact(&mut buf).await.unwrap();
            tls.write_all(b"pong").await.unwrap();
            tls.shutdown().await.unwrap();
        });

        let mut root_store = RootCertStore::empty();
        let ca_der = CertificateDer::from_pem_slice(original_pem.as_bytes()).unwrap();
        root_store.add(ca_der).unwrap();

        let client_cfg = ClientConfig::builder_with_provider(Arc::new(ring_crypto_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(root_store)
        .with_no_client_auth();

        let connector = TlsConnector::from(Arc::new(client_cfg));
        let stream = TcpStream::connect(addr).await.unwrap();
        let server_name = ServerName::try_from("127.0.0.1").unwrap();
        let mut tls_client = connector.connect(server_name, stream).await.unwrap();
        tls_client.write_all(b"ping").await.unwrap();
        let mut reply = [0u8; 4];
        tls_client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"pong");
    }
}
