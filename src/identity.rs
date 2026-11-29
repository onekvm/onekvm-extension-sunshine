use std::{
    env, fs,
    io::{self, Write},
    os::{fd::AsRawFd, unix::fs::OpenOptionsExt},
    path::{Path, PathBuf},
    sync::Arc,
};

use rand::RngCore;
use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair};
use rsa::pkcs8::{EncodePrivateKey, LineEnding};
use rsa::RsaPrivateKey;
use rustls::{
    client::danger::HandshakeSignatureValid,
    crypto::{self, WebPkiSupportedAlgorithms},
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, UnixTime},
    server::danger::{ClientCertVerified, ClientCertVerifier},
    CertificateError, DigitallySignedStruct, Error, ServerConfig, SignatureScheme,
};
use serde::{Deserialize, Serialize};

const IDENTITY_FILE: &str = "identity.json";
const SETTINGS_OUTPUT_FILE: &str = "settings-output.json";
const CLIENTS_FILE: &str = "paired-clients.json";

#[derive(Clone)]
pub struct HostIdentity {
    pub unique_id: String,
    pub cert_der: Vec<u8>,
    pub cert_pem: String,
    key_der: Vec<u8>,
}

#[derive(Deserialize, Serialize)]
struct StoredIdentity {
    unique_id: String,
    cert_pem: String,
    key_pem: String,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
struct PairedClients {
    certs: Vec<String>,
}

impl HostIdentity {
    pub fn load() -> io::Result<Self> {
        let root = data_root();
        Self::load_from(&root)
    }

    pub fn load_from(root: &Path) -> io::Result<Self> {
        let path = root.join(IDENTITY_FILE);
        if let Some(identity) = read_optional(&path)? {
            return Self::decode(&identity);
        }

        // Key generation can outlast the manager's write window on C906.
        let identity = Self::generate()?;
        let data = identity.encode()?;
        crate::userdata::write(|| {
            fs::create_dir_all(root)?;
            let directory = lock_directory(root)?;
            if let Some(existing) = read_optional(&path)? {
                return Self::decode(&existing);
            }
            replace_file(&path, &data, 0o600, Some(&directory))?;
            Ok(identity)
        })
    }

    pub fn stored_unique_id() -> io::Result<String> {
        Ok(decode_json::<StoredIdentity>(&fs::read(data_root().join(IDENTITY_FILE))?)?.unique_id)
    }

    pub fn tls_config(&self) -> io::Result<Arc<ServerConfig>> {
        let cert = CertificateDer::from(self.cert_der.clone());
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.key_der.clone()));
        let provider = Arc::new(crypto::ring::default_provider());
        let verifier = PairedClientVerifier(provider.signature_verification_algorithms);
        let mut config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(io::Error::other)?
            .with_client_cert_verifier(Arc::new(verifier))
            .with_single_cert(vec![cert], key)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        // Each HTTPS request must prove possession of a currently paired key.
        config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
        config.send_tls13_tickets = 0;
        Ok(Arc::new(config))
    }

    pub fn paired_count(&self) -> io::Result<usize> {
        Ok(load_clients()?.certs.len())
    }

    pub fn pair_client(&self, cert_pem: String) -> io::Result<()> {
        update_clients(|clients| {
            if clients.certs.contains(&cert_pem) {
                return false;
            }
            clients.certs.push(cert_pem);
            true
        })
    }

    pub fn unpair_all(&self) -> io::Result<()> {
        update_clients(|clients| {
            let changed = !clients.certs.is_empty();
            clients.certs.clear();
            changed
        })
    }

    pub fn certificate_signature(&self) -> io::Result<Vec<u8>> {
        crate::crypto::x509_signature(&self.cert_der)
    }

    pub fn sign256(&self, data: &[u8]) -> io::Result<Vec<u8>> {
        crate::crypto::sign256(&self.key_der, data)
    }

    pub fn verify_client_secret(cert_pem: &str, secret: &[u8], signature: &[u8]) -> io::Result<bool> {
        let der = rustls_pemfile_certs(cert_pem)?;
        let spki = crate::crypto::x509_spki(&der)?;
        Ok(crate::crypto::verify256(&spki, secret, signature))
    }

    pub fn client_certificate_signature(cert_pem: &str) -> io::Result<Vec<u8>> {
        crate::crypto::x509_signature(&rustls_pemfile_certs(cert_pem)?)
    }

    pub fn publish_settings(&self, pairing_pin: &str) -> io::Result<()> {
        let path = env::var_os("ONEKVM_EXTENSION_SETTINGS_OUTPUT")
            .map(PathBuf::from)
            .or_else(|| {
                env::var_os("ONEKVM_EXTENSION_SOCKET")
                    .map(|path| PathBuf::from(path).join(SETTINGS_OUTPUT_FILE))
            })
            .unwrap_or_else(|| data_root().join(SETTINGS_OUTPUT_FILE));
        let paired = self.paired_count()?;
        let data = encode_json(&serde_json::json!({
            "unique_id": self.unique_id,
            "pairing_pin": pairing_pin,
            "paired_clients": paired,
        }))?;
        if read_optional(&path)?.as_deref() == Some(data.as_slice()) {
            return Ok(());
        }
        replace_file(&path, &data, 0o640, None)
    }

    fn generate() -> io::Result<Self> {
        let mut random = rand::thread_rng();
        let mut unique = [0_u8; 8];
        random.fill_bytes(&mut unique);
        let rsa = RsaPrivateKey::new(&mut random, 2048)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        let key_pem = rsa
            .to_pkcs8_pem(LineEnding::LF)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        let key_pair = KeyPair::from_pem(key_pem.as_str())
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        let mut params = CertificateParams::new(Vec::<String>::new())
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        params.distinguished_name = DistinguishedName::new();
        params
            .distinguished_name
            .push(DnType::CommonName, "OneKVM Sunshine");
        let certificate = params
            .self_signed(&key_pair)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        Ok(Self {
            unique_id: hex::encode(unique).to_uppercase(),
            cert_der: certificate.der().to_vec(),
            cert_pem: certificate.pem(),
            key_der: key_pair.serialize_der(),
        })
    }

    fn decode(data: &[u8]) -> io::Result<Self> {
        let stored: StoredIdentity = decode_json(data)?;
        let key_pair = KeyPair::from_pem(&stored.key_pem)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        let certs = rustls_pemfile_certs(&stored.cert_pem)?;
        if stored.unique_id.len() != 16
            || !stored
                .unique_id
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit())
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "stored Sunshine unique ID must be 16 hex characters",
            ));
        }
        Ok(Self {
            unique_id: stored.unique_id,
            cert_der: certs,
            cert_pem: stored.cert_pem,
            key_der: key_pair.serialize_der(),
        })
    }

    fn encode(&self) -> io::Result<Vec<u8>> {
        let key_pem = pem_block("PRIVATE KEY", &self.key_der);
        let stored = StoredIdentity {
            unique_id: self.unique_id.clone(),
            cert_pem: self.cert_pem.clone(),
            key_pem,
        };
        encode_json(&stored)
    }
}

#[derive(Debug)]
struct PairedClientVerifier(WebPkiSupportedAlgorithms);

impl ClientCertVerifier for PairedClientVerifier {
    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        cert: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        let clients = load_clients().map_err(|_| Error::General("cannot read paired clients".into()))?;
        if clients.certs.iter().any(|pem| {
            rustls_pemfile_certs(pem).is_ok_and(|der| der == cert.as_ref())
        }) {
            Ok(ClientCertVerified::assertion())
        } else {
            Err(Error::InvalidCertificate(CertificateError::UnknownIssuer))
        }
    }

    fn verify_tls12_signature(
        &self, message: &[u8], cert: &CertificateDer<'_>, signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        crypto::verify_tls12_signature(message, cert, signed, &self.0)
    }

    fn verify_tls13_signature(
        &self, message: &[u8], cert: &CertificateDer<'_>, signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        crypto::verify_tls13_signature(message, cert, signed, &self.0)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.supported_schemes()
    }
}

fn rustls_pemfile_certs(pem: &str) -> io::Result<Vec<u8>> {
    let mut der = Vec::new();
    let mut in_body = false;
    for line in pem.lines() {
        if line.contains("BEGIN CERTIFICATE") {
            in_body = true;
            continue;
        }
        if line.contains("END CERTIFICATE") {
            break;
        }
        if in_body {
            der.push(line.trim());
        }
    }
    let joined = der.join("");
    hex_or_base64_der(&joined)
}

fn hex_or_base64_der(value: &str) -> io::Result<Vec<u8>> {
    let compact: String = value.chars().filter(|ch| !ch.is_whitespace()).collect();
    if compact.bytes().all(|byte| byte.is_ascii_hexdigit()) && compact.len() % 2 == 0 {
        return hex::decode(compact)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error));
    }
    base64_decode(&compact)
}

fn base64_decode(value: &str) -> io::Result<Vec<u8>> {
    fn decode_char(value: u8) -> Option<u8> {
        match value {
            b'A'..=b'Z' => Some(value - b'A'),
            b'a'..=b'z' => Some(value - b'a' + 26),
            b'0'..=b'9' => Some(value - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let bytes: Vec<u8> = value.bytes().filter(|byte| *byte != b'=').collect();
    if bytes.len() % 4 == 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid certificate encoding",
        ));
    }
    let mut output = Vec::with_capacity(bytes.len() / 4 * 3);
    for chunk in bytes.chunks(4) {
        let mut values = [0_u8; 4];
        for (index, byte) in chunk.iter().enumerate() {
            values[index] = decode_char(*byte).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid certificate encoding")
            })?;
        }
        output.push((values[0] << 2) | (values[1] >> 4));
        if chunk.len() > 2 {
            output.push((values[1] << 4) | (values[2] >> 2));
        }
        if chunk.len() > 3 {
            output.push((values[2] << 6) | values[3]);
        }
    }
    Ok(output)
}

pub(crate) fn pem_block(kind: &str, der: &[u8]) -> String {
    let mut body = String::new();
    let encoded = base64_encode(der);
    for chunk in encoded.as_bytes().chunks(64) {
        body.push_str(std::str::from_utf8(chunk).unwrap());
        body.push('\n');
    }
    format!("-----BEGIN {kind}-----\n{body}-----END {kind}-----\n")
}

fn base64_encode(data: &[u8]) -> String {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut output = String::new();
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let triple = (b0 << 16) | (b1 << 8) | b2;
        output.push(TABLE[((triple >> 18) & 63) as usize] as char);
        output.push(TABLE[((triple >> 12) & 63) as usize] as char);
        if chunk.len() > 1 {
            output.push(TABLE[((triple >> 6) & 63) as usize] as char);
        } else {
            output.push('=');
        }
        if chunk.len() > 2 {
            output.push(TABLE[(triple & 63) as usize] as char);
        } else {
            output.push('=');
        }
    }
    output
}

fn load_clients() -> io::Result<PairedClients> {
    match read_optional(&data_root().join(CLIENTS_FILE))? {
        Some(data) => decode_json(&data),
        None => Ok(PairedClients::default()),
    }
}

fn update_clients(update: impl FnOnce(&mut PairedClients) -> bool) -> io::Result<()> {
    let root = data_root();
    let directory = lock_directory(&root)?;
    let mut clients = load_clients()?;
    if !update(&mut clients) {
        return Ok(());
    }
    let data = encode_json(&clients)?;
    crate::userdata::write(|| replace_file(&root.join(CLIENTS_FILE), &data, 0o600, Some(&directory)))
}

fn data_root() -> PathBuf {
    env::var_os("ONEKVM_EXTENSION_DATA")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/data/onekvm/app-data/sunshine"))
}

fn read_optional(path: &Path) -> io::Result<Option<Vec<u8>>> {
    match fs::read(path) {
        Ok(data) => Ok(Some(data)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn decode_json<T: serde::de::DeserializeOwned>(data: &[u8]) -> io::Result<T> {
    serde_json::from_slice(data).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}

fn encode_json(value: &impl Serialize) -> io::Result<Vec<u8>> {
    serde_json::to_vec_pretty(value).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}

fn lock_directory(path: &Path) -> io::Result<fs::File> {
    let directory = fs::File::open(path)?;
    loop {
        if unsafe { libc::flock(directory.as_raw_fd(), libc::LOCK_EX) } == 0 {
            return Ok(directory);
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

fn replace_file(path: &Path, data: &[u8], mode: u32, durable: Option<&fs::File>) -> io::Result<()> {
    let suffix = rand::thread_rng().next_u64();
    let temporary_path = path.with_extension(format!("tmp-{suffix:016x}"));
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&temporary_path)?;
    let result = (|| {
        file.write_all(data)?;
        if durable.is_some() {
            file.sync_all()?;
        }
        drop(file);
        fs::rename(&temporary_path, path)?;
        if let Some(directory) = durable {
            directory.sync_all()?;
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(temporary_path);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::HostIdentity;
    use crate::crypto;

    #[test]
    fn signs_and_parses_generated_certificate() {
        let dir = std::env::temp_dir().join(format!(
            "onekvm-sunshine-identity-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let identity = HostIdentity::load_from(&dir).unwrap();
        let signature = identity.certificate_signature().unwrap();
        assert!(!signature.is_empty());
        let spki = crypto::x509_spki(&identity.cert_der).unwrap();
        let secret = [9_u8; 16];
        let signed = identity.sign256(&secret).unwrap();
        assert!(crypto::verify256(&spki, &secret, &signed));
        assert!(!crypto::verify256(&spki, b"other-data", &signed));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
