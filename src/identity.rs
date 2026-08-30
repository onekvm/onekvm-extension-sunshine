use std::{
    env, fs, io,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::Arc,
};

use rand::RngCore;
use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair};
use rsa::pkcs8::{EncodePrivateKey, LineEnding};
use rsa::RsaPrivateKey;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::ServerConfig;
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
        fs::create_dir_all(root)?;
        let path = root.join(IDENTITY_FILE);
        match fs::read(&path) {
            Ok(data) => Self::decode(&data),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                let identity = Self::generate()?;
                identity.store(&path)?;
                Ok(identity)
            }
            Err(error) => Err(error),
        }
    }

    pub fn tls_config(&self) -> io::Result<Arc<ServerConfig>> {
        let cert = CertificateDer::from(self.cert_der.clone());
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.key_der.clone()));
        let config = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        Ok(Arc::new(config))
    }

    pub fn paired_count(&self) -> io::Result<usize> {
        Ok(load_clients()?.certs.len())
    }

    pub fn is_paired(&self, uniqueid: &str, client_cert_pem: Option<&str>) -> io::Result<bool> {
        let _ = uniqueid;
        let clients = load_clients()?;
        if let Some(cert) = client_cert_pem {
            return Ok(clients.certs.iter().any(|stored| stored == cert));
        }
        Ok(!clients.certs.is_empty())
    }

    pub fn pair_client(&self, cert_pem: String) -> io::Result<()> {
        let mut clients = load_clients()?;
        if !clients.certs.iter().any(|stored| stored == &cert_pem) {
            clients.certs.push(cert_pem);
        }
        save_clients(&clients)
    }

    pub fn unpair_all(&self) -> io::Result<()> {
        save_clients(&PairedClients::default())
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
        let root = data_root();
        let paired = self.paired_count()?;
        let data = serde_json::to_vec_pretty(&serde_json::json!({
            "unique_id": self.unique_id,
            "pairing_pin": pairing_pin,
            "paired_clients": paired,
        }))
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        write_file(&root.join(SETTINGS_OUTPUT_FILE), &data, 0o640)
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
        let stored: StoredIdentity = serde_json::from_slice(data)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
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

    fn store(&self, path: &Path) -> io::Result<()> {
        let key_pem = pem_block("PRIVATE KEY", &self.key_der);
        let stored = StoredIdentity {
            unique_id: self.unique_id.clone(),
            cert_pem: self.cert_pem.clone(),
            key_pem,
        };
        let data = serde_json::to_vec_pretty(&stored)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        write_file(path, &data, 0o600)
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
    let path = data_root().join(CLIENTS_FILE);
    match fs::read(&path) {
        Ok(data) => serde_json::from_slice(&data)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(PairedClients::default()),
        Err(error) => Err(error),
    }
}

fn save_clients(clients: &PairedClients) -> io::Result<()> {
    let data = serde_json::to_vec_pretty(clients)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    write_file(&data_root().join(CLIENTS_FILE), &data, 0o600)
}

fn data_root() -> PathBuf {
    env::var_os("ONEKVM_EXTENSION_DATA")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/data/onekvm/app-data/sunshine"))
}

fn write_file(path: &Path, data: &[u8], mode: u32) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut options = fs::OpenOptions::new();
    options.create(true).write(true).truncate(true).mode(mode);
    let mut file = options.open(path)?;
    use std::io::Write;
    file.write_all(data)?;
    file.sync_all()?;
    let mut permissions = file.metadata()?.permissions();
    permissions.set_mode(mode);
    file.set_permissions(permissions)?;
    Ok(())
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
