use std::io;

use aes::Aes128;
use cipher::{generic_array::GenericArray, BlockDecrypt, BlockEncrypt, KeyInit};
use rsa::pkcs1v15::{Signature, SigningKey, VerifyingKey};
use rsa::pkcs8::{DecodePrivateKey, DecodePublicKey};
use rsa::sha2::Sha256;
use rsa::signature::{RandomizedSigner, SignatureEncoding, Verifier};
use rsa::{RsaPrivateKey, RsaPublicKey};
use sha2::Digest;

pub fn pairing_key(salt: &[u8], pin: &str) -> [u8; 16] {
    let mut hash = Sha256::new();
    hash.update(salt);
    hash.update(pin.as_bytes());
    let digest = hash.finalize();
    let mut key = [0_u8; 16];
    key.copy_from_slice(&digest[..16]);
    key
}

pub fn aes_ecb_encrypt(key: &[u8; 16], data: &[u8]) -> io::Result<Vec<u8>> {
    aes_ecb(key, data, true)
}

pub fn aes_ecb_decrypt(key: &[u8; 16], data: &[u8]) -> io::Result<Vec<u8>> {
    aes_ecb(key, data, false)
}

fn aes_ecb(key: &[u8; 16], data: &[u8], encrypt: bool) -> io::Result<Vec<u8>> {
    if data.is_empty() || data.len() % 16 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "AES-ECB payload must be a multiple of 16 bytes",
        ));
    }
    let cipher = Aes128::new(key.into());
    let mut output = data.to_vec();
    for chunk in output.chunks_exact_mut(16) {
        let block = GenericArray::from_mut_slice(chunk);
        if encrypt {
            cipher.encrypt_block(block);
        } else {
            cipher.decrypt_block(block);
        }
    }
    Ok(output)
}

pub fn sha256(parts: &[&[u8]]) -> Vec<u8> {
    let mut hash = Sha256::new();
    for part in parts {
        hash.update(part);
    }
    hash.finalize().to_vec()
}

pub fn sign256(key_der: &[u8], data: &[u8]) -> io::Result<Vec<u8>> {
    let private_key = RsaPrivateKey::from_pkcs8_der(key_der)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    let signing_key = SigningKey::<Sha256>::new(private_key);
    Ok(signing_key
        .sign_with_rng(&mut rand::rngs::OsRng, data)
        .to_bytes()
        .to_vec())
}

pub fn verify256(spki_der: &[u8], data: &[u8], signature: &[u8]) -> bool {
    let Ok(public_key) = RsaPublicKey::from_public_key_der(spki_der) else {
        return false;
    };
    let Ok(parsed) = Signature::try_from(signature) else {
        return false;
    };
    VerifyingKey::<Sha256>::new(public_key)
        .verify(data, &parsed)
        .is_ok()
}

pub fn x509_signature(cert_der: &[u8]) -> io::Result<Vec<u8>> {
    let mut offset = 0;
    let outer = der_expect(cert_der, &mut offset, 0x30)?;
    let mut inner = 0;
    let _tbs = der_skip(outer, &mut inner)?;
    let _alg = der_skip(outer, &mut inner)?;
    let bits = der_expect(outer, &mut inner, 0x03)?;
    if bits.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "certificate signature is empty",
        ));
    }
    Ok(bits[1..].to_vec())
}

pub fn x509_spki(cert_der: &[u8]) -> io::Result<Vec<u8>> {
    let mut offset = 0;
    let outer = der_expect(cert_der, &mut offset, 0x30)?;
    let mut inner = 0;
    let tbs = der_expect(outer, &mut inner, 0x30)?;
    let mut cursor = 0;
    if tbs.first() == Some(&0xa0) {
        let _ = der_skip(tbs, &mut cursor)?;
    }
    let _serial = der_skip(tbs, &mut cursor)?;
    let _signature = der_skip(tbs, &mut cursor)?;
    let _issuer = der_skip(tbs, &mut cursor)?;
    let _validity = der_skip(tbs, &mut cursor)?;
    let _subject = der_skip(tbs, &mut cursor)?;
    Ok(der_tlv(tbs, &mut cursor)?.to_vec())
}

pub fn is_pairing_pin(value: &str) -> bool {
    value.len() == 4 && value.bytes().all(|byte| byte.is_ascii_digit())
}

fn der_len(data: &[u8]) -> io::Result<(usize, usize)> {
    let Some(&first) = data.first() else {
        return Err(der_error("truncated DER length"));
    };
    if first < 0x80 {
        return Ok((first as usize, 1));
    }
    let count = (first & 0x7f) as usize;
    if count == 0 || count > 4 || data.len() < 1 + count {
        return Err(der_error("invalid DER length"));
    }
    let mut length = 0_usize;
    for byte in &data[1..=count] {
        length = (length << 8) | usize::from(*byte);
    }
    Ok((length, 1 + count))
}

fn der_tlv<'a>(data: &'a [u8], offset: &mut usize) -> io::Result<&'a [u8]> {
    if *offset >= data.len() {
        return Err(der_error("truncated DER value"));
    }
    let start = *offset;
    *offset += 1;
    let (length, n) = der_len(&data[*offset..])?;
    *offset += n;
    if *offset + length > data.len() {
        return Err(der_error("truncated DER value"));
    }
    *offset += length;
    Ok(&data[start..*offset])
}

fn der_skip<'a>(data: &'a [u8], offset: &mut usize) -> io::Result<&'a [u8]> {
    let tlv = der_tlv(data, offset)?;
    let mut inner = 1;
    let (length, n) = der_len(&tlv[inner..])?;
    inner += n;
    Ok(&tlv[inner..inner + length])
}

fn der_expect<'a>(data: &'a [u8], offset: &mut usize, tag: u8) -> io::Result<&'a [u8]> {
    if data.get(*offset) != Some(&tag) {
        return Err(der_error("unexpected DER tag"));
    }
    der_skip(data, offset)
}

fn der_error(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::{aes_ecb_decrypt, aes_ecb_encrypt, pairing_key};

    #[test]
    fn pairing_roundtrip() {
        let key = pairing_key(b"salt-bytes-here!", "1234");
        let encrypted = aes_ecb_encrypt(&key, b"challenge-data!!").unwrap();
        let decrypted = aes_ecb_decrypt(&key, &encrypted).unwrap();
        assert_eq!(decrypted, b"challenge-data!!");
    }
}
