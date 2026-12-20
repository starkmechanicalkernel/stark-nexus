//! Encryption at rest.
//!
//! The master key is derived with Argon2id from the operator's passphrase, a random salt stored in
//! the database, and a random key file kept next to it. All three are needed: the passphrase is never
//! stored, so a copy of the disk alone is unreadable. Text (usernames, messages, descriptions) is
//! sealed with AES-256-GCM; usernames are also looked up by an HMAC so they can stay encrypted.

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{anyhow, bail, Context, Result};
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use hmac::{Hmac, Mac};
use rand::{rngs::OsRng, RngCore};
use sha2::{Digest, Sha256};
use std::path::Path;

pub struct Vault {
    key: [u8; 32],
}

/// Argon2id with 64 MiB memory: strong, and still fine on a 1 GB server.
fn kdf() -> Argon2<'static> {
    Argon2::new(Algorithm::Argon2id, Version::V0x13, Params::new(64 * 1024, 3, 1, Some(32)).expect("params"))
}

/// Cheaper Argon2id for passkey secrets, which are long random strings (not human passwords).
fn passkey_hasher() -> Argon2<'static> {
    Argon2::new(Algorithm::Argon2id, Version::V0x13, Params::new(19 * 1024, 2, 1, None).expect("params"))
}

impl Vault {
    pub fn derive(passphrase: &str, salt: &[u8], key_file: &[u8]) -> Result<Vault> {
        let mut full_salt = salt.to_vec();
        full_salt.extend_from_slice(key_file);
        let mut key = [0u8; 32];
        kdf()
            .hash_password_into(passphrase.as_bytes(), &full_salt, &mut key)
            .map_err(|e| anyhow!("key derivation failed: {e}"))?;
        Ok(Vault { key })
    }

    pub fn seal(&self, plain: &str) -> Vec<u8> {
        let cipher = Aes256Gcm::new_from_slice(&self.key).expect("key length");
        let mut nonce = [0u8; 12];
        OsRng.fill_bytes(&mut nonce);
        let mut out = nonce.to_vec();
        out.extend(cipher.encrypt(Nonce::from_slice(&nonce), plain.as_bytes()).expect("encrypt"));
        out
    }

    pub fn open(&self, blob: &[u8]) -> Result<String> {
        if blob.len() < 12 + 16 {
            bail!("ciphertext too short");
        }
        let cipher = Aes256Gcm::new_from_slice(&self.key).expect("key length");
        let plain = cipher
            .decrypt(Nonce::from_slice(&blob[..12]), &blob[12..])
            .map_err(|_| anyhow!("wrong passphrase or key file, or damaged data"))?;
        Ok(String::from_utf8(plain)?)
    }

    /// Keyed lookup value for a username (case-insensitive).
    pub fn name_tag(&self, username: &str) -> String {
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&self.key).expect("hmac key");
        mac.update(b"user:");
        mac.update(username.to_ascii_lowercase().as_bytes());
        hex::encode(mac.finalize().into_bytes())
    }
}

pub fn random_bytes(n: usize) -> Vec<u8> {
    let mut b = vec![0u8; n];
    OsRng.fill_bytes(&mut b);
    b
}

/// Random string from an alphabet without look-alike characters (no 0/O, 1/I/L).
pub fn random_code(len: usize) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHJKMNPQRSTUVWXYZ23456789";
    let mut out = String::with_capacity(len);
    let mut buf = [0u8; 1];
    while out.len() < len {
        OsRng.fill_bytes(&mut buf);
        // Rejection sampling keeps every character equally likely.
        if (buf[0] as usize) < 256 - (256 % ALPHABET.len()) {
            out.push(ALPHABET[buf[0] as usize % ALPHABET.len()] as char);
        }
    }
    out
}

pub fn sha256_hex(s: &str) -> String {
    hex::encode(Sha256::digest(s.as_bytes()))
}

pub fn hash_passkey_secret(secret: &str) -> Result<String> {
    let salt = SaltString::generate(&mut OsRng);
    Ok(passkey_hasher()
        .hash_password(secret.as_bytes(), &salt)
        .map_err(|e| anyhow!("hash failed: {e}"))?
        .to_string())
}

pub fn verify_passkey_secret(secret: &str, stored: &str) -> bool {
    match PasswordHash::new(stored) {
        Ok(h) => passkey_hasher().verify_password(secret.as_bytes(), &h).is_ok(),
        Err(_) => false,
    }
}

/// Reads the key file, or creates it (64 random bytes, owner-only permissions) when `create` is set.
pub fn load_key_file(path: &Path, create: bool) -> Result<Vec<u8>> {
    if !path.exists() {
        if !create {
            bail!("key file {} not found (run `nexus-server init` first)", path.display());
        }
        let bytes = random_bytes(64);
        std::fs::write(path, &bytes).with_context(|| format!("writing {}", path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        }
        return Ok(bytes);
    }
    let bytes = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    if bytes.len() < 32 {
        bail!("key file {} is too short or damaged", path.display());
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_open_and_wrong_key() {
        let v = Vault::derive("correct horse", b"saltsaltsaltsalt", b"keyfilekeyfilekeyfile").unwrap();
        let blob = v.seal("hello");
        assert_eq!(v.open(&blob).unwrap(), "hello");
        let w = Vault::derive("wrong horse", b"saltsaltsaltsalt", b"keyfilekeyfilekeyfile").unwrap();
        assert!(w.open(&blob).is_err());
        assert_eq!(v.name_tag("Ada"), v.name_tag("ada"));
    }

    #[test]
    fn passkeys_and_codes() {
        let h = hash_passkey_secret("SECRET123").unwrap();
        assert!(verify_passkey_secret("SECRET123", &h));
        assert!(!verify_passkey_secret("SECRET124", &h));
        let c = random_code(12);
        assert_eq!(c.len(), 12);
        assert!(!c.contains('0') && !c.contains('O'));
    }
}
