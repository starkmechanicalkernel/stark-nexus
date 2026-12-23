//! One sealed file per device. The key comes from the caller (the computer's keychain) and is never written here.
//!
//! The file is always written before anything leaves the device: sending first and crashing could use the same message key twice.

use anyhow::{anyhow, bail, ensure, Context, Result};
use openmls_traits::{crypto::OpenMlsCrypto, random::OpenMlsRand, types::AeadType};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

const MAGIC: &[u8] = b"STARK-NEXUS-E2E-1";
const AEAD: AeadType = AeadType::ChaCha20Poly1305;

pub struct Vault {
    path: PathBuf,
    key: Zeroizing<[u8; 32]>,
    _lock: File,
}

pub fn seal<C: OpenMlsCrypto + OpenMlsRand>(c: &C, key: &[u8], plain: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    let nonce = c.random_vec(12).map_err(|_| anyhow!("no randomness"))?;
    let mut out = nonce.clone();
    out.extend(c.aead_encrypt(AEAD, key, plain, &nonce, aad)?);
    Ok(out)
}

pub fn open<C: OpenMlsCrypto>(c: &C, key: &[u8], sealed: &[u8], aad: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    ensure!(sealed.len() >= 28, "the sealed data is too short");
    Ok(Zeroizing::new(c.aead_decrypt(AEAD, key, &sealed[12..], &sealed[..12], aad).map_err(|_| anyhow!("wrong key, or the data was changed"))?))
}

impl Vault {
    /// Two programs using the same keys at once would reuse message keys, so the file is locked while it is open.
    pub fn new(path: &Path, key: [u8; 32]) -> Result<Vault> {
        let mut o = OpenOptions::new();
        o.create(true).truncate(false).write(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
        let lock = o.open(path.with_extension("lock")).with_context(|| format!("opening {}", path.display()))?;
        if lock.try_lock().is_err() {
            bail!("the encryption keys are in use by another running copy of the program");
        }
        Ok(Vault { path: path.into(), key: Zeroizing::new(key), _lock: lock })
    }

    pub fn exists(&self) -> bool {
        self.path.exists()
    }

    pub fn load<C: OpenMlsCrypto>(&self, c: &C) -> Result<Zeroizing<Vec<u8>>> {
        let all = std::fs::read(&self.path)?;
        let sealed = all.strip_prefix(MAGIC).ok_or_else(|| anyhow!("not a Stark NEXUS key file"))?;
        open(c, &*self.key, sealed, MAGIC)
    }

    pub fn save<C: OpenMlsCrypto + OpenMlsRand>(&self, c: &C, plain: &[u8]) -> Result<()> {
        let tmp = self.path.with_extension("new");
        let mut o = OpenOptions::new();
        o.create(true).truncate(true).write(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
        let mut f = o.open(&tmp)?;
        f.write_all(MAGIC)?;
        f.write_all(&seal(c, &*self.key, plain, MAGIC)?)?;
        f.sync_all()?;
        std::fs::rename(&tmp, &self.path)?;
        #[cfg(unix)]
        if let Some(d) = self.path.parent().filter(|d| !d.as_os_str().is_empty()) {
            File::open(d)?.sync_all()?;
        }
        Ok(())
    }
}
