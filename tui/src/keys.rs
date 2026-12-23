//! Where this device's encryption keys are kept: a sealed file, opened by a key in the computer's keychain or by a passphrase.
//! There is no third way: if neither works, the program stops.

use anyhow::{bail, ensure, Context, Result};
use rand::RngCore;
use std::io::Write;
use std::path::{Path, PathBuf};

pub struct Place {
    pub file: PathBuf,
    salt: PathBuf,
    #[cfg_attr(not(any(target_os = "macos", windows)), allow(dead_code))]
    name: String,
}

impl Place {
    pub fn new(folder: &Path, url: &str, user: &str) -> Result<Place> {
        let clean: String = url.trim_end_matches("/ws").chars().map(|c| if c.is_ascii_alphanumeric() || c == '.' { c.to_ascii_lowercase() } else { '_' }).collect();
        ensure!(nexus_proto::valid_username(user), "the server gave a name that can't be used");
        let name = format!("{clean}-{}", user.to_ascii_lowercase());
        std::fs::create_dir_all(folder)?;
        #[cfg(unix)]
        std::fs::set_permissions(folder, std::os::unix::fs::PermissionsExt::from_mode(0o700))?;
        Ok(Place { file: folder.join(format!("{name}.keys")), salt: folder.join(format!("{name}.salt")), name })
    }

    pub fn exists(&self) -> bool { self.file.exists() }

    /// The key that opens the file. `new`: make one.
    pub fn key(&self, new: bool, use_passphrase: bool) -> Result<[u8; 32]> {
        if (new && use_passphrase) || (!new && self.salt.exists()) || !cfg!(any(target_os = "macos", windows)) {
            return self.from_passphrase(new);
        }
        #[cfg(any(target_os = "macos", windows))]
        {
            let entry = keyring::Entry::new("Stark NEXUS", &self.name)?;
            if new {
                let mut k = [0u8; 32];
                rand::rngs::OsRng.fill_bytes(&mut k);
                entry.set_secret(&k).context("saving the key in the keychain (start with --key-passphrase to use a passphrase instead)")?;
                let _ = std::fs::remove_file(&self.salt);
                return Ok(k);
            }
            let k = entry.get_secret().context("reading the key from the keychain")?;
            return k.try_into().map_err(|_| anyhow::anyhow!("the key in the keychain is damaged"));
        }
        #[allow(unreachable_code)]
        { bail!("no place for the key") }
    }

    fn from_passphrase(&self, new: bool) -> Result<[u8; 32]> {
        let pass = rpassword::prompt_password(if new { "Choose a passphrase for this device (at least 12 characters): " } else { "Passphrase for this device: " })?;
        let salt = if new {
            ensure!(pass.chars().count() >= 12, "use at least 12 characters; a few random words work well");
            ensure!(rpassword::prompt_password("The same again: ")? == pass, "the passphrases do not match");
            let mut s = [0u8; 16];
            rand::rngs::OsRng.fill_bytes(&mut s);
            std::fs::File::create(&self.salt)?.write_all(&s)?;
            s.to_vec()
        } else {
            std::fs::read(&self.salt).context("the file that belongs to the passphrase is missing")?
        };
        derive(&pass, &salt)
    }
}

fn derive(pass: &str, salt: &[u8]) -> Result<[u8; 32]> {
    let mut k = [0u8; 32];
    let p = argon2::Params::new(64 * 1024, 3, 1, Some(32)).map_err(|e| anyhow::anyhow!("{e}"))?;
    argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, p).hash_password_into(pass.as_bytes(), salt, &mut k).map_err(|e| anyhow::anyhow!("{e}"))?;
    Ok(k)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn places_and_passphrases() {
        let d = std::env::temp_dir().join(format!("nexus-keys-{}", std::process::id()));
        let p = Place::new(&d, "wss://chat.example.com:8/ws", "Ada").unwrap();
        assert_eq!(p.file.file_name().unwrap(), "wss___chat.example.com_8-ada.keys");
        assert!(Place::new(&d, "x", "../../evil").is_err());
        assert_eq!(derive("a b c", b"0123456789abcdef").unwrap(), derive("a b c", b"0123456789abcdef").unwrap());
        assert_ne!(derive("a b c", b"0123456789abcdef").unwrap(), derive("a b d", b"0123456789abcdef").unwrap());
        std::fs::remove_dir_all(d).ok();
    }
}
