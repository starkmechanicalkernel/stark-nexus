//! People and devices. Every person has one account key; every device has its own key, signed by the account key. A server can
//! therefore not add a device of its own to someone's account.

use anyhow::{bail, ensure, Result};
use openmls_traits::{crypto::OpenMlsCrypto, types::SignatureScheme};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};

pub const SIG: SignatureScheme = SignatureScheme::ED25519;
const CERT_LABEL: &[u8] = b"Stark NEXUS device certificate v1";

/// "This device belongs to this person", signed with the person's account key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Cert {
    pub user: String,
    pub account_key: Vec<u8>,
    pub device_id: String,
    pub device_key: Vec<u8>,
    pub signature: Vec<u8>,
}

/// Every field with its length first, so two different certificates can never give the same bytes.
fn framed(label: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for p in std::iter::once(&label).chain(parts) {
        out.extend((p.len() as u32).to_be_bytes());
        out.extend(*p);
    }
    out
}

/// Names are compared without upper and lower case, like on the server.
pub fn key_name(user: &str) -> String {
    user.to_ascii_lowercase()
}

impl Cert {
    fn signed_bytes(user: &str, account_key: &[u8], device_id: &str, device_key: &[u8]) -> Vec<u8> {
        framed(CERT_LABEL, &[user.as_bytes(), account_key, device_id.as_bytes(), device_key])
    }

    pub fn issue(crypto: &impl OpenMlsCrypto, account_secret: &[u8], user: &str, account_key: &[u8], device_id: &str, device_key: &[u8]) -> Result<Cert> {
        let signature = crypto.sign(SIG, &Self::signed_bytes(user, account_key, device_id, device_key), account_secret)?;
        let c = Cert { user: user.into(), account_key: account_key.to_vec(), device_id: device_id.into(), device_key: device_key.to_vec(), signature };
        c.verify(crypto)?;
        Ok(c)
    }

    pub fn verify(&self, crypto: &impl OpenMlsCrypto) -> Result<()> {
        ensure!((2..=24).contains(&self.user.len()) && self.user.chars().all(|c| c.is_ascii_alphanumeric() || "_-.".contains(c)), "the certificate has an invalid name");
        ensure!(self.device_id.len() == 16 && self.device_id.chars().all(|c| c.is_ascii_hexdigit()), "the certificate has an invalid device id");
        ensure!(self.account_key.len() == 32 && self.device_key.len() == 32, "the certificate has an invalid key");
        let bytes = Self::signed_bytes(&self.user, &self.account_key, &self.device_id, &self.device_key);
        if crypto.verify_signature(SIG, &bytes, &self.account_key, &self.signature).is_err() {
            bail!("the device certificate for {} is not signed by their account", self.user);
        }
        Ok(())
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("certificate")
    }
    pub fn from_bytes(b: &[u8]) -> Result<Cert> {
        ensure!(b.len() < 4096, "the certificate is too long");
        Ok(serde_json::from_slice(b)?)
    }
}

/// What this device knows about another person's account key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Trust {
    pub user: String,
    pub account_key: Vec<u8>,
    /// The two people compared safety numbers.
    pub verified: bool,
    /// The server showed another key for this person. Nothing is sent or accepted with it until the user says so.
    pub offered: Option<Vec<u8>>,
}

fn digits(user: &str, key: &[u8]) -> String {
    let start = framed(b"Stark NEXUS safety number v1", &[key_name(user).as_bytes(), key]);
    let mut h = Sha512::digest(&start).to_vec();
    for _ in 0..5200 {
        let mut d = Sha512::new();
        d.update(&h);
        d.update(&start);
        h = d.finalize().to_vec();
    }
    h[..30].chunks(5).map(|c| format!("{:05}", c.iter().fold(0u64, |n, b| n << 8 | u64::from(*b)) % 100_000)).collect::<Vec<_>>().join(" ")
}

/// 60 digits that are the same on both sides when nobody is in between. Compare them in person or on a call.
pub fn safety_number(a: (&str, &[u8]), b: (&str, &[u8])) -> String {
    let (x, y) = if key_name(a.0) <= key_name(b.0) { (a, b) } else { (b, a) };
    format!("{} {}", digits(x.0, x.1), digits(y.0, y.1))
}
