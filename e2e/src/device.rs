//! One device: its keys, its conversations and the rules for who may be in them.

use crate::identity::{key_name, safety_number, Cert, Trust, SIG};
use crate::store::{open, seal, Vault};
use anyhow::{anyhow, bail, ensure, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use openmls::prelude::{tls_codec::Deserialize as _, *};
use openmls_basic_credential::SignatureKeyPair;
use openmls_libcrux_crypto::CryptoProvider;
use openmls_memory_storage::MemoryStorage;
use openmls_traits::{crypto::OpenMlsCrypto, random::OpenMlsRand, OpenMlsProvider};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use zeroize::Zeroizing;

/// X25519 together with ML-KEM-768 (safe if either one holds), ChaCha20-Poly1305, SHA-256 and Ed25519.
pub const SUITE: Ciphersuite = Ciphersuite::MLS_256_XWING_CHACHA20POLY1305_SHA256_Ed25519;
/// Messages are filled up to a multiple of this, so their length says little.
const PADDING: usize = 256;
/// Late messages from this many earlier key generations can still be read; after that the keys are gone.
const PAST_EPOCHS: usize = 3;
const MAX_TEXT: usize = 16 * 1024;
const MAX_WIRE: usize = 4 * 1024 * 1024;
const KEEP_LINES: usize = 2000;
/// New keys after this many messages from this device, or this long.
const REKEY_MESSAGES: u64 = 100;
const REKEY_SECONDS: u64 = 7 * 86400;

struct Provider {
    crypto: CryptoProvider,
    storage: MemoryStorage,
}
impl OpenMlsProvider for Provider {
    type CryptoProvider = CryptoProvider;
    type RandProvider = CryptoProvider;
    type StorageProvider = MemoryStorage;
    fn storage(&self) -> &MemoryStorage { &self.storage }
    fn crypto(&self) -> &CryptoProvider { &self.crypto }
    fn rand(&self) -> &CryptoProvider { &self.crypto }
}

/// What a conversation is. It is part of the group's name, which MLS binds to every message.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Conversation {
    /// Between two people, lower-case names in alphabetical order.
    Direct(String, String),
    Channel(String),
}

impl Conversation {
    pub fn direct(a: &str, b: &str) -> Conversation {
        let (a, b) = (key_name(a), key_name(b));
        if a <= b { Conversation::Direct(a, b) } else { Conversation::Direct(b, a) }
    }
    fn prefix(&self) -> String {
        match self {
            Conversation::Direct(a, b) => format!("dm/{a}/{b}"),
            Conversation::Channel(c) => format!("ch/{c}"),
        }
    }
    fn parse(id: &[u8]) -> Result<Conversation> {
        let s = std::str::from_utf8(id)?;
        let p: Vec<&str> = s.split('/').collect();
        let c = match p.as_slice() {
            ["dm", a, b, r] if r.len() == 32 && a < b => Conversation::Direct((*a).into(), (*b).into()),
            ["ch", c, r] if r.len() == 32 && !c.is_empty() => Conversation::Channel((*c).into()),
            _ => bail!("unknown kind of conversation"),
        };
        ensure!(s.starts_with(&c.prefix()) && s == s.to_ascii_lowercase(), "malformed conversation name");
        Ok(c)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Line {
    pub from: String,
    pub device: String,
    pub text: String,
    pub sent: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Event {
    /// `missing`: how many of this device's earlier messages never arrived (lost, or held back by the server).
    Message { group: String, line: Line, missing: u64 },
    /// Someone changed who is in the conversation. Always shown to the user.
    Members { group: String, by: String, added: Vec<String>, removed: Vec<String> },
    /// This device was taken out of the conversation.
    Removed { group: String, by: String },
}

/// A change that has to be accepted by the server (first one wins) before this device uses it: then `confirm`, otherwise `discard`.
pub struct Commit {
    pub group: String,
    pub epoch: u64,
    pub message: Vec<u8>,
    pub welcome: Option<Vec<u8>>,
}

#[derive(Serialize, Deserialize, Default, Clone)]
struct GroupInfoLocal {
    sent: u64,
    since_rekey: u64,
    rekeyed: u64,
    /// The last message number seen from each device.
    seen: HashMap<String, u64>,
    lines: Vec<Line>,
    /// The newest key generation this device has been in. It never goes back, so no message key can be used twice.
    #[serde(default)]
    top: u64,
    /// The key generation this device came in with. It can't open anything older.
    #[serde(default)]
    joined: u64,
    /// Not in this conversation any more; only the old lines are kept.
    #[serde(default)]
    gone: bool,
}

#[derive(Serialize, Deserialize, Clone)]
struct State {
    user: String,
    account_public: Vec<u8>,
    account_secret: Vec<u8>,
    cert: Cert,
    trust: BTreeMap<String, Trust>,
    groups: HashMap<String, GroupInfoLocal>,
    storage: Vec<(String, String)>,
    /// Number of the last delivery from the server that was handled.
    #[serde(default)]
    inbox: u64,
}

/// What is inside a message, after decryption.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Inside {
    v: u8,
    n: u64,
    sent: u64,
    text: String,
}

pub struct Device {
    p: Provider,
    s: State,
    vault: Vault,
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}
fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
fn e(x: impl std::fmt::Debug) -> anyhow::Error {
    anyhow!("{x:?}")
}

/// Someone's account key isn't the one this device knows. Only the user can decide what to do about it.
#[derive(Debug)]
pub struct KeyChanged { pub user: String, key: Vec<u8> }
impl std::fmt::Display for KeyChanged {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result { write!(f, "KEY_CHANGED {}", self.user) }
}
impl std::error::Error for KeyChanged {}

const CODE_ABC: &[u8] = b"ABCDEFGHJKMNPQRSTUVWXYZ23456789";

fn recovery_key(user: &str, code: &str) -> Result<Zeroizing<[u8; 32]>> {
    let clean: String = code.chars().filter(|c| c.is_ascii_alphanumeric()).collect::<String>().to_ascii_uppercase();
    ensure!(clean.len() == 48 && clean.bytes().all(|b| CODE_ABC.contains(&b)), "the recovery key has 48 letters and digits");
    let mut out = Zeroizing::new([0u8; 32]);
    // The code is random (over 230 bits), so it needs no slow password hashing.
    hkdf::Hkdf::<sha2::Sha256>::new(Some(key_name(user).as_bytes()), clean.as_bytes()).expand(b"Stark NEXUS account backup v1", &mut *out).map_err(e)?;
    Ok(out)
}

impl Device {
    // ── making and opening a device ─────────────────────────────────────────

    /// A new account with its first device.
    pub fn create(path: &Path, key: [u8; 32], user: &str) -> Result<Device> {
        let crypto = CryptoProvider::new().map_err(e)?;
        let (secret, public) = crypto.signature_key_gen(SIG).map_err(e)?;
        Self::with_account(path, key, user, crypto, secret, public)
    }

    /// Another device for an account, from the sealed backup and the recovery key.
    pub fn recover(path: &Path, key: [u8; 32], user: &str, backup: &[u8], code: &str) -> Result<Device> {
        let crypto = CryptoProvider::new().map_err(e)?;
        let plain = open(&crypto, &*recovery_key(user, code)?, backup, key_name(user).as_bytes()).map_err(|_| anyhow!("the recovery key doesn't fit this account"))?;
        ensure!(plain.len() == 64, "damaged backup");
        let (secret, public) = plain.split_at(32);
        Self::with_account(path, key, user, crypto, secret.to_vec(), public.to_vec())
    }

    pub fn check_recovery(user: &str, backup: &[u8], code: &str) -> Result<()> {
        let crypto = CryptoProvider::new().map_err(e)?;
        open(&crypto, &*recovery_key(user, code)?, backup, key_name(user).as_bytes()).map(|_| ()).map_err(|_| anyhow!("the recovery key doesn't fit this account"))
    }

    fn with_account(path: &Path, key: [u8; 32], user: &str, crypto: CryptoProvider, secret: Vec<u8>, public: Vec<u8>) -> Result<Device> {
        let vault = Vault::new(path, key)?;
        ensure!(!vault.exists(), "this device already has encryption keys");
        let p = Provider { crypto, storage: MemoryStorage::default() };
        let device = SignatureKeyPair::new(SIG).map_err(e)?;
        device.store(p.storage()).map_err(e)?;
        let id = hex(&p.crypto.random_vec(8).map_err(e)?);
        let cert = Cert::issue(&p.crypto, &secret, user, &public, &id, device.public())?;
        let s = State { user: user.into(), account_public: public, account_secret: secret, cert, trust: BTreeMap::new(), groups: HashMap::new(), storage: vec![], inbox: 0 };
        let mut d = Device { p, s, vault };
        d.save()?;
        Ok(d)
    }

    pub fn open(path: &Path, key: [u8; 32]) -> Result<Device> {
        let vault = Vault::new(path, key)?;
        let crypto = CryptoProvider::new().map_err(e)?;
        let mut s: State = serde_json::from_slice(&vault.load(&crypto)?)?;
        let storage = MemoryStorage::default();
        {
            let mut m = storage.values.write().unwrap();
            for (k, v) in std::mem::take(&mut s.storage) {
                m.insert(B64.decode(k)?, B64.decode(v)?);
            }
        }
        Ok(Device { p: Provider { crypto, storage }, s, vault })
    }

    fn save(&mut self) -> Result<()> {
        self.s.storage = self.p.storage.values.read().unwrap().iter().map(|(k, v)| (B64.encode(k), B64.encode(v))).collect();
        let plain = Zeroizing::new(serde_json::to_vec(&self.s)?);
        self.s.storage.clear();
        self.vault.save(&self.p.crypto, &plain)
    }

    /// Everything happens completely or not at all, and is on disk before the caller gets anything to send.
    fn whole<T>(&mut self, f: impl FnOnce(&mut Self) -> Result<T>) -> Result<T> {
        let (keys, state) = (self.p.storage.values.read().unwrap().clone(), self.s.clone());
        let r = f(self).and_then(|t| self.save().map(|_| t));
        if r.is_err() {
            *self.p.storage.values.write().unwrap() = keys;
            self.s = state;
        }
        r
    }

    // ── the account ─────────────────────────────────────────────────────────

    pub fn user(&self) -> &str { &self.s.user }
    pub fn device_id(&self) -> &str { &self.s.cert.device_id }

    /// A new recovery key (shown once) and the backup the server may keep. The server can't open it.
    pub fn backup(&self) -> Result<(String, Vec<u8>)> {
        let mut code = String::new();
        while code.len() < 48 {
            for b in self.p.crypto.random_vec(64).map_err(e)? {
                // Rejection sampling keeps every character equally likely.
                if code.len() < 48 && (b as usize) < 256 - 256 % CODE_ABC.len() { code.push(CODE_ABC[b as usize % CODE_ABC.len()] as char); }
            }
        }
        let mut plain = Zeroizing::new(self.s.account_secret.clone());
        plain.extend(&self.s.account_public);
        let sealed = seal(&self.p.crypto, &*recovery_key(&self.s.user, &code)?, &plain, key_name(&self.s.user).as_bytes())?;
        let shown = code.as_bytes().chunks(6).map(|c| std::str::from_utf8(c).unwrap()).collect::<Vec<_>>().join("-");
        Ok((shown, sealed))
    }

    pub fn contacts(&self) -> impl Iterator<Item = &Trust> { self.s.trust.values() }

    pub fn safety_number(&self, user: &str) -> Result<String> {
        let t = self.s.trust.get(&key_name(user)).ok_or_else(|| anyhow!("no keys from {user} yet"))?;
        Ok(safety_number((&self.s.user, &self.s.account_public), (&t.user, &t.account_key)))
    }

    pub fn mark_verified(&mut self, user: &str) -> Result<()> {
        self.whole(|d| {
            let t = d.s.trust.get_mut(&key_name(user)).ok_or_else(|| anyhow!("no keys from {user} yet"))?;
            ensure!(t.offered.is_none(), "{user} has a new key; look at that first");
            t.verified = true;
            Ok(())
        })
    }

    /// The user decided to accept someone's new account key (a lost account, for example). It has to be verified again.
    pub fn accept_new_key(&mut self, user: &str) -> Result<()> {
        self.whole(|d| {
            let t = d.s.trust.get_mut(&key_name(user)).ok_or_else(|| anyhow!("no keys from {user} yet"))?;
            t.account_key = t.offered.take().ok_or_else(|| anyhow!("{user} has no new key"))?;
            t.verified = false;
            Ok(())
        })
    }

    /// Checks that a device really belongs to who it says, and that this is the account key we know.
    fn check(&mut self, credential: &Credential, signature_key: &[u8]) -> Result<Cert> {
        let basic = BasicCredential::try_from(credential.clone()).map_err(e)?;
        let c = Cert::from_bytes(basic.identity())?;
        c.verify(&self.p.crypto)?;
        ensure!(c.device_key == signature_key, "the device certificate belongs to another key");
        let name = key_name(&c.user);
        if name == key_name(&self.s.user) {
            ensure!(c.account_key == self.s.account_public, "someone tried to add a device to your account that isn't yours");
            return Ok(c);
        }
        match self.s.trust.get(&name) {
            Some(t) if t.account_key == c.account_key => {}
            Some(_) => return Err(KeyChanged { user: c.user, key: c.account_key }.into()),
            None => { self.s.trust.insert(name, Trust { user: c.user.clone(), account_key: c.account_key.clone(), verified: false, offered: None }); }
        }
        Ok(c)
    }

    /// Remembers a changed key so the user can be asked. Runs outside the undone operation.
    fn noting<T>(&mut self, f: impl FnOnce(&mut Self) -> Result<T>) -> Result<T> {
        let r = self.whole(f);
        if let Some(c) = r.as_ref().err().and_then(|x| x.downcast_ref::<KeyChanged>()) {
            let _ = self.whole(|d| { if let Some(t) = d.s.trust.get_mut(&key_name(&c.user)) { t.offered = Some(c.key.clone()); } Ok(()) });
        }
        r
    }

    // ── key packages (what others need to reach this device) ────────────────

    /// Key packages for the server: `count` that are used once, and one that is only used when they have run out.
    pub fn key_packages(&mut self, count: usize) -> Result<Vec<Vec<u8>>> {
        self.whole(|d| (0..=count).map(|i| {
            let mut b = KeyPackage::builder().leaf_node_capabilities(capabilities());
            if i == count { b = b.mark_as_last_resort(); }
            let bundle = b.build(SUITE, &d.p, &d.signer()?, d.credential()).map_err(e)?;
            MlsMessageOut::from(bundle.key_package().clone()).to_bytes().map_err(e)
        }).collect())
    }

    fn signer(&self) -> Result<SignatureKeyPair> {
        SignatureKeyPair::read(self.p.storage(), &self.s.cert.device_key, SIG).ok_or_else(|| anyhow!("this device's key is missing"))
    }
    fn credential(&self) -> CredentialWithKey {
        CredentialWithKey { credential: BasicCredential::new(self.s.cert.to_bytes()).into(), signature_key: self.s.cert.device_key.clone().into() }
    }

    fn read_package(&mut self, bytes: &[u8], user: &str) -> Result<KeyPackage> {
        let m = parse(bytes)?;
        let MlsMessageBodyIn::KeyPackage(k) = m.extract() else { bail!("not a key package") };
        let k = k.validate(self.p.crypto(), ProtocolVersion::Mls10).map_err(e)?;
        ensure!(k.ciphersuite() == SUITE, "the other device offers weaker encryption");
        let leaf = k.leaf_node();
        let (cred, key) = (leaf.credential().clone(), leaf.signature_key().as_slice().to_vec());
        let c = self.check(&cred, &key)?;
        ensure!(key_name(&c.user) == key_name(user), "the server gave keys for {} instead of {user}", c.user);
        Ok(k)
    }

    // ── conversations ───────────────────────────────────────────────────────

    pub fn start(&mut self, c: &Conversation) -> Result<String> {
        if let Conversation::Direct(a, b) = c { let me = key_name(&self.s.user); ensure!(a != b && (*a == me || *b == me), "not your conversation"); }
        self.whole(|d| {
            let id = format!("{}/{}", c.prefix(), hex(&d.p.crypto.random_vec(16).map_err(e)?));
            ensure!(Conversation::parse(id.as_bytes())? == *c, "that name can't be used");
            let cfg = MlsGroupCreateConfig::builder().ciphersuite(SUITE).wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY).padding_size(PADDING)
                .max_past_epochs(PAST_EPOCHS).use_ratchet_tree_extension(true).capabilities(capabilities()).build();
            MlsGroup::new_with_group_id(&d.p, &d.signer()?, &cfg, GroupId::from_slice(id.as_bytes()), d.credential()).map_err(e)?;
            d.s.groups.insert(id.clone(), GroupInfoLocal { rekeyed: now(), ..Default::default() });
            Ok(id)
        })
    }

    fn group(&self, id: &str) -> Result<MlsGroup> {
        MlsGroup::load(self.p.storage(), &GroupId::from_slice(id.as_bytes())).map_err(e)?.ok_or_else(|| anyhow!("no such conversation on this device"))
    }

    /// Counts deliveries, so nothing is handled twice. It is saved together with what the delivery changes.
    pub fn advance(&mut self, n: u64) -> bool {
        let new = n > self.s.inbox;
        if new { self.s.inbox = n; }
        new
    }

    fn leave_behind(&mut self, id: &str) -> Result<()> {
        if let Some(mut g) = MlsGroup::load(self.p.storage(), &GroupId::from_slice(id.as_bytes())).map_err(e)? { g.delete(self.p.storage()).map_err(e)?; }
        if let Some(l) = self.s.groups.get_mut(id) { l.gone = true; }
        Ok(())
    }
    /// Throws away the keys of a conversation and keeps the lines. The way back in is a new invitation.
    pub fn forget(&mut self, id: &str) -> Result<()> { self.whole(|d| d.leave_behind(id)) }

    /// Is this device in the conversation now?
    pub fn is_in(&self, id: &str) -> bool { self.s.groups.get(id).is_some_and(|l| !l.gone) }
    pub fn is_waiting(&self, id: &str) -> bool { self.is_in(id) && self.group(id).is_ok_and(|g| g.pending_commit().is_some()) }
    pub fn group_for(&self, c: &Conversation) -> Option<String> {
        self.s.groups.iter().filter(|(id, l)| !l.gone && Self::conversation(id).as_ref() == Some(c)).max_by_key(|(id, l)| (l.rekeyed, (*id).clone())).map(|(id, _)| id.clone())
    }
    pub fn conversation(id: &str) -> Option<Conversation> { Conversation::parse(id.as_bytes()).ok() }
    pub fn conversations(&self) -> Vec<Conversation> {
        let mut v: Vec<_> = self.s.groups.keys().filter_map(|i| Self::conversation(i)).collect();
        v.sort_by_key(|c| c.prefix());
        v.dedup();
        v
    }
    /// Every line kept on this device, oldest first.
    pub fn history(&self, c: &Conversation) -> Vec<Line> {
        let mut v: Vec<Line> = self.s.groups.iter().filter(|(id, _)| Self::conversation(id).as_ref() == Some(c)).flat_map(|(_, l)| l.lines.clone()).collect();
        v.sort_by_key(|l| l.sent);
        v
    }

    pub fn groups(&self) -> impl Iterator<Item = &String> { self.s.groups.keys() }
    pub fn epoch(&self, id: &str) -> Result<u64> { Ok(self.group(id)?.epoch().as_u64()) }
    pub fn lines(&self, id: &str) -> &[Line] { self.s.groups.get(id).map(|g| g.lines.as_slice()).unwrap_or(&[]) }

    /// Everyone who can read the conversation: name and device.
    pub fn members(&self, id: &str) -> Result<Vec<(String, String)>> {
        Ok(roster(&self.group(id)?)?.into_iter().map(|c| (c.user, c.device_id)).collect())
    }

    /// Checks every single member against the rules. Run after every change, before it counts.
    fn check_roster(&mut self, g: &MlsGroup) -> Result<()> {
        ensure!(g.ciphersuite() == SUITE, "weaker encryption");
        let conv = Conversation::parse(g.group_id().as_slice())?;
        let mut devices = std::collections::HashSet::new();
        for m in g.members().collect::<Vec<_>>() {
            let c = self.check(&m.credential, &m.signature_key)?;
            ensure!(devices.insert((key_name(&c.user), c.device_id.clone())), "the same device twice");
            if let Conversation::Direct(a, b) = &conv { let n = key_name(&c.user); ensure!(n == *a || n == *b, "{} doesn't belong in this private conversation", c.user); }
        }
        Ok(())
    }

    /// Adds devices. `packages`: who each key package is supposed to belong to, and the package from the server.
    pub fn add(&mut self, id: &str, packages: &[(&str, Vec<u8>)]) -> Result<Commit> {
        self.noting(|d| {
            let mut kps = Vec::new();
            for (user, b) in packages {
                kps.push(d.read_package(b, user)?);
                if let Conversation::Direct(x, y) = Conversation::parse(id.as_bytes())? { let n = key_name(user); ensure!(n == x || n == y, "{user} doesn't belong in this private conversation"); }
            }
            let mut g = d.group(id)?;
            ensure!(g.pending_commit().is_none(), "another change is waiting for the server");
            let epoch = g.epoch().as_u64();
            let (m, w, _) = g.add_members(&d.p, &d.signer()?, &kps).map_err(e)?;
            Ok(Commit { group: id.into(), epoch, message: m.to_bytes().map_err(e)?, welcome: Some(w.to_bytes().map_err(e)?) })
        })
    }

    /// Takes out devices (`device` None: all of that person's). The others get new keys, so the removed can't read on.
    pub fn remove(&mut self, id: &str, user: &str, device: Option<&str>) -> Result<Commit> {
        self.remove_many(id, &[(user, device)])
    }
    pub fn remove_many(&mut self, id: &str, who: &[(&str, Option<&str>)]) -> Result<Commit> {
        self.whole(|d| {
            let mut g = d.group(id)?;
            ensure!(g.pending_commit().is_none(), "another change is waiting for the server");
            let own = g.own_leaf_index();
            let mut gone = Vec::new();
            for m in g.members() {
                let c = cert_of(&m.credential)?;
                if who.iter().any(|(user, device)| key_name(&c.user) == key_name(user) && device.is_none_or(|x| x == c.device_id)) && m.index != own { gone.push(m.index); }
            }
            ensure!(!gone.is_empty(), "not in this conversation");
            if matches!(Conversation::parse(id.as_bytes())?, Conversation::Direct(..)) { ensure!(who.iter().all(|(u, _)| key_name(u) == key_name(&d.s.user)), "people can only take out their own devices here"); }
            let epoch = g.epoch().as_u64();
            let (m, _, _) = g.remove_members(&d.p, &d.signer()?, &gone).map_err(e)?;
            Ok(Commit { group: id.into(), epoch, message: m.to_bytes().map_err(e)?, welcome: None })
        })
    }

    /// New keys now and then heal a conversation if a device's keys were ever copied.
    pub fn needs_rekey(&self, id: &str) -> bool {
        self.s.groups.get(id).is_some_and(|g| g.since_rekey >= REKEY_MESSAGES || now().saturating_sub(g.rekeyed) >= REKEY_SECONDS)
    }
    pub fn rekey(&mut self, id: &str) -> Result<Commit> {
        self.whole(|d| {
            let mut g = d.group(id)?;
            ensure!(g.pending_commit().is_none(), "another change is waiting for the server");
            let epoch = g.epoch().as_u64();
            let b = g.self_update(&d.p, &d.signer()?, LeafNodeParameters::default()).map_err(e)?;
            Ok(Commit { group: id.into(), epoch, message: b.into_commit().to_bytes().map_err(e)?, welcome: None })
        })
    }

    /// The server accepted this device's change.
    pub fn confirm(&mut self, id: &str) -> Result<()> {
        self.noting(|d| {
            let mut g = d.group(id)?;
            ensure!(g.pending_commit().is_some(), "nothing to confirm");
            g.merge_pending_commit(&d.p).map_err(e)?;
            d.check_roster(&g)?;
            let l = d.s.groups.entry(id.into()).or_default();
            l.rekeyed = now();
            l.since_rekey = 0;
            l.top = g.epoch().as_u64();
            Ok(())
        })
    }

    /// Someone else's change came first. Handle that one, then try again.
    pub fn discard(&mut self, id: &str) -> Result<()> {
        self.whole(|d| d.group(id)?.clear_pending_commit(d.p.storage()).map_err(e))
    }

    /// Joins a conversation this device was invited to. Refused if anyone in it doesn't check out.
    pub fn join(&mut self, welcome: &[u8]) -> Result<Event> {
        self.noting(|d| {
            let MlsMessageBodyIn::Welcome(w) = parse(welcome)?.extract() else { bail!("not an invitation") };
            let cfg = MlsGroupJoinConfig::builder().wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY).padding_size(PADDING).max_past_epochs(PAST_EPOCHS).use_ratchet_tree_extension(true).build();
            let staged = StagedWelcome::new_from_welcome(&d.p, &cfg, w, None).map_err(e)?;
            let by = cert_of(staged.welcome_sender().map_err(e)?.credential())?.user;
            let (id, epoch) = (String::from_utf8(staged.group_context().group_id().as_slice().to_vec())?, staged.group_context().epoch().as_u64());
            if let Some(l) = d.s.groups.get(&id) {
                ensure!(l.gone, "already in this conversation");
                ensure!(epoch > l.top, "an old invitation");
            }
            let g = staged.into_group(&d.p).map_err(e)?;
            d.check_roster(&g)?;
            let me = key_name(&d.s.user);
            if let Conversation::Direct(a, b) = Conversation::parse(id.as_bytes())? { ensure!(a == me || b == me, "not your conversation"); }
            let added = roster(&g)?.into_iter().map(|c| c.user).collect::<std::collections::BTreeSet<_>>().into_iter().collect();
            let l = d.s.groups.entry(id.clone()).or_default();
            (l.rekeyed, l.since_rekey, l.top, l.joined, l.gone) = (now(), 0, epoch, epoch, false);
            l.seen.clear();
            Ok(Event::Members { group: id, by, added, removed: vec![] })
        })
    }

    /// Seals a message. It is saved here as well, because even the sender can't open it again.
    pub fn send(&mut self, id: &str, text: &str) -> Result<Vec<u8>> {
        ensure!(!text.is_empty() && text.len() <= MAX_TEXT, "messages can be 1 to {MAX_TEXT} bytes");
        self.whole(|d| {
            let mut g = d.group(id)?;
            ensure!(g.is_active(), "this device is no longer in the conversation");
            for c in roster(&g)? {
                if d.s.trust.get(&key_name(&c.user)).is_some_and(|t| t.offered.is_some()) { bail!("{} has a new key; look at that before you send more", c.user); }
            }
            let sent = now();
            let me = d.s.cert.clone();
            let l = d.s.groups.entry(id.into()).or_default();
            l.sent += 1;
            l.since_rekey += 1;
            let inside = serde_json::to_vec(&Inside { v: 1, n: l.sent, sent, text: text.into() })?;
            keep(l, Line { from: me.user, device: me.device_id, text: text.into(), sent });
            let m = g.create_message(&d.p, &d.signer()?, &inside).map_err(e)?;
            m.to_bytes().map_err(e)
        })
    }

    /// Was this written before this device was let in (by someone who hadn't heard about it yet)?
    pub fn from_before(&self, id: &str, bytes: &[u8]) -> bool {
        let Some(l) = self.s.groups.get(id) else { return false };
        parse(bytes).ok().and_then(|m| m.try_into_protocol_message().ok()).is_some_and(|m| m.group_id().as_slice() == id.as_bytes() && m.epoch().as_u64() < l.joined)
    }

    /// Opens one message or change from the server. Anything that breaks the rules changes nothing.
    pub fn receive(&mut self, id: &str, bytes: &[u8]) -> Result<Event> {
        self.noting(|d| {
            let m = parse(bytes)?.try_into_protocol_message().map_err(e)?;
            ensure!(m.group_id().as_slice() == id.as_bytes(), "the server mixed up two conversations");
            let mut g = d.group(id)?;
            let done = g.process_message(&d.p, m).map_err(e)?;
            ensure!(matches!(done.sender(), Sender::Member(_)), "only members can send here");
            let from = cert_of(done.credential())?;
            match done.into_content() {
                ProcessedMessageContent::ApplicationMessage(a) => {
                    let i: Inside = serde_json::from_slice(&a.into_bytes())?;
                    ensure!(i.v == 1 && i.text.len() <= MAX_TEXT, "unknown message format");
                    let l = d.s.groups.entry(id.into()).or_default();
                    let last = l.seen.get(&from.device_id).copied();
                    let missing = last.map_or(0, |x| i.n.saturating_sub(x + 1));
                    l.seen.insert(from.device_id.clone(), last.unwrap_or(0).max(i.n));
                    let line = Line { from: from.user, device: from.device_id, text: i.text, sent: i.sent };
                    keep(l, line.clone());
                    Ok(Event::Message { group: id.into(), line, missing })
                }
                ProcessedMessageContent::StagedCommitMessage(c) => {
                    let conv = Conversation::parse(id.as_bytes())?;
                    ensure!(c.queued_proposals().all(|p| matches!(p.proposal(), Proposal::Add(_) | Proposal::Remove(_))), "that change isn't allowed");
                    let before = roster(&g)?;
                    let gone_me = c.self_removed();
                    g.merge_staged_commit(&d.p, *c).map_err(e)?;
                    let after = if gone_me { before.iter().filter(|c| c.device_id != d.s.cert.device_id).cloned().collect() } else { d.check_roster(&g)?; roster(&g)? };
                    let diff = |a: &[Cert], b: &[Cert]| a.iter().filter(|x| !b.contains(x)).map(|x| x.user.clone()).collect::<Vec<_>>();
                    let (added, removed) = (diff(&after, &before), diff(&before, &after));
                    if matches!(conv, Conversation::Direct(..)) { ensure!(removed.iter().all(|u| key_name(u) == key_name(&from.user)), "{} tried to remove someone else's device", from.user); }
                    d.s.groups.entry(id.into()).or_default().top = g.epoch().as_u64();
                    if gone_me { d.leave_behind(id)?; return Ok(Event::Removed { group: id.into(), by: from.user }); }
                    Ok(Event::Members { group: id.into(), by: from.user, added, removed })
                }
                _ => bail!("that kind of message isn't used here"),
            }
        })
    }
}

fn keep(l: &mut GroupInfoLocal, line: Line) {
    l.lines.push(line);
    if l.lines.len() > KEEP_LINES { l.lines.remove(0); }
}
fn capabilities() -> Capabilities {
    Capabilities::builder().ciphersuites(vec![SUITE]).credentials(vec![CredentialType::Basic]).extensions(vec![ExtensionType::LastResort]).build()
}
fn cert_of(c: &Credential) -> Result<Cert> {
    Cert::from_bytes(BasicCredential::try_from(c.clone()).map_err(e)?.identity())
}
fn roster(g: &MlsGroup) -> Result<Vec<Cert>> {
    g.members().map(|m| cert_of(&m.credential)).collect()
}
fn parse(b: &[u8]) -> Result<MlsMessageIn> {
    ensure!(b.len() <= MAX_WIRE, "the message is too large");
    MlsMessageIn::tls_deserialize_exact(b).map_err(e)
}
