//! End-to-end encrypted conversations, seen from the server: it passes sealed messages on, keeps them until every device has
//! them, and makes sure changes to a conversation happen one at a time. It can't read anything, and clients don't trust it.

use crate::db::{now, Db, User};
use crate::hub::{Hub, Out};
use anyhow::Result;
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use nexus_proto::*;
use rusqlite::{params, OptionalExtension};
use std::collections::{HashMap, HashSet};
use std::sync::Mutex;
use std::time::{Duration, Instant};

const MAX_DEVICES: i64 = 10;
const MAX_PACKAGES: i64 = 100;
const MAX_PACKAGE: usize = 16 * 1024;
/// A device that hasn't fetched its messages for this long has to be invited again.
const KEEP_QUEUE: i64 = 30 * 86400;
const MAX_QUEUE: i64 = 20_000;
/// How long one device gets to bring a conversation up to date before another one is asked.
const HELP_WAIT: Duration = Duration::from_secs(10);

pub const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS e2e_devices (
  user_id TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
  device  TEXT NOT NULL,
  created INTEGER NOT NULL,
  seen    INTEGER NOT NULL,
  PRIMARY KEY (user_id, device)
);
CREATE TABLE IF NOT EXISTS e2e_packages (
  id      INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id TEXT NOT NULL,
  device  TEXT NOT NULL,
  last    INTEGER NOT NULL,
  data    BLOB NOT NULL,
  FOREIGN KEY (user_id, device) REFERENCES e2e_devices(user_id, device) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS e2e_packages_device ON e2e_packages(user_id, device, last);
CREATE TABLE IF NOT EXISTS e2e_groups (
  tag      TEXT PRIMARY KEY,
  conv_tag TEXT UNIQUE NOT NULL,
  name_e   BLOB NOT NULL,
  epoch    INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS e2e_members (
  tag     TEXT NOT NULL REFERENCES e2e_groups(tag) ON DELETE CASCADE,
  user_id TEXT NOT NULL,
  device  TEXT NOT NULL,
  name_e  BLOB NOT NULL,
  stale   INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (tag, user_id, device)
);
CREATE INDEX IF NOT EXISTS e2e_members_user ON e2e_members(user_id, device);
CREATE TABLE IF NOT EXISTS e2e_queue (
  id      INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id TEXT NOT NULL,
  device  TEXT NOT NULL,
  group_e BLOB NOT NULL,
  kind    INTEGER NOT NULL,
  data    BLOB NOT NULL,
  ts      INTEGER NOT NULL,
  FOREIGN KEY (user_id, device) REFERENCES e2e_devices(user_id, device) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS e2e_queue_device ON e2e_queue(user_id, device, id);
CREATE TABLE IF NOT EXISTS e2e_backups (
  user_id TEXT PRIMARY KEY REFERENCES users(user_id) ON DELETE CASCADE,
  data    BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS e2e_subs (
  channel TEXT NOT NULL REFERENCES channels(name) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
  PRIMARY KEY (channel, user_id)
);
"#;

#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Dev {
    uid: String,
    name: String,
    device: String,
}

struct Member {
    dev: Dev,
    stale: bool,
}

/// One delivery, ready to be sent to the device if it is connected.
pub struct Delivery {
    to: Dev,
    msg: ServerMsg,
}

/// Who was asked to help with which conversation. Kept in memory only.
#[derive(Default)]
pub struct Helpers {
    asked: HashMap<String, (u64, Instant)>,
    open: HashSet<String>,
    /// Keys already taken out for an invitation that hasn't happened yet.
    claimed: HashMap<(String, String, String), Vec<u8>>,
}
pub type HelpersCell = Mutex<Helpers>;

impl Db {
    fn tag(&self, group: &str) -> String { self.vault.name_tag(&format!("e2e group {group}")) }
    fn conv_tag(&self, t: &Talk) -> String {
        self.vault.name_tag(&match t { Talk::Direct(a, b) => format!("e2e dm {a}/{b}"), Talk::Channel(c) => format!("e2e ch {c}") })
    }

    fn device_seen(&self, uid: &str, device: &str) -> Result<Option<usize>> {
        let known = self.conn.execute("UPDATE e2e_devices SET seen = ?3 WHERE user_id = ?1 AND device = ?2", params![uid, device, now()])? > 0;
        if !known {
            let n: i64 = self.conn.query_row("SELECT COUNT(*) FROM e2e_devices WHERE user_id = ?1", params![uid], |r| r.get(0))?;
            if n >= MAX_DEVICES { return Ok(None); }
            self.conn.execute("INSERT INTO e2e_devices (user_id, device, created, seen) VALUES (?1, ?2, ?3, ?3)", params![uid, device, now()])?;
        }
        let left: i64 = self.conn.query_row("SELECT COUNT(*) FROM e2e_packages WHERE user_id = ?1 AND device = ?2 AND last = 0", params![uid, device], |r| r.get(0))?;
        let has_last: bool = self.conn.query_row("SELECT EXISTS (SELECT 1 FROM e2e_packages WHERE user_id = ?1 AND device = ?2 AND last = 1)", params![uid, device], |r| r.get(0))?;
        Ok(Some(if has_last { left as usize } else { 0 }))
    }

    fn put_packages(&self, uid: &str, device: &str, items: &[Vec<u8>], last: &[u8]) -> Result<()> {
        let t = self.conn.unchecked_transaction()?;
        t.execute("DELETE FROM e2e_packages WHERE user_id = ?1 AND device = ?2 AND last = 1", params![uid, device])?;
        t.execute("INSERT INTO e2e_packages (user_id, device, last, data) VALUES (?1, ?2, 1, ?3)", params![uid, device, last])?;
        for i in items { t.execute("INSERT INTO e2e_packages (user_id, device, last, data) VALUES (?1, ?2, 0, ?3)", params![uid, device, i])?; }
        t.execute("DELETE FROM e2e_packages WHERE user_id = ?1 AND device = ?2 AND last = 0 AND id NOT IN (SELECT id FROM e2e_packages WHERE user_id = ?1 AND device = ?2 AND last = 0 ORDER BY id DESC LIMIT ?3)", params![uid, device, MAX_PACKAGES])?;
        t.commit()?;
        Ok(())
    }

    /// Takes out one key package. Every one is given out once, except the last.
    fn claim(&self, uid: &str, device: &str) -> Result<Option<Vec<u8>>> {
        let r: Option<(i64, bool, Vec<u8>)> = self.conn.query_row("SELECT id, last, data FROM e2e_packages WHERE user_id = ?1 AND device = ?2 ORDER BY last, id LIMIT 1", params![uid, device], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).optional()?;
        let Some((id, last, data)) = r else { return Ok(None) };
        if !last { self.conn.execute("DELETE FROM e2e_packages WHERE id = ?1", params![id])?; }
        Ok(Some(data))
    }

    fn epoch(&self, group: &str) -> Result<Option<u64>> {
        Ok(self.conn.query_row("SELECT epoch FROM e2e_groups WHERE tag = ?1", params![self.tag(group)], |r| r.get::<_, i64>(0)).optional()?.map(|v| v as u64))
    }

    fn start_group(&self, group: &str, talk: &Talk, me: &Dev) -> Result<bool> {
        let t = self.conn.unchecked_transaction()?;
        let tag = self.tag(group);
        let new = t.execute("INSERT OR IGNORE INTO e2e_groups (tag, conv_tag, name_e, epoch) VALUES (?1, ?2, ?3, 0)", params![tag, self.conv_tag(talk), self.vault.seal(group)])? > 0;
        if new { self.add_member(&tag, me)?; }
        t.commit()?;
        Ok(new)
    }
    fn add_member(&self, tag: &str, d: &Dev) -> Result<()> {
        self.conn.execute("INSERT OR REPLACE INTO e2e_members (tag, user_id, device, name_e, stale) VALUES (?1, ?2, ?3, ?4, 0)", params![tag, d.uid, d.device, self.vault.seal(&d.name)])?;
        Ok(())
    }

    fn members(&self, group: &str) -> Result<Vec<Member>> {
        let mut q = self.conn.prepare("SELECT user_id, device, name_e, stale FROM e2e_members WHERE tag = ?1")?;
        let rows = q.query_map(params![self.tag(group)], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, Vec<u8>>(2)?, r.get::<_, bool>(3)?)))?.collect::<rusqlite::Result<Vec<_>>>()?;
        rows.into_iter().map(|(uid, device, n, stale)| Ok(Member { dev: Dev { uid, name: self.vault.open(&n)?, device }, stale })).collect()
    }

    /// The conversations a device is in, or everything its owner is in or should be in.
    fn groups_of(&self, uid: &str, device: Option<&str>) -> Result<Vec<String>> {
        let mut q = self.conn.prepare("SELECT DISTINCT g.name_e FROM e2e_groups g JOIN e2e_members m ON m.tag = g.tag WHERE m.user_id = ?1 AND (?2 IS NULL OR m.device = ?2) AND m.stale = 0")?;
        let rows = q.query_map(params![uid, device], |r| r.get::<_, Vec<u8>>(0))?.collect::<rusqlite::Result<Vec<_>>>()?;
        rows.iter().map(|n| self.vault.open(n)).collect()
    }
    fn group_of(&self, t: &Talk) -> Result<Option<String>> {
        let n: Option<Vec<u8>> = self.conn.query_row("SELECT name_e FROM e2e_groups WHERE conv_tag = ?1", params![self.conv_tag(t)], |r| r.get(0)).optional()?;
        n.map(|n| self.vault.open(&n)).transpose()
    }
    fn drop_group(&self, group: &str) -> Result<()> {
        self.conn.execute("DELETE FROM e2e_groups WHERE tag = ?1", params![self.tag(group)])?;
        Ok(())
    }

    fn devices_with_keys(&self, u: &User) -> Result<Vec<Dev>> {
        let mut q = self.conn.prepare("SELECT device FROM e2e_devices d WHERE user_id = ?1 AND EXISTS (SELECT 1 FROM e2e_packages p WHERE p.user_id = d.user_id AND p.device = d.device)")?;
        let rows = q.query_map(params![u.id], |r| r.get::<_, String>(0))?.collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows.into_iter().map(|device| Dev { uid: u.id.clone(), name: u.name.clone(), device }).collect())
    }

    pub fn subscribe(&self, channel: &str, uid: &str, on: bool) -> Result<()> {
        let q = if on { "INSERT OR IGNORE INTO e2e_subs (channel, user_id) VALUES (?1, ?2)" } else { "DELETE FROM e2e_subs WHERE channel = ?1 AND user_id = ?2" };
        self.conn.execute(q, params![channel, uid])?;
        Ok(())
    }
    pub fn subscriptions(&self, uid: &str) -> Result<HashSet<String>> {
        let mut q = self.conn.prepare("SELECT channel FROM e2e_subs WHERE user_id = ?1")?;
        let r = q.query_map(params![uid], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?;
        Ok(r)
    }

    /// What has to change before the right devices are in: who to add and who to take out.
    fn wanted(&self, group: &str, talk: &Talk) -> Result<(Vec<Dev>, Vec<Dev>)> {
        let members = self.members(group)?;
        let mut should: Vec<Dev> = Vec::new();
        let mut gone: Vec<Dev> = Vec::new();
        match talk {
            Talk::Channel(c) => {
                let ids: Vec<String> = self.conn.prepare("SELECT user_id FROM e2e_subs WHERE channel = ?1")?.query_map(params![c], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?;
                for id in ids {
                    if self.sanction(&id, "ban")?.is_some() { continue; }
                    if let Some(u) = self.user_by_id(&id)? { should.extend(self.devices_with_keys(&u)?); }
                }
                gone.extend(members.iter().filter(|m| m.stale || !should.iter().any(|s| s.uid == m.dev.uid && s.device == m.dev.device)).map(|m| m.dev.clone()));
            }
            Talk::Direct(a, b) => {
                let (a, b) = (self.user_by_name(a)?, self.user_by_name(b)?);
                if let (Some(a), Some(b)) = (&a, &b) {
                    if !self.is_blocked(&a.id, &b.id)? && !self.is_blocked(&b.id, &a.id)? {
                        should.extend(self.devices_with_keys(a)?);
                        should.extend(self.devices_with_keys(b)?);
                    }
                }
                for m in &members {
                    let there: bool = self.conn.query_row("SELECT EXISTS (SELECT 1 FROM e2e_devices WHERE user_id = ?1 AND device = ?2)", params![m.dev.uid, m.dev.device], |r| r.get(0))?;
                    if !there { gone.push(m.dev.clone()); }
                }
            }
        }
        should.retain(|s| !members.iter().any(|m| m.dev.uid == s.uid && m.dev.device == s.device));
        Ok((should, gone))
    }

    /// Sealed messages have the name of the conversation on the outside, so they are encrypted once more on the disk.
    fn queue(&self, to: &Dev, group: &str, kind: Kind, data: &[u8]) -> Result<Option<Delivery>> {
        let n = self.conn.execute("INSERT INTO e2e_queue (user_id, device, group_e, kind, data, ts) SELECT ?1, ?2, ?3, ?4, ?5, ?6 WHERE EXISTS (SELECT 1 FROM e2e_devices WHERE user_id = ?1 AND device = ?2)",
            params![to.uid, to.device, self.vault.seal(group), kind.as_i64(), self.vault.seal(&B64.encode(data)), now()])?;
        if n == 0 { return Ok(None); }
        let n = self.conn.last_insert_rowid() as u64;
        Ok(Some(Delivery { to: to.clone(), msg: ServerMsg::Relay { n, group: group.into(), kind, data: B64.encode(data) } }))
    }

    /// Accepts a change if it builds on the newest version. All or nothing.
    fn commit(&self, group: &str, me: &Dev, epoch: u64, message: &[u8], welcome: Option<&[u8]>, added: &[Dev], removed: &[Dev]) -> Result<Option<Vec<Delivery>>> {
        let t = self.conn.unchecked_transaction()?;
        let tag = self.tag(group);
        if t.execute("UPDATE e2e_groups SET epoch = epoch + 1 WHERE tag = ?1 AND epoch = ?2", params![tag, epoch as i64])? == 0 { return Ok(None); }
        let mut out = Vec::new();
        for m in self.members(group)?.iter().filter(|m| !m.stale) {
            let mine = m.dev.uid == me.uid && m.dev.device == me.device;
            out.extend(self.queue(&m.dev, group, if mine { Kind::Accepted } else { Kind::Commit }, if mine { b"" } else { message })?);
        }
        for d in removed { t.execute("DELETE FROM e2e_members WHERE tag = ?1 AND user_id = ?2 AND device = ?3", params![tag, d.uid, d.device])?; }
        for d in added {
            self.add_member(&tag, d)?;
            if let Some(w) = welcome { out.extend(self.queue(d, group, Kind::Welcome, w)?); }
        }
        t.commit()?;
        Ok(Some(out))
    }

    fn waiting(&self, me: &Dev) -> Result<Vec<ServerMsg>> {
        let mut q = self.conn.prepare("SELECT id, group_e, kind, data FROM e2e_queue WHERE user_id = ?1 AND device = ?2 ORDER BY id")?;
        let rows = q.query_map(params![me.uid, me.device], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?, r.get::<_, i64>(2)?, r.get::<_, Vec<u8>>(3)?)))?.collect::<rusqlite::Result<Vec<_>>>()?;
        rows.into_iter().map(|(n, g, k, d)| Ok(ServerMsg::Relay { n: n as u64, group: self.vault.open(&g)?, kind: Kind::from_i64(k), data: self.vault.open(&d)? })).collect()
    }
    fn ack(&self, me: &Dev, n: u64) -> Result<()> {
        self.conn.execute("DELETE FROM e2e_queue WHERE user_id = ?1 AND device = ?2 AND id <= ?3", params![me.uid, me.device, n as i64])?;
        Ok(())
    }

    /// Devices that have been away too long: throws away what waited and marks them for a new invitation.
    pub fn e2e_clean(&self) -> Result<()> {
        let mut q = self.conn.prepare("SELECT user_id, device FROM e2e_queue GROUP BY user_id, device HAVING MIN(ts) < ?1 OR COUNT(*) > ?2")?;
        let late = q.query_map(params![now() - KEEP_QUEUE, MAX_QUEUE], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?.collect::<rusqlite::Result<Vec<_>>>()?;
        for (uid, device) in late {
            let me = Dev { uid: uid.clone(), name: String::new(), device: device.clone() };
            let groups = self.groups_of(&uid, Some(&device))?;
            let t = self.conn.unchecked_transaction()?;
            t.execute("DELETE FROM e2e_queue WHERE user_id = ?1 AND device = ?2", params![uid, device])?;
            for g in groups { self.lost(&me, &g)?; self.queue(&me, &g, Kind::Reset, b"")?; }
            t.commit()?;
        }
        Ok(())
    }

    /// A device lost its place. In a channel the others invite it again; a private conversation starts afresh.
    fn lost(&self, me: &Dev, group: &str) -> Result<Vec<Delivery>> {
        let mut out = Vec::new();
        if let Some(Talk::Direct(..)) = Talk::of(group) {
            for m in self.members(group)? {
                if m.dev.uid != me.uid || m.dev.device != me.device { out.extend(self.queue(&m.dev, group, Kind::Reset, b"")?); }
            }
            self.drop_group(group)?;
        } else {
            self.conn.execute("UPDATE e2e_members SET stale = 1 WHERE tag = ?1 AND user_id = ?2 AND device = ?3", params![self.tag(group), me.uid, me.device])?;
        }
        Ok(out)
    }
}

fn b64(s: &str) -> Option<Vec<u8>> { B64.decode(s).ok().filter(|v| !v.is_empty()) }

impl Hub {
    fn deliver(&self, list: Vec<Delivery>) {
        let conns = self.conns.lock().unwrap();
        for d in list {
            for c in conns.values().filter(|c| c.synced && c.device.as_deref() == Some(&d.to.device) && c.user.as_ref().is_some_and(|u| u.id == d.to.uid)) {
                let _ = c.tx.send(Out::Frame(serde_json::to_string(&d.msg).expect("serialize")));
            }
        }
    }

    /// Asks one connected device to bring a conversation up to date, if it needs it.
    fn help(&self, group: &str, now_please: bool) {
        let Some(talk) = Talk::of(group) else { return };
        // Lock order everywhere: db, then helpers, then connections.
        let db = self.db.lock().unwrap();
        let mut h = self.helpers.lock().unwrap();
        let (Ok(Some(epoch)), Ok((add, remove)), Ok(members)) = (db.epoch(group), db.wanted(group, &talk), db.members(group)) else { h.open.remove(group); return };
        if add.is_empty() && remove.is_empty() { h.open.remove(group); h.asked.remove(group); return; }
        let fine: Vec<&Member> = members.iter().filter(|m| !m.stale && !remove.contains(&m.dev)).collect();
        if fine.is_empty() {
            // Nobody is left who could invite anyone: the next one starts afresh.
            let _ = db.drop_group(group);
            h.open.remove(group);
            h.asked.remove(group);
            return;
        }
        h.open.insert(group.into());
        let before = h.asked.get(group).copied();
        let conns = self.conns.lock().unwrap();
        if !now_please && before.is_some_and(|(c, t)| conns.contains_key(&c) && t.elapsed() < HELP_WAIT) { return; }
        let direct = matches!(talk, Talk::Direct(..));
        let mut able: Vec<u64> = conns.iter().filter(|(_, c)| c.synced && c.user.as_ref().is_some_and(|u| fine.iter().any(|m| m.dev.uid == u.id && Some(&m.dev.device) == c.device.as_ref())
            // In a private conversation people can only take out their own devices.
            && (!add.is_empty() || !direct || remove.iter().any(|r| r.uid == u.id)))).map(|(id, _)| *id).collect();
        able.sort_unstable();
        // Someone else than last time, if there is anyone else.
        let Some(id) = able.iter().find(|i| before.is_some_and(|(b, _)| **i > b)).or(able.first()).copied() else { return };
        h.asked.insert(group.into(), (id, Instant::now()));
        let asked_uid = conns[&id].user.as_ref().map(|u| u.id.clone());
        let mut invited = Vec::new();
        for d in add.iter().take(50) {
            let key = (group.to_string(), d.uid.clone(), d.device.clone());
            if !h.claimed.contains_key(&key) { if let Ok(Some(p)) = db.claim(&d.uid, &d.device) { h.claimed.insert(key.clone(), p); } }
            if let Some(p) = h.claimed.get(&key) { invited.push(Invited { user: d.name.clone(), device: d.device.clone(), package: B64.encode(p) }); }
        }
        let remove = remove.into_iter().filter(|r| !direct || Some(&r.uid) == asked_uid.as_ref()).map(|r| DeviceRef { user: r.name, device: r.device }).collect();
        let _ = conns[&id].tx.send(Out::Frame(serde_json::to_string(&ServerMsg::Wants { group: group.into(), epoch, add: invited, remove }).expect("serialize")));
    }

    fn help_all(&self, groups: impl IntoIterator<Item = String>) { for g in groups { self.help(&g, false); } }

    /// Every conversation a person is in or should be in.
    pub fn help_user(&self, u: &User) {
        let groups = {
            let db = self.db.lock().unwrap();
            let mut g: HashSet<String> = db.groups_of(&u.id, None).unwrap_or_default().into_iter().collect();
            for c in db.subscriptions(&u.id).unwrap_or_default() { g.extend(db.group_of(&Talk::Channel(c)).ok().flatten()); }
            // A private conversation someone else started while this person had no device yet.
            for other in db.list_users().unwrap_or_default() {
                let (a, b) = (u.name.to_ascii_lowercase(), other.name.to_ascii_lowercase());
                if a != b { g.extend(db.group_of(&if a < b { Talk::Direct(a, b) } else { Talk::Direct(b, a) }).ok().flatten()); }
            }
            g
        };
        self.help_all(groups);
    }
    pub fn help_channel(&self, channel: &str) {
        let g = self.db.lock().unwrap().group_of(&Talk::Channel(channel.into())).ok().flatten();
        self.help_all(g);
    }
    /// Called every few seconds.
    pub fn help_waiting(&self) {
        let open: Vec<String> = self.helpers.lock().unwrap().open.iter().cloned().collect();
        self.help_all(open);
    }

    /// Before an account is deleted: nobody can go on in a private conversation with it. Returns the channels to put right after.
    pub fn e2e_leaving(&self, u: &User) -> Vec<String> {
        let (out, left) = {
            let db = self.db.lock().unwrap();
            let (mut out, mut left) = (Vec::new(), Vec::new());
            let nobody = Dev { uid: u.id.clone(), name: u.name.clone(), device: String::new() };
            for g in db.groups_of(&u.id, None).unwrap_or_default() {
                if matches!(Talk::of(&g), Some(Talk::Direct(..))) { out.extend(db.lost(&nobody, &g).unwrap_or_default()); } else { left.push(g); }
            }
            (out, left)
        };
        self.deliver(out);
        left
    }
    pub fn e2e_left(&self, groups: Vec<String>) { self.help_all(groups); }

    pub fn e2e_channel_deleted(&self, channel: &str) {
        let out = {
            let db = self.db.lock().unwrap();
            let Some(g) = db.group_of(&Talk::Channel(channel.into())).ok().flatten() else { return };
            let out: Vec<Delivery> = db.members(&g).unwrap_or_default().iter().filter_map(|m| db.queue(&m.dev, &g, Kind::Reset, b"").ok().flatten()).collect();
            let _ = db.drop_group(&g);
            out
        };
        self.deliver(out);
    }

    /// The encrypted part of the protocol. Returns false when the connection should close.
    pub fn handle_e2e(&self, id: u64, me: User, msg: ClientMsg) -> bool {
        match self.e2e(id, me, msg) {
            Ok(()) => {}
            Err(_) => self.send(id, &ServerMsg::err("SERVER", "Something went wrong.")),
        }
        true
    }

    fn e2e(&self, id: u64, me: User, msg: ClientMsg) -> Result<()> {
        let bad = |t: &str| self.send(id, &ServerMsg::err("BAD_REQUEST", t));
        match &msg {
            ClientMsg::BackupPut { data } => {
                let Some(d) = b64(data).filter(|d| d.len() < 4096) else { bad("That backup can't be used."); return Ok(()) };
                self.db.lock().unwrap().conn.execute("INSERT OR REPLACE INTO e2e_backups (user_id, data) VALUES (?1, ?2)", params![me.id, d])?;
                return Ok(());
            }
            ClientMsg::BackupGet => {
                let d: Option<Vec<u8>> = self.db.lock().unwrap().conn.query_row("SELECT data FROM e2e_backups WHERE user_id = ?1", params![me.id], |r| r.get(0)).optional()?;
                self.send(id, &ServerMsg::Backup { data: d.map(|d| B64.encode(d)) });
                return Ok(());
            }
            ClientMsg::Device { device } => {
                if device.len() != 16 || !device.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()) { bad("That device id can't be used."); return Ok(()) }
                let dev = Dev { uid: me.id.clone(), name: me.name.clone(), device: device.clone() };
                {
                    // Everything is sent while the database is locked, so nothing new can slip in between or be sent twice.
                    let db = self.db.lock().unwrap();
                    let Some(left) = db.device_seen(&me.id, device)? else {
                        self.send(id, &ServerMsg::err("TOO_MANY_DEVICES", "This account has 10 devices. Remove one with /forget first."));
                        return Ok(());
                    };
                    let (waiting, groups) = (db.waiting(&dev)?, db.groups_of(&me.id, Some(device))?);
                    self.send(id, &ServerMsg::DeviceOk { left });
                    for w in &waiting { self.send(id, w); }
                    self.send(id, &ServerMsg::Synced { groups });
                    if let Some(c) = self.conns.lock().unwrap().get_mut(&id) { c.device = Some(device.clone()); c.synced = true; }
                }
                self.help_user(&me);
                return Ok(());
            }
            _ => {}
        }
        let Some(device) = self.conns.lock().unwrap().get(&id).and_then(|c| c.device.clone()) else {
            self.send(id, &ServerMsg::err("NO_DEVICE", "This program has to say which device it is first."));
            return Ok(());
        };
        let dev = Dev { uid: me.id.clone(), name: me.name.clone(), device };
        let same = |m: &Member| m.dev.uid == dev.uid && m.dev.device == dev.device && !m.stale;
        match msg {
            ClientMsg::Packages { items, last } => {
                let items: Option<Vec<Vec<u8>>> = items.iter().take(MAX_PACKAGES as usize).map(|i| b64(i).filter(|d| d.len() <= MAX_PACKAGE)).collect();
                let (Some(items), Some(last)) = (items, b64(&last).filter(|d| d.len() <= MAX_PACKAGE)) else { bad("Those keys can't be used."); return Ok(()) };
                self.db.lock().unwrap().put_packages(&me.id, &dev.device, &items, &last)?;
                self.help_user(&me);
            }
            ClientMsg::GroupStart { group } => {
                if let Some(Talk::Direct(a, b)) = Talk::of(&group) {
                    let other = if a == me.name.to_ascii_lowercase() { b } else { a };
                    if self.db.lock().unwrap().user_by_name(&other)?.is_none() { self.send(id, &ServerMsg::err("NOT_FOUND", format!("No user called {other}."))); }
                }
                let ok = {
                    let db = self.db.lock().unwrap();
                    let allowed = match Talk::of(&group) {
                        Some(Talk::Channel(c)) => db.channel_exists(&c)? && db.subscriptions(&me.id)?.contains(&c),
                        Some(Talk::Direct(a, b)) => {
                            let n = me.name.to_ascii_lowercase();
                            (a == n || b == n) && db.user_by_name(if a == n { &b } else { &a })?.is_some()
                        }
                        None => false,
                    };
                    allowed && self.rate_ok(id) && db.start_group(&group, &Talk::of(&group).expect("checked"), &dev)?
                };
                self.send(id, &ServerMsg::GroupStarted { group: group.clone(), ok });
                let real = Talk::of(&group).and_then(|t| self.db.lock().unwrap().group_of(&t).ok().flatten());
                self.help_all(real);
            }
            ClientMsg::Commit { group, epoch, message, welcome, added, removed } => {
                let done = {
                    let db = self.db.lock().unwrap();
                    let (Some(talk), Some(message)) = (Talk::of(&group), b64(&message)) else { bad("That change can't be used."); return Ok(()) };
                    let members = db.members(&group)?;
                    let (can_add, gone) = db.wanted(&group, &talk)?;
                    let find = |list: &[Dev], r: &DeviceRef| list.iter().find(|d| d.name == r.user && d.device == r.device).cloned();
                    let add: Option<Vec<Dev>> = added.iter().map(|r| find(&can_add, r)).collect();
                    let rem: Option<Vec<Dev>> = removed.iter().map(|r| find(&gone, r)).collect();
                    let welcome = welcome.as_deref().and_then(b64);
                    match (add, rem) {
                        (Some(add), Some(rem)) if members.iter().any(same) && add.is_empty() == welcome.is_none() => {
                            let r = db.commit(&group, &dev, epoch, &message, welcome.as_deref(), &add, &rem)?;
                            if r.is_some() { let mut h = self.helpers.lock().unwrap(); for a in &add { h.claimed.remove(&(group.clone(), a.uid.clone(), a.device.clone())); } }
                            // Sent before the database is let go, so everyone gets everything in the same order.
                            r.map(|r| self.deliver(r))
                        }
                        _ => None,
                    }
                };
                if done.is_none() { self.send(id, &ServerMsg::CommitRefused { group: group.clone() }); }
                self.help(&group, done.is_some());
            }
            ClientMsg::Sealed { group, message } => {
                let Some(data) = b64(&message) else { bad("That message can't be used."); return Ok(()) };
                if data.len() > 64 * 1024 { bad("That message is too long."); return Ok(()) }
                if !self.rate_ok(id) { self.send(id, &ServerMsg::err("RATE_LIMITED", "Not sent: slow down a little.")); return Ok(()) }
                if let Some(e) = self.muted_text(&me) { self.send(id, &ServerMsg::err("MUTED", format!("Not sent. {e}"))); return Ok(()) }
                let db = self.db.lock().unwrap();
                let members = db.members(&group)?;
                if !members.iter().any(same) { drop(db); self.send(id, &ServerMsg::err("NOT_JOINED", "Not sent: this device isn't in that conversation.")); return Ok(()) }
                let mut out = Vec::new();
                let t = db.conn.unchecked_transaction()?;
                for m in members.iter().filter(|m| !m.stale && !same(m)) {
                    // The sender isn't told about being blocked.
                    if matches!(Talk::of(&group), Some(Talk::Direct(..))) && db.is_blocked(&m.dev.uid, &me.id)? { continue; }
                    out.extend(db.queue(&m.dev, &group, Kind::Message, &data)?);
                }
                t.commit()?;
                self.deliver(out);
            }
            ClientMsg::Ack { n } => self.db.lock().unwrap().ack(&dev, n)?,
            ClientMsg::Rejoin { group } => {
                {
                    let db = self.db.lock().unwrap();
                    if db.members(&group)?.iter().any(same) { let out = db.lost(&dev, &group)?; self.deliver(out); }
                }
                self.help(&group, true);
            }
            ClientMsg::Devices => {
                let db = self.db.lock().unwrap();
                let mut q = db.conn.prepare("SELECT device, created, seen FROM e2e_devices WHERE user_id = ?1 ORDER BY created")?;
                let items = q.query_map(params![me.id], |r| Ok(DeviceInfo { device: r.get(0)?, created: r.get(1)?, seen: r.get(2)?, this: false }))?.collect::<rusqlite::Result<Vec<_>>>()?;
                let items = items.into_iter().map(|d| DeviceInfo { this: d.device == dev.device, ..d }).collect();
                self.send(id, &ServerMsg::DeviceList { items });
            }
            ClientMsg::DeviceRemove { device } => {
                if device == dev.device { bad("That is this device."); return Ok(()) }
                let (n, groups) = {
                    let db = self.db.lock().unwrap();
                    let groups = db.groups_of(&me.id, Some(&device))?;
                    (db.conn.execute("DELETE FROM e2e_devices WHERE user_id = ?1 AND device = ?2", params![me.id, device])?, groups)
                };
                self.send(id, &if n > 0 { ServerMsg::ok(format!("Device {device} is removed. It can't read anything new.")) } else { ServerMsg::err("NOT_FOUND", "No device with that id.") });
                self.help_all(groups);
            }
            _ => {}
        }
        Ok(())
    }
}
