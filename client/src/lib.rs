//! What an app does with end-to-end encrypted conversations, without any screen or network: frames in, frames and lines out.
//! Copyright 2026 Stark Mechanical Kernel (StarkMK). Apache License 2.0; see LICENSE and NOTICE.
//!
//! The server is not trusted. It can delay or lose things, but it can't read, change or add a message, and everyone it lets
//! into a conversation is shown.

use anyhow::Result;
use base64::{engine::general_purpose::STANDARD as B64, Engine};
pub use nexus_e2e::{Conversation, Device, Line};
use nexus_e2e::{Commit, Event, KeyChanged};
use nexus_proto::{ClientMsg, DeviceRef, Invited, Kind, ServerMsg};
use std::collections::{HashMap, HashSet};

const PACKAGES: usize = 30;
const LOW: usize = 10;

/// Something to show.
#[derive(Debug, Clone, PartialEq)]
pub enum Note {
    Line { to: Conversation, line: Line },
    Info { to: Option<Conversation>, text: String },
    Bad { to: Option<Conversation>, text: String },
}

pub struct Client {
    pub device: Device,
    /// Written, but nobody can read it yet. Never sent unencrypted; kept only while the program runs.
    outbox: HashMap<Conversation, Vec<String>>,
    /// Started here, not accepted by the server yet.
    starting: HashSet<String>,
    /// People whose changed key was already reported.
    told: HashSet<String>,
    synced: bool,
    /// This account starts over with a new key, so its older devices (with the old key) have to go.
    pub start_over: bool,
    pub out: Vec<ClientMsg>,
    pub notes: Vec<Note>,
}

fn same(a: &str, b: &str) -> bool { a.eq_ignore_ascii_case(b) }

impl Client {
    pub fn new(device: Device) -> Client {
        Client { device, outbox: HashMap::new(), starting: HashSet::new(), told: HashSet::new(), synced: false, start_over: false, out: vec![], notes: vec![] }
    }

    /// Call after signing in, on every new connection.
    pub fn hello(&mut self) {
        self.synced = false;
        self.starting.clear();
        self.out.push(ClientMsg::Device { device: self.device.device_id().into() });
    }

    fn info(&mut self, to: Option<Conversation>, text: impl Into<String>) { self.notes.push(Note::Info { to, text: text.into() }); }
    fn bad(&mut self, to: Option<Conversation>, text: impl Into<String>) { self.notes.push(Note::Bad { to, text: text.into() }); }

    /// Can the people this is meant for read what is sent now?
    fn ready(&self, c: &Conversation) -> Option<String> {
        let g = self.device.group_for(c)?;
        if self.starting.contains(&g) || !self.synced { return None; }
        if let Conversation::Direct(a, b) = c {
            let other = if same(a, self.device.user()) { b } else { a };
            if !self.device.members(&g).ok()?.iter().any(|(u, _)| same(u, other)) { return None; }
        }
        Some(g)
    }

    /// Opens a conversation, and starts it if it doesn't exist.
    pub fn enter(&mut self, c: &Conversation) {
        if !self.synced || self.device.group_for(c).is_some() { return; }
        match self.device.start(c) {
            Ok(g) => { self.starting.insert(g.clone()); self.out.push(ClientMsg::GroupStart { group: g }); }
            Err(e) => self.bad(Some(c.clone()), format!("{e}")),
        }
    }

    pub fn say(&mut self, c: &Conversation, text: &str) {
        match self.ready(c) {
            Some(g) => self.send(c, &g, text),
            None => {
                self.outbox.entry(c.clone()).or_default().push(text.into());
                self.info(Some(c.clone()), match c {
                    Conversation::Direct(..) => "Waiting for the other person’s device. The message is sent as soon as it can be encrypted for them. Keep this program open.",
                    Conversation::Channel(_) => "Waiting to be let in by someone who is online. The message is sent after that. Keep this program open.",
                });
                self.enter(c);
            }
        }
    }

    /// Messages that would be lost if the program closed now.
    pub fn unsent(&self) -> usize { self.outbox.values().map(Vec::len).sum() }

    fn send(&mut self, c: &Conversation, g: &str, text: &str) {
        match self.device.send(g, text) {
            Ok(m) => {
                self.out.push(ClientMsg::Sealed { group: g.into(), message: B64.encode(m) });
                if let Some(line) = self.device.lines(g).last().cloned() { self.notes.push(Note::Line { to: c.clone(), line }); }
                self.freshen(g);
            }
            Err(e) => self.bad(Some(c.clone()), format!("Not sent: {e}")),
        }
    }

    fn flush(&mut self, c: &Conversation) {
        let Some(g) = self.ready(c) else { return };
        for t in self.outbox.remove(c).unwrap_or_default() { self.send(c, &g, &t); }
    }

    /// New keys now and then.
    fn freshen(&mut self, g: &str) {
        if self.synced && !self.starting.contains(g) && self.device.needs_rekey(g) && !self.device.is_waiting(g) {
            if let Ok(c) = self.device.rekey(g) { self.commit(c, vec![], vec![]); }
        }
    }

    fn commit(&mut self, c: Commit, added: Vec<DeviceRef>, removed: Vec<DeviceRef>) {
        self.out.push(ClientMsg::Commit { group: c.group, epoch: c.epoch, message: B64.encode(c.message), welcome: c.welcome.map(|w| B64.encode(w)), added, removed });
    }

    /// This device can't follow a conversation any more. The old lines stay; the others have to let it in again.
    fn lost(&mut self, g: &str) {
        let _ = self.device.forget(g);
        self.starting.remove(g);
        self.out.push(ClientMsg::Rejoin { group: g.into() });
    }

    fn trouble(&mut self, g: &str, e: &anyhow::Error) {
        let to = Device::conversation(g);
        match e.downcast_ref::<KeyChanged>() {
            Some(k) => {
                if self.told.insert(k.user.to_ascii_lowercase()) {
                    self.bad(to, format!("{0} has a NEW KEY. That happens when someone lost all their devices, but also when someone pretends to be them. Ask {0} in person or by phone, then type /accept @{0} if it is right. Until then this conversation is on hold.", k.user));
                }
            }
            None => self.bad(to, format!("The server sent something that doesn’t check out, so it was refused: {e}")),
        }
    }

    /// The user checked with the person and accepts their new key.
    pub fn accept(&mut self, user: &str) -> Result<()> {
        self.device.accept_new_key(user)?;
        self.told.remove(&user.to_ascii_lowercase());
        self.info(None, format!("{user}’s new key is accepted. Compare the safety number with /verify @{user}."));
        // Private conversations with them start afresh, and the ones that were on hold are asked for again.
        for g in self.device.groups().cloned().collect::<Vec<_>>() {
            let c = Device::conversation(&g);
            let theirs = matches!(&c, Some(Conversation::Direct(a, b)) if same(a, user) || same(b, user));
            if theirs && self.device.is_in(&g) { self.lost(&g); if let Some(c) = c { self.enter(&c); } }
            else if !self.device.is_in(&g) { self.out.push(ClientMsg::Rejoin { group: g }); }
        }
        Ok(())
    }

    /// Returns false if the frame has nothing to do with encryption.
    pub fn on_server(&mut self, m: &ServerMsg) -> bool {
        match m {
            ServerMsg::DeviceOk { left } => {
                if *left < LOW {
                    match self.device.key_packages(PACKAGES) {
                        Ok(mut p) => { let last = p.pop().expect("one more than asked"); self.out.push(ClientMsg::Packages { items: p.iter().map(|x| B64.encode(x)).collect(), last: B64.encode(last) }); }
                        Err(e) => self.bad(None, format!("Could not make new keys: {e}")),
                    }
                }
            }
            ServerMsg::Relay { n, group, kind, data } => {
                if self.device.advance(*n) { self.relay(group, *kind, data); }
                self.out.push(ClientMsg::Ack { n: *n });
            }
            ServerMsg::Synced { groups } => {
                self.synced = true;
                if self.start_over { self.out.push(ClientMsg::Devices); }
                for g in self.device.groups().cloned().collect::<Vec<_>>() {
                    if !self.device.is_in(&g) { continue; }
                    if !groups.contains(&g) { let _ = self.device.forget(&g); continue; }
                    // The server never got this change, or refused it: what it accepted has been delivered by now.
                    if self.device.is_waiting(&g) { let _ = self.device.discard(&g); }
                    self.freshen(&g);
                }
                for g in groups { if !self.device.is_in(g) { self.out.push(ClientMsg::Rejoin { group: g.clone() }); } }
                for c in self.outbox.keys().cloned().collect::<Vec<_>>() { self.enter(&c); self.flush(&c); }
            }
            ServerMsg::DeviceList { items } if self.start_over => {
                self.start_over = false;
                for d in items.iter().filter(|d| !d.this) { self.out.push(ClientMsg::DeviceRemove { device: d.device.clone() }); }
            }
            ServerMsg::GroupStarted { group, ok } => {
                if !self.starting.remove(group) { return true; }
                let Some(c) = Device::conversation(group) else { return true };
                if *ok { self.flush(&c); return true; }
                // Someone else started it first. They (or anyone in it) will let this device in.
                let _ = self.device.forget(group);
                if let Conversation::Channel(n) = &c { self.info(Some(c.clone()), format!("Waiting for someone in #{n} to let this device in. It happens by itself when one of them is online.")); }
            }
            ServerMsg::CommitRefused { group } => { if self.device.is_waiting(group) { let _ = self.device.discard(group); } }
            ServerMsg::Wants { group, epoch, add, remove } => self.wants(group, *epoch, add, remove),
            // Nothing readable is ever shown as if it came from a person.
            ServerMsg::Msg { .. } | ServerMsg::Dm { .. } => self.bad(None, "The server sent an unencrypted message. It is not shown, because anyone running the server could have written it."),
            _ => return false,
        }
        true
    }

    fn relay(&mut self, g: &str, kind: Kind, data: &str) {
        let Some(c) = Device::conversation(g) else { return };
        let Ok(data) = B64.decode(data) else { return };
        let r = match kind {
            Kind::Message => {
                if !self.device.is_in(g) || self.device.from_before(g, &data) { return; }
                match self.device.receive(g, &data) {
                    Ok(e) => Ok(e),
                    // One damaged message doesn't mean this device has lost its place.
                    Err(e) => { self.trouble(g, &e); return; }
                }
            }
            Kind::Commit => {
                if !self.device.is_in(g) { return; }
                if self.device.is_waiting(g) { let _ = self.device.discard(g); }
                self.device.receive(g, &data)
            }
            Kind::Welcome => self.device.join(&data).and_then(|e| { anyhow::ensure!(matches!(&e, Event::Members { group, .. } if group == g), "the server mixed up two conversations"); Ok(e) }),
            Kind::Accepted => { if !self.device.is_in(g) { return; } self.device.confirm(g).map(|_| Event::Members { group: g.into(), by: String::new(), added: vec![], removed: vec![] }) }
            Kind::Reset => {
                if self.device.is_in(g) {
                    let _ = self.device.forget(g);
                    self.info(Some(c), "This conversation got new keys and starts afresh. Older messages stay on this device.");
                }
                return;
            }
        };
        match r {
            Ok(Event::Message { line, missing, .. }) => {
                if missing > 0 { self.info(Some(c.clone()), format!("{missing} earlier message(s) from {} never arrived.", line.from)); }
                self.notes.push(Note::Line { to: c, line });
            }
            Ok(Event::Members { by, added, removed, .. }) => {
                let me = self.device.user().to_string();
                let names = |v: Vec<String>| { let mut v: Vec<_> = v.into_iter().filter(|n| !same(n, &me)).collect(); v.sort(); v.dedup(); v.join(", ") };
                if kind == Kind::Welcome { self.info(Some(c.clone()), format!("End-to-end encrypted with: {}. Let in by {by}. Only what is written from now on can be read here.", names(added))); }
                else {
                    let (a, r) = (names(added), names(removed));
                    if !a.is_empty() { self.info(Some(c.clone()), format!("{by} let in {a} (new device).")); }
                    if !r.is_empty() { self.info(Some(c.clone()), format!("{by} took out a device of {r}.")); }
                }
                self.flush(&c);
            }
            Ok(Event::Removed { by, .. }) => self.info(Some(c), format!("This device was taken out of the conversation by {by}.")),
            Err(e) => {
                let changed = e.downcast_ref::<KeyChanged>().is_some();
                self.trouble(g, &e);
                // With a changed key, the user decides first; `accept` asks for the invitation.
                if changed { let _ = self.device.forget(g); } else { self.lost(g); }
            }
        }
    }

    fn wants(&mut self, g: &str, epoch: u64, add: &[Invited], remove: &[DeviceRef]) {
        if !self.synced || self.starting.contains(g) || !self.device.is_in(g) || self.device.is_waiting(g) || self.device.epoch(g).ok() != Some(epoch) { return; }
        if !remove.is_empty() {
            let who: Vec<(&str, Option<&str>)> = remove.iter().map(|r| (r.user.as_str(), Some(r.device.as_str()))).collect();
            match self.device.remove_many(g, &who) {
                Ok(c) => return self.commit(c, vec![], remove.to_vec()),
                Err(e) if add.is_empty() => return self.trouble(g, &e),
                Err(_) => {}
            }
        }
        let items: Vec<(&Invited, Vec<u8>)> = add.iter().filter_map(|a| Some((a, B64.decode(&a.package).ok()?))).collect();
        if items.is_empty() { return; }
        // Everyone at once if possible. If one of them doesn't check out, the others still get in.
        let mut tries: Vec<Vec<&(&Invited, Vec<u8>)>> = vec![items.iter().collect()];
        if items.len() > 1 { tries.extend(items.iter().map(|i| vec![i])); }
        let mut problems = Vec::new();
        for t in tries {
            let list: Vec<(&str, Vec<u8>)> = t.iter().map(|(i, p)| (i.user.as_str(), p.clone())).collect();
            match self.device.add(g, &list) {
                Ok(c) => {
                    self.commit(c, t.iter().map(|(i, _)| DeviceRef { user: i.user.clone(), device: i.device.clone() }).collect(), vec![]);
                    break;
                }
                Err(e) => if t.len() == 1 { problems.push(e) },
            }
        }
        for e in problems { self.trouble(g, &e); }
    }
}
