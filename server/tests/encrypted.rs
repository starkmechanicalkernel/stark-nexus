//! Real server, real connections, several people. The server's files are searched afterwards for anything readable.
use futures_util::{SinkExt, StreamExt};
use nexus_client::{Client, Conversation, Device, Note};
use nexus_proto::*;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;
use tokio_tungstenite::tungstenite::Message as Ws;

type Sock = tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;
const BIN: &str = env!("CARGO_BIN_EXE_nexus-server");

struct Server { p: Child, dir: PathBuf, port: u16, owner: String }
impl Drop for Server { fn drop(&mut self) { let _ = self.p.kill(); let _ = self.p.wait(); let _ = std::fs::remove_dir_all(&self.dir); } }
fn launch(dir: &Path, port: u16) -> Child {
    let p = Command::new(BIN).args(["--data", dir.join("data").to_str().unwrap(), "--passphrase-file", dir.join("pass").to_str().unwrap(), "run", "--bind", &format!("127.0.0.1:{port}")]).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
    for _ in 0..200 { if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() { break; } std::thread::sleep(Duration::from_millis(50)); }
    p
}
impl Server {
    fn new(name: &str) -> Server {
        let dir = std::env::temp_dir().join(format!("nexus-relay-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("pass"), "correct horse battery staple").unwrap();
        let o = Command::new(BIN).args(["--data", dir.join("data").to_str().unwrap(), "--passphrase-file", dir.join("pass").to_str().unwrap(), "init"]).output().unwrap();
        let owner = String::from_utf8(o.stdout).unwrap().split_whitespace().find(|w| w.starts_with("TEMP-")).unwrap().to_string();
        let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        Server { p: launch(&dir, port), dir, port, owner }
    }
    fn restart(&mut self) { let _ = self.p.kill(); let _ = self.p.wait(); self.p = launch(&self.dir, self.port); }
    fn sql(&self, q: &str) { rusqlite::Connection::open(self.dir.join("data/nexus.db")).unwrap().execute_batch(q).unwrap(); }
}

struct Person { c: Client, ws: Option<Sock>, name: String, passkey: String, file: PathBuf, seen: Vec<Note>, raw: Vec<ServerMsg>, tamper: bool }
async fn dial(s: &Server) -> Sock { tokio_tungstenite::connect_async(format!("ws://127.0.0.1:{}/ws", s.port)).await.unwrap().0 }
async fn put(ws: &mut Sock, m: &ClientMsg) { let _ = ws.send(Ws::Text(serde_json::to_string(m).unwrap().into())).await; }
async fn get(ws: &mut Sock, ms: u64) -> Option<ServerMsg> {
    loop { match tokio::time::timeout(Duration::from_millis(ms), ws.next()).await { Ok(Some(Ok(Ws::Text(t)))) => return Some(serde_json::from_str(&t).unwrap()), Ok(Some(Ok(_))) => continue, _ => return None } }
}
impl Person {
    async fn new(s: &Server, name: &str, invite: &str) -> Person {
        let mut ws = dial(s).await;
        get(&mut ws, 3000).await.unwrap();
        put(&mut ws, &ClientMsg::Register { invite: invite.into(), username: name.into() }).await;
        let Some(ServerMsg::Registered { passkey, .. }) = get(&mut ws, 5000).await else { panic!("not registered") };
        let file = s.dir.join(format!("{name}-1.keys"));
        let c = Client::new(Device::create(&file, [3; 32], name).unwrap());
        let mut p = Person { c, ws: Some(ws), name: name.into(), passkey, file, seen: vec![], raw: vec![], tamper: false };
        p.c.hello();
        p.ask(ClientMsg::Join { channel: "general".into() }).await;
        p
    }
    async fn ask(&mut self, m: ClientMsg) { put(self.ws.as_mut().unwrap(), &m).await; }
    async fn on(&mut self, s: &Server) {
        let mut ws = dial(s).await;
        get(&mut ws, 3000).await.unwrap();
        put(&mut ws, &ClientMsg::Auth { passkey: Some(self.passkey.clone()), token: None }).await;
        assert!(matches!(get(&mut ws, 5000).await, Some(ServerMsg::AuthOk { .. })), "{} can't sign in", self.name);
        self.ws = Some(ws);
        self.c.hello();
    }
    fn off(&mut self) { self.ws = None; }
    /// Closes the program and opens it again from the file.
    fn reopen(&mut self) {
        self.off();
        let other = self.file.with_file_name(format!("spare-{}", self.name));
        let spare = Client::new(Device::create(&other, [1; 32], "xx").unwrap());
        drop(std::mem::replace(&mut self.c, spare));
        self.c = Client::new(Device::open(&self.file, [3; 32]).unwrap());
        let _ = std::fs::remove_file(other);
    }
    async fn step(&mut self) -> bool {
        let Some(ws) = self.ws.as_mut() else { return false };
        let mut busy = false;
        for m in std::mem::take(&mut self.c.out) { put(ws, &m).await; busy = true; }
        while let Some(mut m) = get(ws, 15).await {
            busy = true;
            if let ServerMsg::Relay { data, kind: Kind::Message, .. } = &mut m { if self.tamper { let mid = data.len() / 2; let ch = if &data[mid..mid + 1] == "A" { "B" } else { "A" }; data.replace_range(mid..mid + 1, ch); } }
            self.c.on_server(&m);
            self.raw.push(m);
        }
        self.seen.append(&mut self.c.notes);
        busy || !self.c.out.is_empty()
    }
    fn texts(&self) -> Vec<String> { self.seen.iter().filter_map(|n| if let Note::Line { line, .. } = n { Some(format!("{}: {}", line.from, line.text)) } else { None }).collect() }
    fn got(&self, t: &str) -> bool { self.texts().iter().any(|x| x == t) }
    fn told(&self, t: &str) -> bool { self.seen.iter().any(|n| matches!(n, Note::Info { text, .. } | Note::Bad { text, .. } if text.contains(t))) }
}
async fn settle(all: &mut [&mut Person]) {
    let mut quiet = 0;
    for _ in 0..600 { let mut busy = false; for p in all.iter_mut() { busy |= p.step().await; } quiet = if busy { 0 } else { quiet + 1 }; if quiet > 4 { return; } }
    panic!("never settles");
}
/// Waits until `f` holds, for things the server only does every few seconds.
async fn until(all: &mut [&mut Person], what: &str, f: impl Fn(&[&mut Person]) -> bool) {
    for _ in 0..400 { for p in all.iter_mut() { p.step().await; } if f(all) { return; } tokio::time::sleep(Duration::from_millis(40)).await; }
    for p in all.iter() { eprintln!("{}: {:?}", p.name, p.seen); }
    panic!("never happened: {what}");
}
async fn invite(p: &mut Person) -> String {
    p.ask(ClientMsg::InviteCreate { role: None }).await;
    for _ in 0..50 { p.step().await; if let Some(ServerMsg::InviteCreated { code, .. }) = p.raw.iter().rev().find(|m| matches!(m, ServerMsg::InviteCreated { .. })) { let c = code.clone(); p.raw.clear(); return c; } }
    panic!("no invite")
}
fn general() -> Conversation { Conversation::Channel("general".into()) }

#[tokio::test(flavor = "multi_thread")]
async fn people_talk_and_the_server_learns_nothing() {
    let mut s = Server::new("talk");
    let mut a = Person::new(&s, "Ada", &s.owner).await;
    settle(&mut [&mut a]).await;
    a.c.enter(&general());
    let (i, j) = (invite(&mut a).await, invite(&mut a).await);
    let mut b = Person::new(&s, "bob", &i).await;
    let mut c = Person::new(&s, "Cat", &j).await;
    b.c.enter(&general()); c.c.enter(&general());
    settle(&mut [&mut a, &mut b, &mut c]).await;
    a.c.say(&general(), "hemmelig-kanal hei alle");
    settle(&mut [&mut a, &mut b, &mut c]).await;
    for p in [&a, &b, &c] { assert!(p.got("Ada: hemmelig-kanal hei alle"), "{}: {:?}", p.name, p.seen); }

    // A private message, answered, and one while the other is away and the server restarts.
    let dm = Conversation::direct("Ada", "bob");
    a.c.say(&dm, "hemmelig-privat 1");
    settle(&mut [&mut a, &mut b, &mut c]).await;
    b.c.say(&dm, "hemmelig-privat 2");
    settle(&mut [&mut a, &mut b, &mut c]).await;
    assert!(b.got("Ada: hemmelig-privat 1") && a.got("bob: hemmelig-privat 2"));
    b.reopen();
    a.c.say(&dm, "hemmelig-privat 3");
    settle(&mut [&mut a, &mut c]).await;
    s.restart();
    a.on(&s).await; b.on(&s).await; c.on(&s).await;
    settle(&mut [&mut a, &mut b, &mut c]).await;
    assert_eq!(b.texts().iter().filter(|t| t.contains("privat 3")).count(), 1, "exactly once: {:?}", b.seen);
    assert!(b.c.device.history(&dm).len() == 3, "old lines are kept on the device");
    assert!(!c.texts().iter().any(|t| t.contains("privat")), "private");
    assert!(c.c.device.conversations().iter().all(|x| *x != dm));

    // The old, readable way in is closed.
    a.raw.clear();
    a.ask(ClientMsg::Msg { channel: "general".into(), text: "hemmelig-klartekst".into() }).await;
    a.ask(ClientMsg::Dm { to: "bob".into(), text: "hemmelig-klartekst".into() }).await;
    settle(&mut [&mut a, &mut b, &mut c]).await;
    assert_eq!(a.raw.iter().filter(|m| matches!(m, ServerMsg::Error { code, .. } if code == "ENCRYPTED_ONLY")).count(), 2);

    // Everything on the server's disk, and everything it sent.
    for f in std::fs::read_dir(s.dir.join("data")).unwrap() {
        let bytes = std::fs::read(f.unwrap().path()).unwrap();
        for w in [&b"hemmelig"[..], b"dm/ada/bob", b"ch/general/"] { assert!(!bytes.windows(w.len()).any(|x| x == w), "readable on disk: {}", String::from_utf8_lossy(w)); }
    }
    for m in b.raw.iter().chain(&c.raw) { assert!(!format!("{m:?}").contains("hemmelig")); }
}

#[tokio::test(flavor = "multi_thread")]
async fn new_device_lost_device_and_ban() {
    let s = Server::new("devices");
    let mut a = Person::new(&s, "ada", &s.owner).await;
    settle(&mut [&mut a]).await;
    let (i, j) = (invite(&mut a).await, invite(&mut a).await);
    let mut b = Person::new(&s, "bob", &i).await;
    let mut c = Person::new(&s, "cat", &j).await;
    for p in [&mut a, &mut b, &mut c] { p.c.enter(&general()); }
    let dm = Conversation::direct("ada", "bob");
    settle(&mut [&mut a, &mut b, &mut c]).await;
    a.c.say(&dm, "one");
    settle(&mut [&mut a, &mut b, &mut c]).await;

    // Bob's second device, with the recovery key.
    let (code, sealed) = b.c.device.backup().unwrap();
    assert!(Device::recover(&s.dir.join("wrong"), [3; 32], "bob", &sealed, &code.replace(&code[..1], if &code[..1] == "A" { "B" } else { "A" })).is_err());
    b.off();
    let file = s.dir.join("bob-2.keys");
    let d2 = Device::recover(&file, [3; 32], "bob", &sealed, &code).unwrap();
    let old = b.c.device.device_id().to_string();
    let mut b2 = Person { c: Client::new(d2), ws: None, name: "bob".into(), passkey: b.passkey.clone(), file, seen: vec![], raw: vec![], tamper: false };
    b2.on(&s).await;
    until(&mut [&mut a, &mut b2, &mut c], "bob's new device is let in", |p| p[1].c.device.group_for(&Conversation::direct("ada", "bob")).is_some() && p[1].c.device.group_for(&general()).is_some()).await;
    // Cat writes before hearing about the new device: no alarm there.
    settle(&mut [&mut a, &mut b2, &mut c]).await;
    assert!(!b2.got("ada: one") && !b2.told("check out"), "nothing from before, and no alarm: {:?}", b2.seen);
    a.c.say(&dm, "two"); c.c.say(&general(), "hi");
    settle(&mut [&mut a, &mut b2, &mut c]).await;
    assert!(b2.got("ada: two") && b2.got("cat: hi") && !a.told("NEW KEY"), "BOB {:?} ADA {:?} CAT {:?} EPOCHS {:?}", b2.seen, a.seen, c.seen, [&a, &b2, &c].map(|p| p.c.device.group_for(&general()).and_then(|g| p.c.device.epoch(&g).ok())));

    // The old one is lost: Bob removes it and it can't read on.
    b2.ask(ClientMsg::DeviceRemove { device: old.clone() }).await;
    until(&mut [&mut a, &mut b2, &mut c], "the lost device is out", |p| { let g = p[0].c.device.group_for(&general()).unwrap(); let d = p[0].c.device.group_for(&Conversation::direct("ada", "bob")).unwrap(); [g, d].iter().all(|g| p[0].c.device.members(g).unwrap().iter().all(|(_, x)| *x != old)) }).await;

    // Cat is banned while away. The rest get new keys without Cat.
    c.off();
    a.ask(ClientMsg::Ban { target: "cat".into(), reason: String::new() }).await;
    until(&mut [&mut a, &mut b2], "cat is out", |p| p.iter().all(|x| x.c.device.members(&x.c.device.group_for(&general()).unwrap()).unwrap().iter().all(|(u, _)| u != "cat"))).await;
    a.c.say(&general(), "without cat");
    settle(&mut [&mut a, &mut b2]).await;
    assert!(b2.got("ada: without cat"));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_new_key_stops_everything_until_it_is_accepted() {
    let s = Server::new("newkey");
    let mut a = Person::new(&s, "ada", &s.owner).await;
    settle(&mut [&mut a]).await;
    let i = invite(&mut a).await;
    let mut b = Person::new(&s, "bob", &i).await;
    let dm = Conversation::direct("ada", "bob");
    a.c.say(&dm, "hello");
    settle(&mut [&mut a, &mut b]).await;
    assert!(b.got("ada: hello"));
    // "Bob" comes back with another account key: a lost account, or the server pretending.
    b.off();
    let file = s.dir.join("fake.keys");
    let mut f = Person { c: Client::new(Device::create(&file, [3; 32], "bob").unwrap()), ws: None, name: "bob".into(), passkey: b.passkey.clone(), file, seen: vec![], raw: vec![], tamper: false };
    f.c.start_over = true;
    f.on(&s).await;
    until(&mut [&mut a, &mut f], "ada is warned", |p| p[0].told("NEW KEY")).await;
    a.c.say(&dm, "is it really you?");
    settle(&mut [&mut a, &mut f]).await;
    assert!(f.texts().is_empty() && a.told("Not sent"), "{:?}", a.seen);
    a.c.accept("bob").unwrap();
    until(&mut [&mut a, &mut f], "the accepted key works", |p| p[1].c.device.group_for(&Conversation::direct("ada", "bob")).is_some()).await;
    a.c.say(&dm, "good to see you");
    settle(&mut [&mut a, &mut f]).await;
    assert!(f.got("ada: good to see you"), "{:?} {:?}", a.seen, f.seen);
}

#[tokio::test(flavor = "multi_thread")]
async fn broken_deliveries_blocks_and_long_absence() {
    let s = Server::new("rough");
    let mut a = Person::new(&s, "ada", &s.owner).await;
    settle(&mut [&mut a]).await;
    a.c.enter(&general());
    let i = invite(&mut a).await;
    let mut b = Person::new(&s, "bob", &i).await;
    b.c.enter(&general());
    settle(&mut [&mut a, &mut b]).await;

    a.c.say(&general(), "first");
    settle(&mut [&mut a, &mut b]).await;
    // Changed on the way: refused and shown, and the next one is fine.
    b.tamper = true;
    a.c.say(&general(), "changed");
    settle(&mut [&mut a, &mut b]).await;
    b.tamper = false;
    assert!(!b.got("ada: changed") && b.told("check out"));
    a.c.say(&general(), "fine");
    settle(&mut [&mut a, &mut b]).await;
    assert!(b.got("ada: fine") && b.told("1 earlier message"));

    // Away so long that the server gave up keeping messages: let in again by itself.
    b.off();
    a.c.say(&general(), "while away");
    settle(&mut [&mut a]).await;
    s.sql("UPDATE e2e_queue SET ts = 1");
    let mut s = s; s.restart();
    a.on(&s).await; b.on(&s).await;
    until(&mut [&mut a, &mut b], "bob is let in again", |p| p[1].c.device.group_for(&general()).is_some_and(|g| p[0].c.device.epoch(&g).ok() == p[1].c.device.epoch(&g).ok() && p[0].c.device.epoch(&g).unwrap() > 1)).await;
    a.c.say(&general(), "back again");
    settle(&mut [&mut a, &mut b]).await;
    assert!(b.got("ada: back again") && !b.got("ada: while away"), "{:?}", b.seen);

    // Blocked: Ada notices nothing, Bob gets nothing.
    let dm = Conversation::direct("ada", "bob");
    a.c.say(&dm, "hey");
    settle(&mut [&mut a, &mut b]).await;
    b.ask(ClientMsg::Block { target: "ada".into() }).await;
    settle(&mut [&mut a, &mut b]).await;
    a.c.say(&dm, "are you there");
    settle(&mut [&mut a, &mut b]).await;
    assert!(b.got("ada: hey") && !b.got("ada: are you there") && a.got("ada: are you there"));
}

#[tokio::test(flavor = "multi_thread")]
async fn many_join_at_once_and_strangers_are_kept_out() {
    let s = Server::new("many");
    let mut v = vec![Person::new(&s, "p0", &s.owner).await];
    settle(&mut [&mut v[0]]).await;
    v[0].c.enter(&general());
    for n in 1..8 { let i = invite(&mut v[0]).await; let mut p = Person::new(&s, &format!("p{n}"), &i).await; p.c.enter(&general()); v.push(p); }
    let mut all: Vec<&mut Person> = v.iter_mut().collect();
    until(&mut all, "all eight are in", |p| p.iter().all(|x| x.c.device.group_for(&general()).is_some_and(|g| x.c.device.members(&g).unwrap().len() == 8))).await;
    for n in 0..8 { let t = format!("from {n}"); all[n].c.say(&general(), &t); }
    settle(&mut all).await;
    for p in all.iter() { for n in 0..8 { assert!(p.got(&format!("p{n}: from {n}")), "{} misses {n}: {:?}", p.name, p.seen); } }

    // p7 leaves and tries to send, change and restart things anyway; and reaches for someone else's conversation.
    let g = all[0].c.device.group_for(&general()).unwrap();
    all[0].c.say(&Conversation::direct("p0", "p1"), "ours");
    all[7].ask(ClientMsg::Leave { channel: "general".into() }).await;
    until(&mut all, "p7 is out", |p| p[0].c.device.members(&g).unwrap().len() == 7).await;
    let dm = all[0].c.device.group_for(&Conversation::direct("p0", "p1")).unwrap();
    all[7].raw.clear();
    let x = "AAAA".to_string();
    for g in [g.clone(), dm.clone()] {
        let e = all[0].c.device.epoch(&g).unwrap();
        all[7].ask(ClientMsg::Sealed { group: g.clone(), message: x.clone() }).await;
        all[7].ask(ClientMsg::Commit { group: g.clone(), epoch: e, message: x.clone(), welcome: None, added: vec![], removed: vec![] }).await;
        all[7].ask(ClientMsg::Rejoin { group: g.clone() }).await;
        all[7].ask(ClientMsg::GroupStart { group: g.clone() }).await;
    }
    settle(&mut all).await;
    let r = &all[7].raw;
    assert_eq!(r.iter().filter(|m| matches!(m, ServerMsg::Error { code, .. } if code == "NOT_JOINED")).count(), 2, "{r:?}");
    assert_eq!(r.iter().filter(|m| matches!(m, ServerMsg::CommitRefused { .. })).count(), 2);
    assert_eq!(r.iter().filter(|m| matches!(m, ServerMsg::GroupStarted { ok: false, .. })).count(), 2);
    all[2].c.say(&general(), "still works");
    settle(&mut all).await;
    assert!(all[6].got("p2: still works") && !all[7].got("p2: still works"));
}
