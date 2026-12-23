//! What a dishonest server, a removed member or a thief can try. Every test plays the server by hand.
use nexus_e2e::{identity::SIG, Cert, Commit, Conversation, Device, Event};
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_libcrux_crypto::Provider;
use openmls_traits::{crypto::OpenMlsCrypto, OpenMlsProvider};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

static N: AtomicU32 = AtomicU32::new(0);
const KEY: [u8; 32] = [7; 32];
fn path(n: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("nexus-e2e-{}-{}", std::process::id(), N.fetch_add(1, Ordering::Relaxed)));
    std::fs::create_dir_all(&d).unwrap();
    d.join(n)
}
fn dev(user: &str) -> Device { Device::create(&path(user), KEY, user).unwrap() }
fn pkg(d: &mut Device) -> Vec<u8> { d.key_packages(1).unwrap().remove(0) }
fn text(e: Event) -> (String, String, u64) { match e { Event::Message { line, missing, .. } => (line.from, line.text, missing), x => panic!("not a message: {x:?}") } }
/// Adds `new` and lets everyone already there follow.
fn invite(by: &mut Device, id: &str, new: &mut Device, others: &mut [&mut Device]) -> Commit {
    let p = pkg(new); let user = new.user().to_string();
    let c = by.add(id, &[(&user, p)]).unwrap();
    by.confirm(id).unwrap();
    for o in others { o.receive(id, &c.message).unwrap(); }
    new.join(c.welcome.as_ref().unwrap()).unwrap();
    c
}
fn pair() -> (Device, Device, String) {
    let (mut a, mut b) = (dev("Ada"), dev("bob"));
    let id = a.start(&Conversation::direct("Ada", "bob")).unwrap();
    invite(&mut a, &id, &mut b, &mut []);
    (a, b, id)
}
fn channel(names: &[&str]) -> (Vec<Device>, String) {
    let mut v = vec![dev(names[0])];
    let id = v[0].start(&Conversation::Channel("general".into())).unwrap();
    for n in &names[1..] {
        let mut d = dev(n);
        let (first, rest) = v.split_at_mut(1);
        invite(&mut first[0], &id, &mut d, &mut rest.iter_mut().collect::<Vec<_>>());
        v.push(d);
    }
    (v, id)
}

#[test]
fn private_talk_both_ways() {
    let (mut a, mut b, id) = pair();
    let w = a.send(&id, "hei Bob, dette er hemmelig").unwrap();
    assert!(!w.windows(8).any(|x| x == b"hemmelig"));
    assert_eq!(text(b.receive(&id, &w).unwrap()), ("Ada".into(), "hei Bob, dette er hemmelig".into(), 0));
    let w = b.send(&id, "svar").unwrap();
    assert_eq!(text(a.receive(&id, &w).unwrap()).1, "svar");
    assert_eq!(a.lines(&id).len(), 2, "own messages are kept, since nobody can open them again");
    assert_eq!(a.safety_number("bob").unwrap(), b.safety_number("ada").unwrap());
    assert_eq!(a.safety_number("bob").unwrap().split(' ').count(), 12);
}

#[test]
fn length_is_hidden() {
    let (mut a, _, id) = pair();
    let (x, y) = (a.send(&id, "ja").unwrap().len(), a.send(&id, &"nei ".repeat(20)).unwrap().len());
    assert_eq!(x, y);
}

#[test]
fn changed_replayed_reordered_and_held_back() {
    let (mut a, mut b, id) = pair();
    let w: Vec<_> = (1..=5).map(|i| a.send(&id, &format!("m{i}")).unwrap()).collect();
    for at in [0, w[0].len() / 2, w[0].len() - 1] { let mut x = w[0].clone(); x[at] ^= 1; assert!(b.receive(&id, &x).is_err(), "changed byte {at}"); }
    assert_eq!(text(b.receive(&id, &w[0]).unwrap()).1, "m1", "a changed copy doesn't use up the real one");
    assert!(b.receive(&id, &w[0]).is_err(), "replay");
    assert_eq!(text(b.receive(&id, &w[2]).unwrap()), ("Ada".into(), "m3".into(), 1), "one is missing, and that shows");
    assert_eq!(text(b.receive(&id, &w[1]).unwrap()).1, "m2", "late but fine");
    assert_eq!(text(b.receive(&id, &w[4]).unwrap()).2, 1);
    assert!(b.receive(&id, b"").is_err() && b.receive(&id, &[0xff; 300]).is_err());
}

#[test]
fn server_cannot_swap_keys() {
    let (mut a, mut bob) = (dev("ada"), dev("bob"));
    // the server hands out another person's keys, or keys it made itself in Bob's name
    let id = a.start(&Conversation::direct("ada", "bob")).unwrap();
    let mut eve = dev("eve");
    assert!(a.add(&id, &[("bob", pkg(&mut eve))]).is_err(), "somebody else's keys");
    a.add(&id, &[("bob", pkg(&mut bob))]).unwrap(); a.confirm(&id).unwrap();
    let mut fake = dev("bob");
    let id2 = a.start(&Conversation::Channel("x".into())).unwrap();
    let err = a.add(&id2, &[("bob", pkg(&mut fake))]).err().unwrap().to_string();
    assert!(err.starts_with("KEY_CHANGED"), "{err}");
    assert!(a.contacts().next().unwrap().offered.is_some(), "the user is asked");
    assert!(a.send(&id, "still there?").unwrap_err().to_string().contains("new key"), "nothing is sent meanwhile");
    assert!(a.mark_verified("bob").is_err());
    a.accept_new_key("bob").unwrap();
    assert!(!a.contacts().next().unwrap().verified);
    a.add(&id2, &[("bob", pkg(&mut fake))]).unwrap();
}

/// A device the server made, claiming to be Ada's. `own_account`: with an account key of its own; otherwise a stolen certificate.
fn forged(real: Option<&Cert>) -> Vec<u8> {
    let p = Provider::new().unwrap();
    let k = SignatureKeyPair::new(SIG).unwrap(); k.store(p.storage()).unwrap();
    let cert = match real {
        Some(c) => c.clone(),
        None => { let (s, pb) = p.crypto().signature_key_gen(SIG).unwrap(); Cert::issue(p.crypto(), &s, "ada", &pb, "0123456789abcdef", k.public()).unwrap() }
    };
    let cap = Capabilities::builder().ciphersuites(vec![nexus_e2e::device::SUITE]).credentials(vec![CredentialType::Basic]).extensions(vec![ExtensionType::LastResort]).build();
    let b = KeyPackage::builder().leaf_node_capabilities(cap).build(nexus_e2e::device::SUITE, &p, &k, CredentialWithKey { credential: BasicCredential::new(cert.to_bytes()).into(), signature_key: k.public().to_vec().into() }).unwrap();
    MlsMessageOut::from(b.key_package().clone()).to_bytes().unwrap()
}

#[test]
fn no_hidden_devices() {
    let (mut a, mut b, id) = pair();
    assert!(a.add(&id, &[("ada", forged(None))]).is_err(), "Ada's own device refuses a device her account didn't sign");
    assert!(b.add(&id, &[("ada", forged(None))]).is_err(), "and so does Bob's");
    let m = pkg(&mut a);
    let MlsMessageBodyIn::KeyPackage(k) = <MlsMessageIn as openmls::prelude::tls_codec::Deserialize>::tls_deserialize_exact(&m[..]).unwrap().extract() else { panic!() };
    let c = Cert::from_bytes(BasicCredential::try_from(k.unverified_credential().credential).unwrap().identity()).unwrap();
    assert!(b.add(&id, &[("ada", forged(Some(&c)))]).err().unwrap().to_string().contains("another key"), "a copied certificate is useless");
    let mut t = c.clone(); t.user = "bob".into();
    assert!(t.verify(Provider::new().unwrap().crypto()).is_err());
    let mut eve = dev("eve");
    assert!(b.add(&id, &[("eve", pkg(&mut eve))]).is_err(), "no third person in a private conversation");
    assert_eq!(b.members(&id).unwrap().len(), 2);
}

#[test]
fn removed_member_reads_nothing_more_and_new_member_nothing_old() {
    let (mut v, id) = channel(&["ada", "bob", "cy"]);
    let old = v[0].send(&id, "before Dan").unwrap();
    for d in &mut v[1..] { d.receive(&id, &old).unwrap(); }
    let c = v[0].remove(&id, "bob", None).unwrap(); v[0].confirm(&id).unwrap();
    assert_eq!(v[1].receive(&id, &c.message).unwrap(), Event::Removed { group: id.clone(), by: "ada".into() });
    assert_eq!(v[2].receive(&id, &c.message).unwrap(), Event::Members { group: id.clone(), by: "ada".into(), added: vec![], removed: vec!["bob".into()] });
    let w = v[2].send(&id, "without Bob").unwrap();
    assert!(v[1].receive(&id, &w).is_err() && v[1].send(&id, "let me in").is_err());
    v[0].receive(&id, &w).unwrap();
    let mut dan = dev("dan");
    { let (x, y) = v.split_at_mut(2); invite(&mut x[0], &id, &mut dan, &mut [&mut y[0]]); }
    assert!(dan.receive(&id, &old).is_err() && dan.receive(&id, &w).is_err(), "older messages stay closed");
    let w = v[2].send(&id, "hi Dan").unwrap();
    assert_eq!(text(dan.receive(&id, &w).unwrap()).1, "hi Dan");
}

#[test]
fn a_removed_device_that_never_heard_about_it() {
    let (mut v, id) = channel(&["ada", "bob", "cy"]);
    let c = v[0].remove(&id, "bob", None).unwrap(); v[0].confirm(&id).unwrap(); v[2].receive(&id, &c.message).unwrap();
    // the server keeps it from Bob and passes on what he writes with the old keys
    let w = v[1].send(&id, "am I still here?").unwrap();
    let after = v[0].send(&id, "secret now").unwrap();
    assert!(v[1].receive(&id, &after).is_err());
    let r = v[0].receive(&id, &w);
    if let Ok(e) = r { assert_eq!(text(e).0, "bob", "a late message is at most shown as Bob's own"); }
    for i in 0..4 { let c = v[0].rekey(&id).unwrap(); v[0].confirm(&id).unwrap(); v[2].receive(&id, &c.message).unwrap_or_else(|e| panic!("{i} {e}")); }
    let w = v[1].send(&id, "and now?").unwrap();
    assert!(v[0].receive(&id, &w).is_err(), "old keys are gone after a few changes");
}

#[test]
fn two_changes_at_once() {
    let (mut v, id) = channel(&["ada", "bob", "cy"]);
    let (x, y) = (v[0].rekey(&id).unwrap(), v[1].rekey(&id).unwrap());
    assert_eq!(x.epoch, y.epoch);
    v[0].confirm(&id).unwrap(); // the server took Ada's
    v[1].discard(&id).unwrap();
    for d in &mut v[1..] { d.receive(&id, &x.message).unwrap(); }
    assert!(v[2].receive(&id, &y.message).is_err(), "the losing change can't be used");
    let y = v[1].rekey(&id).unwrap(); v[1].confirm(&id).unwrap();
    v[0].receive(&id, &y.message).unwrap(); v[2].receive(&id, &y.message).unwrap();
    let w = v[1].send(&id, "together again").unwrap();
    for i in [0, 2] { assert_eq!(text(v[i].receive(&id, &w).unwrap()).1, "together again"); }
}

#[test]
fn second_device_with_the_recovery_key() {
    let (mut a, mut b, id) = pair();
    let (code, sealed) = a.backup().unwrap();
    assert_eq!(code.replace('-', "").len(), 48);
    assert!(Device::recover(&path("x"), KEY, "ada", &sealed, &"A".repeat(48)).is_err() && Device::recover(&path("x"), KEY, "bob", &sealed, &code).is_err(), "wrong key or wrong person");
    let mut a2 = Device::recover(&path("a2"), KEY, "Ada", &sealed, &code.to_lowercase()).unwrap();
    invite(&mut a, &id, &mut a2, &mut [&mut b]);
    let w = b.send(&id, "to both").unwrap();
    assert_eq!(text(a.receive(&id, &w).unwrap()).1, text(a2.receive(&id, &w).unwrap()).1);
    assert_eq!(b.contacts().count(), 1, "same person, no new key to accept");
    assert_eq!(a2.safety_number("bob").unwrap(), b.safety_number("ada").unwrap());
    // Bob can't throw out Ada's device, Ada can
    let lost = a2.device_id().to_string();
    assert!(b.remove(&id, "ada", Some(&lost)).is_err());
    let c = a.remove(&id, "ada", Some(&lost)).unwrap(); a.confirm(&id).unwrap(); b.receive(&id, &c.message).unwrap();
    let w = b.send(&id, "only the first").unwrap();
    assert!(a2.receive(&id, &w).is_err() && a.receive(&id, &w).is_ok());
}

#[test]
fn files_are_sealed_locked_and_survive_a_restart() {
    let p = path("ada"); let mut a = Device::create(&p, KEY, "ada").unwrap(); let mut b = dev("bob");
    let id = a.start(&Conversation::direct("ada", "bob")).unwrap(); invite(&mut a, &id, &mut b, &mut []);
    a.send(&id, "PLAINTEXT-MARKER").unwrap();
    assert!(Device::open(&p, KEY).err().unwrap().to_string().contains("in use"), "never two copies at once");
    drop(a);
    let raw = std::fs::read(&p).unwrap();
    assert!(!raw.windows(6).any(|w| w == b"MARKER" || w == b"accoun"));
    #[cfg(unix)] assert_eq!(std::os::unix::fs::PermissionsExt::mode(&std::fs::metadata(&p).unwrap().permissions()) & 0o777, 0o600);
    assert!(Device::open(&p, [8; 32]).is_err());
    let mut bad = raw.clone(); let n = bad.len() / 2; bad[n] ^= 1; std::fs::write(&p, &bad).unwrap(); assert!(Device::open(&p, KEY).is_err());
    std::fs::write(&p, &raw).unwrap();
    let mut a = Device::open(&p, KEY).unwrap();
    assert_eq!(a.lines(&id)[0].text, "PLAINTEXT-MARKER");
    let w = b.send(&id, "after restart").unwrap(); assert_eq!(text(a.receive(&id, &w).unwrap()).1, "after restart");
}

#[test]
fn healing_and_forgetting() {
    let p = path("ada"); let mut a = Device::create(&p, KEY, "ada").unwrap(); let mut b = dev("bob");
    let id = a.start(&Conversation::direct("ada", "bob")).unwrap(); invite(&mut a, &id, &mut b, &mut []);
    let first = b.send(&id, "read once").unwrap(); a.receive(&id, &first).unwrap();
    // a thief copies Ada's file with its key
    drop(a); let stolen = path("stolen"); std::fs::copy(&p, &stolen).unwrap();
    let (mut a, mut thief) = (Device::open(&p, KEY).unwrap(), Device::open(&stolen, KEY).unwrap());
    assert!(thief.receive(&id, &first).is_err(), "keys of read messages are gone");
    let c = a.rekey(&id).unwrap(); a.confirm(&id).unwrap(); b.receive(&id, &c.message).unwrap();
    let _ = thief.receive(&id, &c.message);
    let w = b.send(&id, "healed").unwrap();
    assert!(thief.receive(&id, &w).is_err(), "new keys lock the thief out");
    assert_eq!(text(a.receive(&id, &w).unwrap()).1, "healed");
    for i in 0..100 { assert!(!a.needs_rekey(&id), "{i}"); a.send(&id, "x").unwrap(); }
    assert!(a.needs_rekey(&id));
}

#[test]
fn garbage_never_crashes() {
    let (mut a, mut b, id) = pair();
    let (kp, msg) = (pkg(&mut b), a.send(&id, "x").unwrap());
    let c = a.rekey(&id).unwrap();
    let mut seed = 1u64; let mut rnd = |n: usize| { seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17; seed as usize % n };
    for i in 0..400 {
        for src in [&kp, &msg, &c.message] {
            let mut x = src.clone();
            match i % 3 { 0 => { let at = rnd(x.len()); x[at] ^= 1 << rnd(8); } 1 => x.truncate(rnd(x.len())), _ => { let at = rnd(x.len()); let n = rnd(64).min(x.len() - at); x.drain(at..at + n); } }
            if x == *src { continue; }
            assert!(b.receive(&id, &x).is_err()); assert!(b.join(&x).is_err());
            if std::ptr::eq(src, &kp) { assert!(a.add(&id, &[("bob", x)]).is_err()); }
        }
    }
    b.receive(&id, &msg).unwrap();
    assert_eq!(b.groups().count(), 1);
}

#[test]
fn written_just_before_someone_came_in() {
    let (mut v, id) = channel(&["ada", "bob"]);
    let early = v[1].send(&id, "bob hasn't heard yet").unwrap();
    let mut c = dev("cat");
    invite(&mut v[0], &id, &mut c, &mut []);
    assert!(c.from_before(&id, &early) && c.receive(&id, &early).is_err());
    assert_eq!(text(v[0].receive(&id, &early).unwrap()).1, "bob hasn't heard yet", "the others can still read it");
    let now = v[0].send(&id, "welcome").unwrap();
    assert!(!c.from_before(&id, &now));
    assert_eq!(text(c.receive(&id, &now).unwrap()).1, "welcome");
}

#[test]
fn an_old_invitation_never_works_again() {
    let (mut a, mut b, id) = pair();
    let c = a.remove(&id, "ada", None);
    assert!(c.is_err(), "nobody can take out themselves");
    let mut v = channel(&["ada", "bob"]);
    let (g, bob) = (v.1.clone(), 1);
    let mut cat = dev("cat");
    let old = { let (x, y) = v.0.split_at_mut(1); invite(&mut x[0], &g, &mut cat, &mut [&mut y[bob - 1]]) };
    cat.forget(&g).unwrap();
    assert!(cat.join(old.welcome.as_ref().unwrap()).is_err(), "going back would use message keys twice");
    assert!(!cat.is_in(&g) && b.is_in(&id) && b.join(old.welcome.as_ref().unwrap()).is_err());
}
