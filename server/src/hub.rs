//! Connected clients and the handling of every client frame.

use crate::db::{now, Db, User};
use nexus_proto::*;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use tokio::sync::mpsc::UnboundedSender;

const RATE_MSGS: usize = 30;
const RATE_WINDOW_SECS: u64 = 10;

/// What the writer task of a connection should do.
pub enum Out {
    Frame(String),
    Close,
}

pub struct Conn {
    pub user: Option<User>,
    pub token: Option<String>,
    pub channels: HashSet<String>,
    pub tx: UnboundedSender<Out>,
    sent: Vec<Instant>,
}

pub struct Config {
    pub name: String,
    pub members_can_invite: bool,
}

pub struct Hub {
    pub db: Mutex<Db>,
    pub config: Config,
    conns: Mutex<HashMap<u64, Conn>>,
    next_id: AtomicU64,
}

fn frame(msg: &ServerMsg) -> String {
    serde_json::to_string(msg).expect("serialize")
}

impl Hub {
    pub fn new(db: Db, config: Config) -> Arc<Hub> {
        Arc::new(Hub { db: Mutex::new(db), config, conns: Mutex::new(HashMap::new()), next_id: AtomicU64::new(1) })
    }

    pub fn connect(&self, tx: UnboundedSender<Out>) -> u64 {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let hello = ServerMsg::Hello { server: self.config.name.clone(), version: env!("CARGO_PKG_VERSION").into(), protocol: PROTOCOL_VERSION };
        let _ = tx.send(Out::Frame(frame(&hello)));
        self.conns.lock().unwrap().insert(id, Conn { user: None, token: None, channels: HashSet::new(), tx, sent: Vec::new() });
        id
    }

    pub fn disconnect(&self, id: u64) {
        let gone = self.conns.lock().unwrap().remove(&id);
        if let Some(Conn { user: Some(u), .. }) = gone {
            let _ = self.db.lock().unwrap().touch(&u.id);
            if !self.is_online(&u.id) {
                self.broadcast_all(&ServerMsg::Presence { username: u.name, online: false }, None);
            }
        }
    }

    pub fn is_authed(&self, id: u64) -> bool {
        self.conns.lock().unwrap().get(&id).map(|c| c.user.is_some()).unwrap_or(false)
    }

    fn send(&self, id: u64, msg: &ServerMsg) {
        if let Some(c) = self.conns.lock().unwrap().get(&id) {
            let _ = c.tx.send(Out::Frame(frame(msg)));
        }
    }

    fn close(&self, id: u64) {
        if let Some(c) = self.conns.lock().unwrap().get(&id) {
            let _ = c.tx.send(Out::Close);
        }
    }

    fn is_online(&self, user_id: &str) -> bool {
        self.conns.lock().unwrap().values().any(|c| c.user.as_ref().map(|u| u.id == user_id).unwrap_or(false))
    }

    fn broadcast_all(&self, msg: &ServerMsg, except: Option<u64>) {
        let f = frame(msg);
        for (id, c) in self.conns.lock().unwrap().iter() {
            if Some(*id) != except && c.user.is_some() {
                let _ = c.tx.send(Out::Frame(f.clone()));
            }
        }
    }

    fn broadcast_channel(&self, channel: &str, msg: &ServerMsg, except: Option<u64>) {
        let f = frame(msg);
        for (id, c) in self.conns.lock().unwrap().iter() {
            if Some(*id) != except && c.channels.contains(channel) {
                let _ = c.tx.send(Out::Frame(f.clone()));
            }
        }
    }

    fn send_to_user(&self, user_id: &str, msg: &ServerMsg) {
        let f = frame(msg);
        for c in self.conns.lock().unwrap().values() {
            if c.user.as_ref().map(|u| u.id == user_id).unwrap_or(false) {
                let _ = c.tx.send(Out::Frame(f.clone()));
            }
        }
    }

    /// Ends every live connection of a user (except one), telling them why.
    fn sign_out_user(&self, user_id: &str, reason: &str, except: Option<u64>) {
        let f = frame(&ServerMsg::SignedOut { reason: reason.into() });
        let mut conns = self.conns.lock().unwrap();
        for (id, c) in conns.iter_mut() {
            if Some(*id) != except && c.user.as_ref().map(|u| u.id == user_id).unwrap_or(false) {
                let _ = c.tx.send(Out::Frame(f.clone()));
                let _ = c.tx.send(Out::Close);
                c.user = None;
                c.channels.clear();
            }
        }
    }

    fn me(&self, id: u64) -> Option<User> {
        self.conns.lock().unwrap().get(&id).and_then(|c| c.user.clone())
    }

    fn joined(&self, id: u64) -> HashSet<String> {
        self.conns.lock().unwrap().get(&id).map(|c| c.channels.clone()).unwrap_or_default()
    }

    fn rate_ok(&self, id: u64) -> bool {
        let mut conns = self.conns.lock().unwrap();
        let Some(c) = conns.get_mut(&id) else { return false };
        let now = Instant::now();
        c.sent.retain(|t| now.duration_since(*t).as_secs() < RATE_WINDOW_SECS);
        if c.sent.len() >= RATE_MSGS {
            return false;
        }
        c.sent.push(now);
        true
    }

    fn channel_list(&self, id: u64) -> Vec<ChannelInfo> {
        let joined = self.joined(id);
        self.db.lock().unwrap().list_channels(&|n| joined.contains(n)).unwrap_or_default()
    }

    fn online_count(&self) -> usize {
        let conns = self.conns.lock().unwrap();
        conns.values().filter_map(|c| c.user.as_ref().map(|u| u.id.clone())).collect::<HashSet<_>>().len()
    }

    /// Marks a connection as signed in, ends the account's other sessions, and announces presence.
    fn sign_in(&self, id: u64, user: User, token: String) {
        let was_online = self.is_online(&user.id);
        self.sign_out_user(&user.id, "You signed in somewhere else.", Some(id));
        {
            let db = self.db.lock().unwrap();
            let _ = db.end_other_sessions(&user.id, &token);
            let _ = db.touch(&user.id);
        }
        if let Some(c) = self.conns.lock().unwrap().get_mut(&id) {
            c.user = Some(user.clone());
            c.token = Some(token);
        }
        if !was_online {
            self.broadcast_all(&ServerMsg::Presence { username: user.name, online: true }, Some(id));
        }
    }

    fn me_info(u: &User) -> Me {
        Me { username: u.name.clone(), role: u.role, since: u.created }
    }

    fn find_user(&self, raw: &str) -> Option<User> {
        self.db.lock().unwrap().user_by_name(&clean_user(raw)).ok().flatten()
    }

    /// Handles one frame. Returns false when the connection should close.
    pub fn handle(&self, id: u64, text: &str) -> bool {
        let msg: ClientMsg = match serde_json::from_str(text) {
            Ok(m) => m,
            Err(_) => {
                self.send(id, &ServerMsg::err("BAD_REQUEST", "That request was not understood."));
                return true;
            }
        };
        let me = self.me(id);
        match (msg, me) {
            (ClientMsg::Ping, _) => self.send(id, &ServerMsg::Pong),

            (ClientMsg::Register { .. } | ClientMsg::Auth { .. }, Some(_)) => {
                self.send(id, &ServerMsg::err("ALREADY_SIGNED_IN", "You are already signed in."))
            }

            (ClientMsg::Register { invite, username }, None) => {
                let username = username.trim().to_string();
                if !valid_username(&username) {
                    return self.reply_err(id, "BAD_USERNAME", "Usernames are 2–24 letters, digits, _, - or .");
                }
                let result = {
                    let db = self.db.lock().unwrap();
                    match db.username_taken(&username) {
                        Ok(true) => Err(("USERNAME_TAKEN", format!("'{username}' is taken."))),
                        Ok(false) => match db.consume_invite(&invite) {
                            Ok(Some(role)) => db
                                .create_user(&username, role)
                                .and_then(|acc| Ok((db.create_session(&acc.user.id)?, acc)))
                                .map_err(|_| ("SERVER", "Could not create the account.".to_string())),
                            _ => Err(("BAD_INVITE", "That invite is not valid, has expired or was already used.".to_string())),
                        },
                        Err(_) => Err(("SERVER", "Something went wrong.".to_string())),
                    }
                };
                match result {
                    Ok((token, acc)) => {
                        self.sign_in(id, acc.user.clone(), token.clone());
                        let channels = self.channel_list(id);
                        self.send(id, &ServerMsg::Registered { passkey: acc.passkey, token, me: Self::me_info(&acc.user), channels });
                    }
                    Err((code, text)) => self.send(id, &ServerMsg::err(code, text)),
                }
            }

            (ClientMsg::Auth { passkey, token }, None) => {
                let found = {
                    let db = self.db.lock().unwrap();
                    if let Some(pk) = passkey.as_deref().filter(|p| !p.is_empty()) {
                        db.user_by_passkey(pk).ok().flatten().and_then(|u| db.create_session(&u.id).ok().map(|t| (u, t)))
                    } else if let Some(t) = token.as_deref().filter(|t| !t.is_empty()) {
                        db.user_by_session(t).ok().flatten().map(|u| (u, t.to_string()))
                    } else {
                        None
                    }
                };
                let Some((user, token)) = found else {
                    return self.reply_err(id, "BAD_AUTH", "Passkey or session not recognised.");
                };
                let ban = self.db.lock().unwrap().sanction(&user.id, "ban").ok().flatten();
                if ban.is_some() {
                    self.send(id, &ServerMsg::SignedOut { reason: "This account is banned.".into() });
                    return false;
                }
                self.sign_in(id, user.clone(), token.clone());
                let channels = self.channel_list(id);
                self.send(id, &ServerMsg::AuthOk { token, me: Self::me_info(&user), channels, online: self.online_count() });
            }

            (_, None) => self.send(id, &ServerMsg::err("NOT_SIGNED_IN", "Sign in first.")),

            (ClientMsg::Logout, Some(me)) => {
                let token = self.conns.lock().unwrap().get(&id).and_then(|c| c.token.clone());
                if let Some(t) = token {
                    let _ = self.db.lock().unwrap().end_session(&t);
                }
                self.send(id, &ServerMsg::SignedOut { reason: format!("Signed out, {}.", me.name) });
                return false;
            }

            (ClientMsg::Whoami, Some(me)) => self.send(id, &ServerMsg::Whoami { me: Self::me_info(&me) }),

            (ClientMsg::Channels, Some(_)) => {
                let items = self.channel_list(id);
                self.send(id, &ServerMsg::Channels { items })
            }

            (ClientMsg::Users, Some(_)) => {
                let online: HashSet<String> =
                    self.conns.lock().unwrap().values().filter_map(|c| c.user.as_ref().map(|u| u.id.clone())).collect();
                let db = self.db.lock().unwrap();
                let users = db.list_users().unwrap_or_default();
                let items = users
                    .into_iter()
                    .map(|u| UserInfo { online: online.contains(&u.id), username: u.name, role: u.role, last_seen: u.last_seen })
                    .collect();
                drop(db);
                self.send(id, &ServerMsg::Users { items })
            }

            (ClientMsg::Join { channel }, Some(me)) => {
                let channel = clean_channel(&channel);
                let (exists, history) = {
                    let db = self.db.lock().unwrap();
                    (db.channel_exists(&channel).unwrap_or(false), db.history(&channel, None).unwrap_or_default())
                };
                if !exists {
                    return self.reply_err(id, "NOT_FOUND", format!("#{channel} does not exist."));
                }
                let newly = self.conns.lock().unwrap().get_mut(&id).map(|c| c.channels.insert(channel.clone())).unwrap_or(false);
                self.send(id, &ServerMsg::History { channel: channel.clone(), joined: true, messages: history });
                if newly {
                    self.broadcast_channel(&channel, &ServerMsg::System { channel: channel.clone(), text: format!("{} joined", me.name) }, Some(id));
                }
            }

            (ClientMsg::Leave { channel }, Some(me)) => {
                let channel = clean_channel(&channel);
                let was = self.conns.lock().unwrap().get_mut(&id).map(|c| c.channels.remove(&channel)).unwrap_or(false);
                if was {
                    self.broadcast_channel(&channel, &ServerMsg::System { channel: channel.clone(), text: format!("{} left", me.name) }, Some(id));
                }
                self.send(id, &ServerMsg::Left { channel });
            }

            (ClientMsg::Msg { channel, text }, Some(me)) => {
                let channel = clean_channel(&channel);
                let text = text.trim().to_string();
                if text.is_empty() {
                    return true;
                }
                if text.chars().count() > MAX_TEXT {
                    return self.reply_err(id, "TOO_LONG", format!("Messages can be at most {MAX_TEXT} characters."));
                }
                if !self.joined(id).contains(&channel) {
                    return self.reply_err(id, "NOT_JOINED", format!("Join #{channel} first."));
                }
                if !self.rate_ok(id) {
                    return self.reply_err(id, "RATE_LIMITED", "Slow down a little.");
                }
                if let Some(e) = self.muted_text(&me) {
                    return self.reply_err(id, "MUTED", e);
                }
                match self.db.lock().unwrap().store_message(&channel, &me, &text) {
                    Ok(m) => self.broadcast_channel(&channel, &ServerMsg::Msg { message: m }, None),
                    Err(_) => self.send(id, &ServerMsg::err("SERVER", "Could not save the message.")),
                }
            }

            (ClientMsg::History { channel, before }, Some(_)) => {
                let channel = clean_channel(&channel);
                let messages = self.db.lock().unwrap().history(&channel, before).unwrap_or_default();
                self.send(id, &ServerMsg::History { channel, joined: false, messages });
            }

            (ClientMsg::Search { channel, query }, Some(_)) => {
                let channel = clean_channel(&channel);
                let query = query.trim().to_string();
                if query.len() < 2 {
                    return self.reply_err(id, "BAD_REQUEST", "Search for at least 2 characters.");
                }
                let messages = self.db.lock().unwrap().search(&channel, &query).unwrap_or_default();
                self.send(id, &ServerMsg::SearchResults { channel, query, messages });
            }

            (ClientMsg::Dm { to, text }, Some(me)) => {
                let text = text.trim().to_string();
                if text.is_empty() {
                    return true;
                }
                if text.chars().count() > MAX_TEXT {
                    return self.reply_err(id, "TOO_LONG", format!("Messages can be at most {MAX_TEXT} characters."));
                }
                let Some(other) = self.find_user(&to) else {
                    return self.reply_err(id, "NOT_FOUND", format!("No user called {}.", clean_user(&to)));
                };
                if other.id == me.id {
                    return self.reply_err(id, "BAD_REQUEST", "That is you.");
                }
                if !self.rate_ok(id) {
                    return self.reply_err(id, "RATE_LIMITED", "Slow down a little.");
                }
                if let Some(e) = self.muted_text(&me) {
                    return self.reply_err(id, "MUTED", e);
                }
                let blocked = self.db.lock().unwrap().is_blocked(&other.id, &me.id).unwrap_or(false);
                if blocked {
                    // The sender is not told they are blocked; the message is just not delivered or kept.
                    let fake = DirectMessage { id: 0, from: me.name.clone(), to: other.name.clone(), text, ts: now() };
                    self.send(id, &ServerMsg::Dm { message: fake });
                    return true;
                }
                match self.db.lock().unwrap().store_dm(&me, &other, &text) {
                    Ok(m) => {
                        self.send_to_user(&me.id, &ServerMsg::Dm { message: m.clone() });
                        self.send_to_user(&other.id, &ServerMsg::Dm { message: m });
                    }
                    Err(_) => self.send(id, &ServerMsg::err("SERVER", "Could not save the message.")),
                }
            }

            (ClientMsg::DmHistory { with, before }, Some(me)) => {
                let Some(other) = self.find_user(&with) else {
                    return self.reply_err(id, "NOT_FOUND", format!("No user called {}.", clean_user(&with)));
                };
                let messages = self.db.lock().unwrap().dm_history(&me, &other, before).unwrap_or_default();
                self.send(id, &ServerMsg::DmHistory { with: other.name, messages });
            }

            (ClientMsg::DmList, Some(me)) => {
                let conversations = self.db.lock().unwrap().dm_list(&me).unwrap_or_default();
                self.send(id, &ServerMsg::DmList { conversations });
            }

            (ClientMsg::CreateChannel { name, description }, Some(me)) => {
                if me.role < Role::Admin {
                    return self.reply_err(id, "FORBIDDEN", "Only admins can create channels.");
                }
                let name = clean_channel(&name);
                if !valid_channel(&name) {
                    return self.reply_err(id, "BAD_REQUEST", "Channel names are 1–32 lower-case letters, digits or -.");
                }
                let res = {
                    let db = self.db.lock().unwrap();
                    if db.channel_exists(&name).unwrap_or(true) { Err(()) } else { db.create_channel(&name, description.trim()).map_err(|_| ()) }
                };
                match res {
                    Ok(()) => {
                        self.broadcast_all(&ServerMsg::Notice { text: format!("{} created #{name}.", me.name) }, None);
                        let targets: Vec<(UnboundedSender<Out>, HashSet<String>)> = self
                            .conns
                            .lock()
                            .unwrap()
                            .values()
                            .filter(|c| c.user.is_some())
                            .map(|c| (c.tx.clone(), c.channels.clone()))
                            .collect();
                        for (tx, joined) in targets {
                            let items = self.db.lock().unwrap().list_channels(&|n| joined.contains(n)).unwrap_or_default();
                            let _ = tx.send(Out::Frame(frame(&ServerMsg::Channels { items })));
                        }
                    }
                    Err(()) => self.send(id, &ServerMsg::err("EXISTS", format!("#{name} already exists."))),
                }
            }

            (ClientMsg::DeleteChannel { name }, Some(me)) => {
                if me.role < Role::Admin {
                    return self.reply_err(id, "FORBIDDEN", "Only admins can delete channels.");
                }
                let name = clean_channel(&name);
                if name == "general" {
                    return self.reply_err(id, "FORBIDDEN", "#general cannot be deleted.");
                }
                if self.db.lock().unwrap().delete_channel(&name).unwrap_or(false) {
                    self.broadcast_channel(&name, &ServerMsg::Left { channel: name.clone() }, None);
                    for c in self.conns.lock().unwrap().values_mut() {
                        c.channels.remove(&name);
                    }
                    self.broadcast_all(&ServerMsg::Notice { text: format!("{} deleted #{name}.", me.name) }, None);
                } else {
                    self.send(id, &ServerMsg::err("NOT_FOUND", format!("#{name} does not exist.")));
                }
            }

            (ClientMsg::InviteCreate { role }, Some(me)) => {
                let role = role.unwrap_or(Role::Member);
                let allowed = if me.role == Role::Member {
                    self.config.members_can_invite && role == Role::Member
                } else {
                    role < me.role
                };
                if !allowed {
                    return self.reply_err(id, "FORBIDDEN", format!("You cannot create {} invites.", role.name()));
                }
                match self.db.lock().unwrap().create_invite(role, Some(&me.id)) {
                    Ok((iid, code, expires)) => self.send(id, &ServerMsg::InviteCreated { id: iid, code, role, expires }),
                    Err(_) => self.send(id, &ServerMsg::err("SERVER", "Could not create the invite.")),
                }
            }

            (ClientMsg::InviteList, Some(me)) => {
                if me.role < Role::Admin {
                    return self.reply_err(id, "FORBIDDEN", "Only admins can list invites.");
                }
                let items = self.db.lock().unwrap().list_invites().unwrap_or_default();
                self.send(id, &ServerMsg::Invites { items });
            }

            (ClientMsg::InviteRevoke { id: iid }, Some(me)) => {
                if me.role < Role::Admin {
                    return self.reply_err(id, "FORBIDDEN", "Only admins can revoke invites.");
                }
                if self.db.lock().unwrap().revoke_invite(&iid).unwrap_or(false) {
                    self.send(id, &ServerMsg::ok(format!("Invite {} revoked.", iid.to_ascii_uppercase())));
                } else {
                    self.send(id, &ServerMsg::err("NOT_FOUND", "No unused invite with that id."));
                }
            }

            (ClientMsg::Kick { target, reason }, Some(me)) => {
                let Some(t) = self.target_below(id, &me, &target, Role::Moderator) else { return true };
                let why = if reason.trim().is_empty() { String::new() } else { format!(" Reason: {}", reason.trim()) };
                self.sign_out_user(&t.id, &format!("You were removed by {}.{}", me.name, why), None);
                self.broadcast_all(&ServerMsg::Notice { text: format!("{} was removed by {}.", t.name, me.name) }, None);
            }

            (ClientMsg::Mute { target, minutes, reason }, Some(me)) => {
                let Some(t) = self.target_below(id, &me, &target, Role::Moderator) else { return true };
                let until = minutes.map(|m| now() + i64::from(m.max(1)) * 60);
                let _ = self.db.lock().unwrap().set_sanction(&t.id, "mute", until);
                let span = minutes.map(|m| format!(" for {m} min")).unwrap_or_default();
                let why = if reason.trim().is_empty() { String::new() } else { format!(" Reason: {}", reason.trim()) };
                self.send_to_user(&t.id, &ServerMsg::Notice { text: format!("You were muted{span} by {}.{why}", me.name) });
                self.send(id, &ServerMsg::ok(format!("{} is muted{span}.", t.name)));
            }

            (ClientMsg::Unmute { target }, Some(me)) => {
                let Some(t) = self.target_below(id, &me, &target, Role::Moderator) else { return true };
                let _ = self.db.lock().unwrap().lift_sanction(&t.id, "mute");
                self.send_to_user(&t.id, &ServerMsg::Notice { text: "You are no longer muted.".into() });
                self.send(id, &ServerMsg::ok(format!("{} is no longer muted.", t.name)));
            }

            (ClientMsg::Ban { target, reason }, Some(me)) => {
                let Some(t) = self.target_below(id, &me, &target, Role::Admin) else { return true };
                {
                    let db = self.db.lock().unwrap();
                    let _ = db.set_sanction(&t.id, "ban", None);
                    let _ = db.end_all_sessions(&t.id);
                }
                let why = if reason.trim().is_empty() { String::new() } else { format!(" Reason: {}", reason.trim()) };
                self.sign_out_user(&t.id, &format!("This account was banned by {}.{}", me.name, why), None);
                self.broadcast_all(&ServerMsg::Notice { text: format!("{} was banned by {}.", t.name, me.name) }, None);
            }

            (ClientMsg::Unban { target }, Some(me)) => {
                let Some(t) = self.target_below(id, &me, &target, Role::Admin) else { return true };
                let lifted = self.db.lock().unwrap().lift_sanction(&t.id, "ban").unwrap_or(false);
                self.send(id, &if lifted { ServerMsg::ok(format!("{} is unbanned.", t.name)) } else { ServerMsg::err("NOT_FOUND", format!("{} is not banned.", t.name)) });
            }

            (ClientMsg::SetRole { target, role }, Some(me)) => {
                let Some(t) = self.target_below(id, &me, &target, Role::Admin) else { return true };
                if role >= me.role {
                    return self.reply_err(id, "FORBIDDEN", "You can only give ranks below your own.");
                }
                let _ = self.db.lock().unwrap().set_role(&t.id, role);
                for c in self.conns.lock().unwrap().values_mut() {
                    if let Some(u) = c.user.as_mut().filter(|u| u.id == t.id) {
                        u.role = role;
                    }
                }
                self.send_to_user(&t.id, &ServerMsg::Notice { text: format!("{} made you {}.", me.name, role.name()) });
                self.send(id, &ServerMsg::ok(format!("{} is now {}.", t.name, role.name())));
            }

            (ClientMsg::Block { target }, Some(me)) => self.set_block(id, &me, &target, true),
            (ClientMsg::Unblock { target }, Some(me)) => self.set_block(id, &me, &target, false),

            (ClientMsg::DeleteAccount { confirm }, Some(me)) => {
                if confirm.trim() != me.name {
                    return self.reply_err(id, "BAD_REQUEST", "Type your username exactly to confirm.");
                }
                if me.role == Role::Owner {
                    let owners = self.db.lock().unwrap().list_users().unwrap_or_default().iter().filter(|u| u.role == Role::Owner).count();
                    if owners <= 1 {
                        return self.reply_err(id, "FORBIDDEN", "You are the only owner. Make someone else owner first.");
                    }
                }
                let _ = self.db.lock().unwrap().delete_user(&me.id);
                self.sign_out_user(&me.id, "Your account and everything you wrote are deleted.", None);
                return false;
            }
        }
        true
    }

    fn set_block(&self, id: u64, me: &User, target: &str, on: bool) {
        let Some(t) = self.find_user(target) else {
            self.send(id, &ServerMsg::err("NOT_FOUND", format!("No user called {}.", clean_user(target))));
            return;
        };
        let _ = self.db.lock().unwrap().block(&me.id, &t.id, on);
        let text = if on { format!("{} is blocked. Their direct messages will not reach you.", t.name) } else { format!("{} is unblocked.", t.name) };
        self.send(id, &ServerMsg::ok(text));
    }

    fn reply_err(&self, id: u64, code: &str, text: impl Into<String>) -> bool {
        self.send(id, &ServerMsg::err(code, text));
        true
    }

    fn muted_text(&self, me: &User) -> Option<String> {
        match self.db.lock().unwrap().sanction(&me.id, "mute").ok().flatten() {
            Some(Some(until)) => Some(format!("You are muted for {} more min.", ((until - now()) / 60).max(1))),
            Some(None) => Some("You are muted.".into()),
            None => None,
        }
    }

    /// Finds `raw` and checks that `me` has at least `need` and outranks the target.
    fn target_below(&self, id: u64, me: &User, raw: &str, need: Role) -> Option<User> {
        if me.role < need {
            self.send(id, &ServerMsg::err("FORBIDDEN", format!("You need to be {} or higher.", need.name())));
            return None;
        }
        let Some(t) = self.find_user(raw) else {
            self.send(id, &ServerMsg::err("NOT_FOUND", format!("No user called {}.", clean_user(raw))));
            return None;
        };
        if t.role >= me.role {
            self.send(id, &ServerMsg::err("FORBIDDEN", format!("{} is not below your rank.", t.name)));
            return None;
        }
        Some(t)
    }

    /// Used by the auth timeout.
    pub fn close_if_unauthed(&self, id: u64) {
        if !self.is_authed(id) {
            self.send(id, &ServerMsg::err("TIMEOUT", "Sign in within 30 seconds."));
            self.close(id);
        }
    }
}
