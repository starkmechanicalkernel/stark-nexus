//! Stark NEXUS wire protocol.
//!
//! Every frame is one JSON object over a WebSocket. Clients send `{"op": ...}` frames
//! ([`ClientMsg`]); the server sends `{"type": ...}` frames ([`ServerMsg`]).
//!
//! Copyright 2026 Stark Mechanical Kernel (StarkMK). Apache License 2.0; see LICENSE and NOTICE.

use serde::{Deserialize, Serialize};

/// 2: messages are end-to-end encrypted, and there is no other way to send them.
pub const PROTOCOL_VERSION: u32 = 2;
/// Longest chat or direct message, in characters.
pub const MAX_TEXT: usize = 4000;

/// Ranks, lowest to highest. Each rank can act only on ranks below its own.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Member,
    Moderator,
    Admin,
    Owner,
}

impl Role {
    pub fn as_i64(self) -> i64 {
        match self {
            Role::Member => 0,
            Role::Moderator => 1,
            Role::Admin => 2,
            Role::Owner => 3,
        }
    }
    pub fn from_i64(v: i64) -> Role {
        match v {
            1 => Role::Moderator,
            2 => Role::Admin,
            3 => Role::Owner,
            _ => Role::Member,
        }
    }
    pub fn parse(s: &str) -> Option<Role> {
        match s.trim().to_ascii_lowercase().as_str() {
            "member" | "user" => Some(Role::Member),
            "moderator" | "mod" => Some(Role::Moderator),
            "admin" => Some(Role::Admin),
            "owner" => Some(Role::Owner),
            _ => None,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Role::Member => "member",
            Role::Moderator => "moderator",
            Role::Admin => "admin",
            Role::Owner => "owner",
        }
    }
}

/// Frames from a client to the server.
#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum ClientMsg {
    /// Create an account with a one-time invite code (`TEMP-...`).
    Register { invite: String, username: String },
    /// Sign in with a passkey (`NX-...`) or a saved session token.
    Auth {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        passkey: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        token: Option<String>,
    },
    Ping,
    Logout,
    Whoami,
    Channels,
    Users,
    Join { channel: String },
    Leave { channel: String },
    Msg { channel: String, text: String },
    /// Older messages in a channel, before message id `before`.
    History { channel: String, #[serde(default)] before: Option<i64> },
    Search { channel: String, query: String },
    Dm { to: String, text: String },
    DmHistory { with: String, #[serde(default)] before: Option<i64> },
    DmList,
    CreateChannel { name: String, #[serde(default)] description: String },
    DeleteChannel { name: String },
    InviteCreate { #[serde(default)] role: Option<Role> },
    InviteList,
    InviteRevoke { id: String },
    Kick { target: String, #[serde(default)] reason: String },
    Mute { target: String, #[serde(default)] minutes: Option<u32>, #[serde(default)] reason: String },
    Unmute { target: String },
    Ban { target: String, #[serde(default)] reason: String },
    Unban { target: String },
    SetRole { target: String, role: Role },
    Block { target: String },
    Unblock { target: String },
    /// Deletes your own account and everything you wrote. `confirm` must equal your username.
    DeleteAccount { confirm: String },

    // End-to-end encryption. Everything called `data`, `package`, `message` or `welcome` is base64 the server can't open.
    /// Says which device this is. The server answers with [`ServerMsg::DeviceOk`], then what waited, then [`ServerMsg::Synced`].
    Device { device: String },
    /// Keys others need to reach this device. `last` is used again and again when the others have run out.
    Packages { items: Vec<String>, last: String },
    /// Starts a conversation. The first one wins.
    GroupStart { group: String },
    /// Changes who is in a conversation, or its keys. Only accepted if nobody else changed it first.
    Commit { group: String, epoch: u64, message: String, #[serde(default)] welcome: Option<String>, #[serde(default)] added: Vec<DeviceRef>, #[serde(default)] removed: Vec<DeviceRef> },
    Sealed { group: String, message: String },
    /// Everything up to and including `n` is handled and can be deleted.
    Ack { n: u64 },
    /// This device lost its place in a conversation and needs a new invitation.
    Rejoin { group: String },
    BackupPut { data: String },
    BackupGet,
    Devices,
    DeviceRemove { device: String },
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq, Hash)]
pub struct DeviceRef {
    pub user: String,
    pub device: String,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct Invited {
    pub user: String,
    pub device: String,
    pub package: String,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct DeviceInfo {
    pub device: String,
    pub created: i64,
    pub seen: i64,
    pub this: bool,
}

/// What a delivery is.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Message,
    Commit,
    Welcome,
    /// This device's own change was accepted.
    Accepted,
    /// The server can't keep this device up to date in the conversation: start again.
    Reset,
}
impl Kind {
    pub fn as_i64(self) -> i64 { self as i64 }
    pub fn from_i64(v: i64) -> Kind {
        match v { 0 => Kind::Message, 1 => Kind::Commit, 2 => Kind::Welcome, 3 => Kind::Accepted, _ => Kind::Reset }
    }
}

/// Which conversation a group belongs to: `dm/ada/bob/<random>` or `ch/general/<random>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Talk {
    Direct(String, String),
    Channel(String),
}
impl Talk {
    pub fn of(group: &str) -> Option<Talk> {
        let p: Vec<&str> = group.split('/').collect();
        let random = |r: &str| r.len() == 32 && r.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        if group != group.to_ascii_lowercase() { return None; }
        match p.as_slice() {
            ["dm", a, b, r] if random(r) && a < b && valid_username(a) && valid_username(b) => Some(Talk::Direct((*a).into(), (*b).into())),
            ["ch", c, r] if random(r) && valid_channel(c) => Some(Talk::Channel((*c).into())),
            _ => None,
        }
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct Me {
    pub username: String,
    pub role: Role,
    pub since: i64,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct Message {
    pub id: i64,
    pub channel: String,
    pub from: String,
    pub role: Role,
    pub text: String,
    pub ts: i64,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct DirectMessage {
    pub id: i64,
    pub from: String,
    pub to: String,
    pub text: String,
    pub ts: i64,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct ChannelInfo {
    pub name: String,
    pub description: String,
    pub joined: bool,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct UserInfo {
    pub username: String,
    pub role: Role,
    pub online: bool,
    pub last_seen: Option<i64>,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct Conversation {
    pub with: String,
    pub last_text: String,
    pub last_ts: i64,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct InviteInfo {
    pub id: String,
    pub role: Role,
    pub created_by: String,
    pub expires: i64,
}

/// Frames from the server to a client.
#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServerMsg {
    Hello { server: String, version: String, protocol: u32 },
    /// Sent once after registration. The passkey is shown here and never again.
    Registered { passkey: String, token: String, me: Me, channels: Vec<ChannelInfo> },
    AuthOk { token: String, me: Me, channels: Vec<ChannelInfo>, online: usize },
    Error { code: String, text: String },
    Notice { text: String },
    Pong,
    Whoami { me: Me },
    Channels { items: Vec<ChannelInfo> },
    Users { items: Vec<UserInfo> },
    /// Messages in a channel, oldest first. `joined` is true when this answers a join.
    History { channel: String, joined: bool, messages: Vec<Message> },
    Msg { message: Message },
    /// Something happened in a channel (someone joined, was kicked...).
    System { channel: String, text: String },
    Left { channel: String },
    Dm { message: DirectMessage },
    DmHistory { with: String, messages: Vec<DirectMessage> },
    DmList { conversations: Vec<Conversation> },
    SearchResults { channel: String, query: String, messages: Vec<Message> },
    InviteCreated { id: String, code: String, role: Role, expires: i64 },
    Invites { items: Vec<InviteInfo> },
    Presence { username: String, online: bool },
    /// This session ended (signed in elsewhere, kicked, banned, account deleted).
    SignedOut { reason: String },
    Ok { text: String },

    DeviceOk { left: usize },
    /// One sealed delivery. `n` only goes up.
    Relay { n: u64, group: String, kind: Kind, data: String },
    /// Everything that waited is delivered. `groups`: the conversations this device is in.
    Synced { groups: Vec<String> },
    GroupStarted { group: String, ok: bool },
    CommitRefused { group: String },
    /// Asks one device to bring a conversation up to date.
    Wants { group: String, epoch: u64, add: Vec<Invited>, remove: Vec<DeviceRef> },
    Backup { data: Option<String> },
    DeviceList { items: Vec<DeviceInfo> },
}

impl ServerMsg {
    pub fn err(code: &str, text: impl Into<String>) -> Self {
        ServerMsg::Error { code: code.to_string(), text: text.into() }
    }
    pub fn ok(text: impl Into<String>) -> Self {
        ServerMsg::Ok { text: text.into() }
    }
}

/// Usernames: 2–24 characters, letters, digits, `_`, `-` and `.`.
pub fn valid_username(name: &str) -> bool {
    let n = name.chars().count();
    (2..=24).contains(&n) && name.chars().all(|c| c.is_ascii_alphanumeric() || "_-.".contains(c))
}

/// Channel names: 1–32 characters, lower-case letters, digits and `-`.
pub fn valid_channel(name: &str) -> bool {
    let n = name.len();
    (1..=32).contains(&n) && name.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

/// `#General` → `general`.
pub fn clean_channel(raw: &str) -> String {
    raw.trim().trim_start_matches('#').to_ascii_lowercase()
}

/// `@Ada` → `Ada`.
pub fn clean_user(raw: &str) -> String {
    raw.trim().trim_start_matches('@').to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_frames_round_trip() {
        let m: ClientMsg = serde_json::from_str(r#"{"op":"msg","channel":"general","text":"hi"}"#).unwrap();
        assert!(matches!(m, ClientMsg::Msg { .. }));
        let a: ClientMsg = serde_json::from_str(r#"{"op":"auth","token":"abc"}"#).unwrap();
        assert!(matches!(a, ClientMsg::Auth { token: Some(_), passkey: None }));
        let i: ClientMsg = serde_json::from_str(r#"{"op":"invite_create","role":"moderator"}"#).unwrap();
        assert!(matches!(i, ClientMsg::InviteCreate { role: Some(Role::Moderator) }));
    }

    #[test]
    fn server_frames_have_type() {
        let s = serde_json::to_string(&ServerMsg::Pong).unwrap();
        assert_eq!(s, r#"{"type":"pong"}"#);
    }

    #[test]
    fn names() {
        assert!(valid_username("ada_l"));
        assert!(!valid_username("a"));
        assert!(!valid_username("bad name"));
        assert!(valid_channel("general"));
        assert!(!valid_channel("General"));
        assert_eq!(clean_channel("#General"), "general");
        assert!(Role::Owner > Role::Admin);
    }
}
