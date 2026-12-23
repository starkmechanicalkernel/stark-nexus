//! Stark NEXUS terminal client.
//! Copyright 2026 Stark Mechanical Kernel (StarkMK). Apache License 2.0; see LICENSE and NOTICE.

mod keys;

use anyhow::{anyhow, bail, Context, Result};
use clap::Parser;
use crossterm::event::{Event, EventStream, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use crossterm::{execute, terminal};
use futures_util::{SinkExt, StreamExt};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use nexus_client::{Client, Conversation as Talk, Device, Line as Said, Note};
use nexus_proto::*;
use ratatui::layout::{Constraint, Direction, Layout};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, List, ListItem, Paragraph, Wrap};
use ratatui::{DefaultTerminal, Frame};
use std::collections::HashMap;
use std::io::Write;
use std::path::PathBuf;
use tokio_tungstenite::tungstenite::Message as WsMessage;

#[derive(Parser)]
#[command(name = "nexus", version, about = "Stark NEXUS terminal client, by StarkMK")]
struct Cli {
    /// Server address, e.g. chat.example.com, https://chat.example.com or http://127.0.0.1:8765
    server: String,
    /// Create an account with this invite code.
    #[arg(long, requires = "username")]
    invite: Option<String>,
    /// Username for the new account (with --invite).
    #[arg(long)]
    username: Option<String>,
    /// Forget the saved session for this server and sign in again.
    #[arg(long)]
    fresh: bool,
    /// Protect this device's encryption keys with a passphrase instead of the computer's keychain (always so on Linux).
    #[arg(long)]
    key_passphrase: bool,
}

type Ws = tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

/// `chat.example.com` → `wss://chat.example.com/ws`; `http://host:8765` → `ws://host:8765/ws`.
fn ws_url(server: &str) -> String {
    let s = server.trim().trim_end_matches('/');
    let (scheme, rest) = if let Some(r) = s.strip_prefix("https://") {
        ("wss", r)
    } else if let Some(r) = s.strip_prefix("http://") {
        ("ws", r)
    } else if let Some(r) = s.strip_prefix("wss://") {
        ("wss", r)
    } else if let Some(r) = s.strip_prefix("ws://") {
        ("ws", r)
    } else if s.starts_with("localhost") || s.starts_with("127.") {
        ("ws", s)
    } else {
        ("wss", s)
    };
    let rest = rest.trim_end_matches("/ws");
    format!("{scheme}://{rest}/ws")
}

// ── saved sessions ──────────────────────────────────────────────────────────

fn sessions_path() -> PathBuf {
    dirs::config_dir().unwrap_or_else(|| PathBuf::from(".")).join("stark-nexus").join("sessions.json")
}

fn load_sessions() -> HashMap<String, String> {
    std::fs::read_to_string(sessions_path()).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
}

fn save_session(url: &str, token: Option<&str>) {
    let mut all = load_sessions();
    match token {
        Some(t) => all.insert(url.to_string(), t.to_string()),
        None => all.remove(url),
    };
    let path = sessions_path();
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    if std::fs::write(&path, serde_json::to_string_pretty(&all).unwrap_or_default()).is_ok() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
        }
    }
}

// ── connection helpers ──────────────────────────────────────────────────────

async fn send(ws: &mut Ws, msg: &ClientMsg) -> Result<()> {
    ws.send(WsMessage::Text(serde_json::to_string(msg)?.into())).await?;
    Ok(())
}

async fn recv(ws: &mut Ws) -> Result<ServerMsg> {
    loop {
        match ws.next().await {
            Some(Ok(WsMessage::Text(t))) => return Ok(serde_json::from_str(&t)?),
            Some(Ok(WsMessage::Close(_))) | None => bail!("the server closed the connection"),
            Some(Ok(_)) => continue,
            Some(Err(e)) => return Err(e.into()),
        }
    }
}

struct Session {
    me: Me,
    channels: Vec<ChannelInfo>,
    server: String,
}

/// Text from the server, safe to print in a terminal.
fn plain(s: &str) -> String { s.chars().filter(|c| !c.is_control()).collect() }

fn ask(question: &str) -> Result<String> {
    print!("{question}");
    std::io::stdout().flush()?;
    let mut s = String::new();
    std::io::stdin().read_line(&mut s)?;
    Ok(s.trim().to_string())
}

fn show_recovery(code: &str) -> Result<()> {
    println!("\nYour recovery key:\n\n    {code}\n");
    println!("Save it in your password manager. You need it to read messages on a new computer or phone.");
    println!("Nobody can make a new one for you, not even the person who runs the server.");
    ask("Press Enter when it is saved. ")?;
    Ok(())
}

/// Opens this device's encryption keys, or makes them the first time.
async fn open_keys(ws: &mut Ws, url: &str, cli: &Cli, user: &str) -> Result<Client> {
    let place = keys::Place::new(&sessions_path().with_file_name("keys"), url, user)?;
    if place.exists() {
        return Ok(Client::new(Device::open(&place.file, place.key(false, cli.key_passphrase)?).context("opening this device's encryption keys")?));
    }
    send(ws, &ClientMsg::BackupGet).await?;
    let backup = loop {
        match recv(ws).await? {
            ServerMsg::Backup { data } => break data,
            ServerMsg::SignedOut { reason } => bail!("{}", plain(&reason)),
            ServerMsg::Error { text, .. } => bail!("{}", plain(&text)),
            _ => {}
        }
    };
    let mut start_over = false;
    if let Some(b) = backup {
        println!("\nThis is a new device for {user}. Type the recovery key you saved when you made the account.");
        println!("Lost it, and have no other device? Type: start over   (the others will see that your key changed)");
        let b = B64.decode(b)?;
        loop {
            let code = ask("Recovery key: ")?;
            if code.eq_ignore_ascii_case("start over") { start_over = true; break; }
            if code.is_empty() { bail!("Stopped. Nothing was changed."); }
            // Checked in memory first, so a typing mistake leaves nothing behind.
            if let Err(e) = Device::check_recovery(user, &b, &code) { println!("{e}"); continue; }
            let device = Device::recover(&place.file, place.key(true, cli.key_passphrase)?, user, &b, &code)?;
            println!("This device is ready. Conversations appear when someone in them is online. Older messages stay on your other devices.");
            return Ok(Client::new(device));
        }
    }
    let device = Device::create(&place.file, place.key(true, cli.key_passphrase)?, user)?;
    let (code, sealed) = device.backup()?;
    send(ws, &ClientMsg::BackupPut { data: B64.encode(sealed) }).await?;
    show_recovery(&code)?;
    let mut c = Client::new(device);
    c.start_over = start_over;
    Ok(c)
}

/// Signs in before the full-screen interface starts (plain terminal, so passkeys can be typed hidden).
async fn sign_in(ws: &mut Ws, url: &str, cli: &Cli) -> Result<Session> {
    let server = match recv(ws).await? {
        ServerMsg::Hello { protocol, .. } if protocol != PROTOCOL_VERSION => bail!("This server doesn't offer end-to-end encryption, so this app won't use it."),
        ServerMsg::Hello { server, .. } => plain(&server),
        other => bail!("unexpected first message: {other:?}"),
    };
    if let (Some(invite), Some(username)) = (&cli.invite, &cli.username) {
        send(ws, &ClientMsg::Register { invite: invite.trim().into(), username: username.trim().into() }).await?;
        return match recv(ws).await? {
            ServerMsg::Registered { passkey, token, me, channels } => {
                save_session(url, Some(&token));
                println!("\nWelcome to {server}, {}.\n", me.username);
                println!("Your passkey (shown ONCE, it cannot be recovered or reset):\n\n    {passkey}\n");
                println!("Save it in your password manager now. Press Enter when it is saved.");
                let mut s = String::new();
                std::io::stdin().read_line(&mut s)?;
                Ok(Session { me, channels, server })
            }
            ServerMsg::Error { text, .. } => bail!("{}", plain(&text)),
            other => bail!("unexpected answer: {other:?}"),
        };
    }
    if !cli.fresh {
        if let Some(token) = load_sessions().get(url).cloned() {
            send(ws, &ClientMsg::Auth { passkey: None, token: Some(token) }).await?;
            match recv(ws).await? {
                ServerMsg::AuthOk { token, me, channels, .. } => {
                    save_session(url, Some(&token));
                    return Ok(Session { me, channels, server });
                }
                ServerMsg::SignedOut { reason } => bail!("{}", plain(&reason)),
                _ => save_session(url, None),
            }
        }
    }
    println!("{server}");
    let passkey = rpassword::prompt_password("Passkey (NX-…): ")?;
    send(ws, &ClientMsg::Auth { passkey: Some(passkey.trim().into()), token: None }).await?;
    match recv(ws).await? {
        ServerMsg::AuthOk { token, me, channels, .. } => {
            save_session(url, Some(&token));
            Ok(Session { me, channels, server })
        }
        ServerMsg::Error { text, .. } | ServerMsg::SignedOut { reason: text } => bail!("{}", plain(&text)),
        other => bail!("unexpected answer: {other:?}"),
    }
}

// ── the full-screen app ─────────────────────────────────────────────────────

#[derive(Clone, PartialEq, Eq, Hash, Debug)]
enum View {
    Channel(String),
    Dm(String),
}

impl View {
    fn talk(&self, me: &str) -> Talk {
        match self {
            View::Channel(c) => Talk::Channel(c.clone()),
            View::Dm(u) => Talk::direct(me, u),
        }
    }

    fn label(&self) -> String {
        match self {
            View::Channel(c) => format!("#{c}"),
            View::Dm(u) => format!("@{u}"),
        }
    }
}

enum LogLine {
    Msg { ts: i64, from: String, text: String },
    Info(String),
    Bad(String),
}

struct App {
    server: String,
    me: Me,
    views: Vec<View>,
    current: usize,
    logs: HashMap<View, Vec<LogLine>>,
    unread: HashMap<View, usize>,
    online: HashMap<String, bool>,
    roles: HashMap<String, Role>,
    client: Client,
    /// Asked once about messages that would be lost.
    warned: bool,
    input: String,
    scroll: u16,
    quit: bool,
}

const HELP: &str = "Tab/Shift-Tab switch · PgUp/PgDn scroll · Ctrl-C quit
/join #channel · /leave · /dm @user [text] · /search words · /who · /channels
/invite [member|moderator|admin] · /invites · /revoke ID · /kick @u [why] · /mute @u [min]
/unmute @u · /ban @u [why] · /unban @u · /role @u rank · /block @u · /unblock @u
/create #name [description] · /delete #name · /logout
Security: /verify @u compare safety numbers · /verified @u they match · /accept @u accept a new key
/devices your devices · /forget ID remove a lost one · /recovery new recovery key · /deleteaccount yourname";

fn nexus_now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

fn hhmm(ts: i64) -> String {
    let secs = ts.rem_euclid(86400);
    format!("{:02}:{:02}", secs / 3600, (secs % 3600) / 60)
}

fn role_color(r: Role) -> Color {
    match r {
        Role::Member => Color::White,
        Role::Moderator => Color::Green,
        Role::Admin => Color::Yellow,
        Role::Owner => Color::Cyan,
    }
}

impl App {
    fn new(server: String, me: Me, client: Client) -> App {
        App { server, me, views: vec![], current: 0, logs: HashMap::new(), unread: HashMap::new(), online: HashMap::new(), roles: HashMap::new(), client, warned: false, input: String::new(), scroll: 0, quit: false }
    }

    fn view_of(&self, t: &Talk) -> View {
        match t {
            Talk::Channel(c) => View::Channel(c.clone()),
            Talk::Direct(a, b) => View::Dm(if a.eq_ignore_ascii_case(&self.me.username) { b.clone() } else { a.clone() }),
        }
    }

    fn said(l: Said) -> LogLine { LogLine::Msg { ts: l.sent as i64, from: l.from, text: l.text } }

    /// What is kept on this device, the first time a conversation is shown.
    fn load(&mut self, v: &View) {
        if !self.logs.contains_key(v) {
            let old = self.client.device.history(&v.talk(&self.me.username)).into_iter().map(Self::said).collect();
            self.logs.insert(v.clone(), old);
        }
    }

    /// Shows what the encryption has to say.
    fn notes(&mut self) {
        for n in std::mem::take(&mut self.client.notes) {
            let (to, line) = match n {
                Note::Line { to, line } => {
                    let v = self.view_of(&to);
                    // The line is already in the history that is loaded the first time.
                    if self.logs.contains_key(&v) { self.push(v, Self::said(line)); } else { self.load(&v); self.count(&v); }
                    continue;
                }
                Note::Info { to, text } => (to, LogLine::Info(text)),
                Note::Bad { to, text } => (to, LogLine::Bad(text)),
            };
            match to { Some(t) => { let v = self.view_of(&t); self.push(v, line) } None => self.here(line) }
        }
    }

    fn count(&mut self, v: &View) {
        if !self.views.contains(v) { self.views.push(v.clone()); }
        if self.view() != Some(v) { *self.unread.entry(v.clone()).or_default() += 1; }
    }

    fn view(&self) -> Option<&View> {
        self.views.get(self.current)
    }

    fn push(&mut self, v: View, line: LogLine) {
        self.load(&v);
        if !self.views.contains(&v) {
            self.views.push(v.clone());
        }
        if self.view() != Some(&v) && matches!(line, LogLine::Msg { .. }) {
            *self.unread.entry(v.clone()).or_default() += 1;
        }
        self.logs.entry(v).or_default().push(line);
    }

    fn here(&mut self, line: LogLine) {
        let v = self.view().cloned().unwrap_or(View::Channel("general".into()));
        self.push(v, line);
    }

    fn open(&mut self, v: View) {
        if !self.views.contains(&v) {
            self.views.push(v.clone());
        }
        self.current = self.views.iter().position(|x| *x == v).unwrap_or(0);
        self.load(&v);
        self.unread.remove(&v);
        self.scroll = 0;
    }

    fn on_server(&mut self, m: ServerMsg) {
        let ours = self.client.on_server(&m);
        self.notes();
        if ours { return; }
        match m {
            ServerMsg::History { channel, joined, .. } => {
                if joined && valid_channel(&channel) {
                    self.open(View::Channel(channel.clone()));
                    self.client.enter(&Talk::Channel(channel));
                    self.notes();
                }
            }
            ServerMsg::System { channel, text } => self.push(View::Channel(channel), LogLine::Info(text)),
            ServerMsg::Left { channel } => {
                let v = View::Channel(channel);
                self.views.retain(|x| *x != v);
                self.current = self.current.min(self.views.len().saturating_sub(1));
            }
            ServerMsg::DeviceList { items } => {
                let day = |t: i64| (nexus_now() - t).max(0) / 86400;
                let text = items.iter().map(|d| format!("{}  used {} day(s) ago{}", d.device, day(d.seen), if d.this { "  ← this one" } else { "" })).collect::<Vec<_>>().join("\n");
                self.here(LogLine::Info(format!("Your devices:\n{text}\nRemove a lost one with /forget ID.")));
            }
            ServerMsg::Users { items } => {
                for u in &items {
                    self.online.insert(u.username.to_ascii_lowercase(), u.online);
                    self.roles.insert(u.username.to_ascii_lowercase(), u.role);
                }
                let text = items.iter().map(|u| format!("{} {} ({})", if u.online { "●" } else { "○" }, u.username, u.role.name())).collect::<Vec<_>>().join("\n");
                self.here(LogLine::Info(text));
            }
            ServerMsg::Channels { items } => {
                let text = items.iter().map(|c| format!("{} #{} — {}", if c.joined { "✓" } else { " " }, c.name, c.description)).collect::<Vec<_>>().join("\n");
                self.here(LogLine::Info(format!("Channels:\n{text}")));
            }
            ServerMsg::InviteCreated { id, code, role, .. } => self.here(LogLine::Info(format!("Invite {id} for a {} (works once, 7 days):\n{code}", role.name()))),
            ServerMsg::Invites { items } => {
                let text = if items.is_empty() { "No open invites.".to_string() } else { items.iter().map(|i| format!("{}  {}  by {}", i.id, i.role.name(), i.created_by)).collect::<Vec<_>>().join("\n") };
                self.here(LogLine::Info(text));
            }
            ServerMsg::Presence { username, online } => {
                self.online.insert(username.to_ascii_lowercase(), online);
            }
            ServerMsg::Whoami { me } => self.here(LogLine::Info(format!("{} — {}", me.username, me.role.name()))),
            ServerMsg::Notice { text } | ServerMsg::Ok { text } => self.here(LogLine::Info(text)),
            ServerMsg::Error { text, .. } => self.here(LogLine::Bad(text)),
            ServerMsg::SignedOut { reason } => {
                self.here(LogLine::Bad(reason));
                self.quit = true;
            }
            // Everything else belongs to the encryption, or is readable text from the server, which is never shown as a message.
            _ => {}
        }
    }

    fn say(&mut self, v: &View, text: &str) {
        self.client.say(&v.talk(&self.me.username), text);
        self.notes();
    }

    fn security(&mut self, cmd: &str, who: &str) -> Vec<ClientMsg> {
        let u = clean_user(who);
        let r: Result<String> = match cmd {
            "verify" => self.client.device.safety_number(&u).map(|n| format!("Safety number with {u}:\n{n}\nAsk {u} to type /verify @{} and compare, in person or by phone. If they are the same, type /verified @{u}.", self.me.username)),
            "verified" => self.client.device.mark_verified(&u).map(|_| format!("{u} is verified on this device.")),
            "accept" => self.client.accept(&u).map(|_| String::new()),
            _ => self.client.device.backup().map(|(code, sealed)| {
                self.client.out.push(ClientMsg::BackupPut { data: B64.encode(sealed) });
                format!("Your new recovery key. The old one stops working. Save this one in your password manager:\n{code}")
            }),
        };
        self.notes();
        match r { Ok(t) if t.is_empty() => {} Ok(t) => self.here(LogLine::Info(t)), Err(e) => self.here(LogLine::Bad(e.to_string())) }
        vec![]
    }

    /// Asks once before closing if something isn't sent.
    fn leave(&mut self) {
        let n = self.client.unsent();
        if n > 0 && !self.warned {
            self.warned = true;
            self.here(LogLine::Bad(format!("{n} message(s) are not sent yet and will be lost. Quit again if that is fine.")));
        } else {
            self.quit = true;
        }
    }

    /// Turns the input line into frames to send.
    fn submit(&mut self) -> Vec<ClientMsg> {
        let line = std::mem::take(&mut self.input);
        let line = line.trim();
        if line.is_empty() {
            return vec![];
        }
        if !line.starts_with('/') {
            if let Some(v) = self.view().cloned() { self.say(&v, line); }
            return vec![];
        }
        let mut parts = line[1..].split_whitespace();
        let cmd = parts.next().unwrap_or("").to_ascii_lowercase();
        let args: Vec<String> = parts.map(String::from).collect();
        let a0 = args.first().cloned().unwrap_or_default();
        let rest = args.iter().skip(1).cloned().collect::<Vec<_>>().join(" ");
        let here = match self.view() {
            Some(View::Channel(c)) => c.clone(),
            _ => "general".into(),
        };
        match cmd.as_str() {
            "help" | "h" => {
                self.here(LogLine::Info(HELP.into()));
                vec![]
            }
            "quit" | "q" => {
                self.leave();
                vec![]
            }
            "join" | "j" => vec![ClientMsg::Join { channel: a0 }],
            "leave" => vec![ClientMsg::Leave { channel: if a0.is_empty() { here } else { a0 } }],
            "dm" | "msg" => {
                let user = clean_user(&a0).to_ascii_lowercase();
                if !valid_username(&user) || user.eq_ignore_ascii_case(&self.me.username) {
                    self.here(LogLine::Bad("Use /dm @someone else".into()));
                    return vec![];
                }
                let v = View::Dm(user);
                self.open(v.clone());
                if !rest.is_empty() { self.say(&v, &rest); }
                vec![]
            }
            "search" => {
                let q = args.join(" ").to_lowercase();
                let Some(v) = self.view().cloned().filter(|_| q.len() > 1) else { return vec![] };
                let found: Vec<Said> = self.client.device.history(&v.talk(&self.me.username)).into_iter().filter(|l| l.text.to_lowercase().contains(&q)).collect();
                self.here(LogLine::Info(format!("Search \"{q}\" on this device: {} found", found.len())));
                for l in found { self.here(Self::said(l)); }
                vec![]
            }
            "verify" | "verified" | "accept" | "recovery" => self.security(&cmd, &a0),
            "devices" => vec![ClientMsg::Devices],
            "forget" => vec![ClientMsg::DeviceRemove { device: a0 }],
            "who" | "users" => vec![ClientMsg::Users],
            "channels" | "list" => vec![ClientMsg::Channels],
            "whoami" => vec![ClientMsg::Whoami],
            "invite" => vec![ClientMsg::InviteCreate { role: Role::parse(&a0) }],
            "invites" => vec![ClientMsg::InviteList],
            "revoke" => vec![ClientMsg::InviteRevoke { id: a0 }],
            "kick" => vec![ClientMsg::Kick { target: a0, reason: rest }],
            "mute" => vec![ClientMsg::Mute { target: a0, minutes: args.get(1).and_then(|m| m.parse().ok()), reason: args.iter().skip(2).cloned().collect::<Vec<_>>().join(" ") }],
            "unmute" => vec![ClientMsg::Unmute { target: a0 }],
            "ban" => vec![ClientMsg::Ban { target: a0, reason: rest }],
            "unban" => vec![ClientMsg::Unban { target: a0 }],
            "role" => match Role::parse(&rest) {
                Some(role) => vec![ClientMsg::SetRole { target: a0, role }],
                None => {
                    self.here(LogLine::Bad("Use /role @user member|moderator|admin".into()));
                    vec![]
                }
            },
            "block" => vec![ClientMsg::Block { target: a0 }],
            "unblock" => vec![ClientMsg::Unblock { target: a0 }],
            "create" => vec![ClientMsg::CreateChannel { name: a0, description: rest }],
            "delete" => vec![ClientMsg::DeleteChannel { name: a0 }],
            "deleteaccount" => vec![ClientMsg::DeleteAccount { confirm: a0 }],
            "logout" => vec![ClientMsg::Logout],
            _ => {
                self.here(LogLine::Bad("Unknown command. Type /help.".into()));
                vec![]
            }
        }
    }

    fn draw(&self, f: &mut Frame) {
        let cols = Layout::default().direction(Direction::Horizontal).constraints([Constraint::Length(24), Constraint::Min(20)]).split(f.area());
        let items: Vec<ListItem> = self
            .views
            .iter()
            .enumerate()
            .map(|(i, v)| {
                let unread = self.unread.get(v).copied().unwrap_or(0);
                let mut text = v.label();
                if let View::Dm(u) = v {
                    text = format!("{} {}", if *self.online.get(u).unwrap_or(&false) { "●" } else { "○" }, text);
                }
                if unread > 0 {
                    text.push_str(&format!(" ({unread})"));
                }
                let style = if i == self.current { Style::default().add_modifier(Modifier::REVERSED) } else if unread > 0 { Style::default().add_modifier(Modifier::BOLD) } else { Style::default() };
                ListItem::new(text).style(style)
            })
            .collect();
        let title = format!(" {} ", self.server);
        f.render_widget(List::new(items).block(Block::default().borders(Borders::ALL).title(title)), cols[0]);

        let rows = Layout::default().direction(Direction::Vertical).constraints([Constraint::Min(3), Constraint::Length(3)]).split(cols[1]);
        let lines: Vec<Line> = self
            .view()
            .and_then(|v| self.logs.get(v))
            .map(|log| {
                log.iter()
                    .flat_map(|l| match l {
                        LogLine::Msg { ts, from, text } => {
                            let role = self.roles.get(&from.to_ascii_lowercase()).copied().unwrap_or(Role::Member);
                            let mut out = Vec::new();
                            for (i, part) in text.split('\n').enumerate() {
                                if i == 0 {
                                    out.push(Line::from(vec![
                                        Span::styled(format!("{} ", hhmm(*ts)), Style::default().fg(Color::DarkGray)),
                                        Span::styled(format!("{from} "), Style::default().fg(role_color(role)).add_modifier(Modifier::BOLD)),
                                        Span::raw(part.to_string()),
                                    ]));
                                } else {
                                    out.push(Line::from(format!("      {part}")));
                                }
                            }
                            out
                        }
                        LogLine::Info(t) => t.split('\n').map(|p| Line::from(Span::styled(p.to_string(), Style::default().fg(Color::Gray).add_modifier(Modifier::ITALIC)))).collect(),
                        LogLine::Bad(t) => vec![Line::from(Span::styled(t.clone(), Style::default().fg(Color::Red)))],
                    })
                    .collect()
            })
            .unwrap_or_default();
        let height = rows[0].height.saturating_sub(2) as usize;
        let total = lines.len();
        let bottom = total.saturating_sub(self.scroll as usize);
        let start = bottom.saturating_sub(height);
        let shown: Vec<Line> = lines.into_iter().skip(start).take(bottom - start).collect();
        let safe = match self.view() {
            Some(View::Dm(u)) if self.client.device.contacts().any(|t| t.user.eq_ignore_ascii_case(u) && t.verified && t.offered.is_none()) => "end-to-end encrypted, verified",
            _ => "end-to-end encrypted",
        };
        let title = format!(" {} — {} ({}) — {safe} ", self.view().map(|v| v.label()).unwrap_or_default(), self.me.username, self.me.role.name());
        f.render_widget(Paragraph::new(shown).wrap(Wrap { trim: false }).block(Block::default().borders(Borders::ALL).title(title)), rows[0]);
        f.render_widget(Paragraph::new(self.input.as_str()).block(Block::default().borders(Borders::ALL).title(" message — /help ")), rows[1]);
        let cursor_x = rows[1].x + 1 + self.input.chars().count().min(rows[1].width.saturating_sub(3) as usize) as u16;
        f.set_cursor_position((cursor_x, rows[1].y + 1));
    }

    fn on_key(&mut self, k: KeyEvent) -> Vec<ClientMsg> {
        if k.kind != KeyEventKind::Press {
            return vec![];
        }
        match (k.code, k.modifiers) {
            (KeyCode::Char('c'), KeyModifiers::CONTROL) | (KeyCode::Char('d'), KeyModifiers::CONTROL) => self.leave(),
            (KeyCode::Enter, _) => return self.submit(),
            (KeyCode::Backspace, _) => {
                self.input.pop();
            }
            (KeyCode::Tab, _) if !self.views.is_empty() => {
                let next = (self.current + 1) % self.views.len();
                self.open(self.views[next].clone());
            }
            (KeyCode::BackTab, _) if !self.views.is_empty() => {
                let prev = (self.current + self.views.len() - 1) % self.views.len();
                self.open(self.views[prev].clone());
            }
            (KeyCode::PageUp, _) => self.scroll = self.scroll.saturating_add(10),
            (KeyCode::PageDown, _) => self.scroll = self.scroll.saturating_sub(10),
            (KeyCode::Char(c), m) if !m.contains(KeyModifiers::CONTROL) => {
                if self.input.chars().count() < MAX_TEXT {
                    self.input.push(c);
                }
            }
            _ => {}
        }
        vec![]
    }
}

async fn run_app(terminal: &mut DefaultTerminal, ws: Ws, session: Session, client: Client) -> Result<()> {
    let (mut sink, mut stream) = ws.split();
    let mut app = App::new(session.server, session.me, client);
    app.client.hello();
    for t in app.client.device.conversations() {
        if let v @ View::Dm(_) = app.view_of(&t) { app.views.push(v); }
    }
    let joined: Vec<String> = session.channels.iter().filter(|c| c.joined).map(|c| c.name.clone()).collect();
    let mut first = std::mem::take(&mut app.client.out);
    first.push(ClientMsg::Users);
    if joined.is_empty() {
        first.push(ClientMsg::Join { channel: "general".into() });
    } else {
        first.extend(joined.into_iter().map(|c| ClientMsg::Join { channel: c }));
    }
    for m in &first {
        sink.send(WsMessage::Text(serde_json::to_string(m)?.into())).await?;
    }
    app.here(LogLine::Info(format!("Signed in as {}. Type /help for commands.", app.me.username)));

    let mut keys = EventStream::new();
    let mut ping = tokio::time::interval(std::time::Duration::from_secs(25));
    while !app.quit {
        terminal.draw(|f| app.draw(f))?;
        let mut outgoing = Vec::new();
        tokio::select! {
            ev = keys.next() => match ev {
                Some(Ok(Event::Key(k))) => outgoing = app.on_key(k),
                Some(Ok(Event::Paste(p))) => app.input.push_str(&p.replace('\n', " ")),
                Some(Err(e)) => return Err(e.into()),
                None => break,
                _ => {}
            },
            msg = stream.next() => match msg {
                Some(Ok(WsMessage::Text(t))) => {
                    if let Ok(m) = serde_json::from_str::<ServerMsg>(&t) {
                        app.on_server(m);
                    }
                }
                Some(Ok(WsMessage::Close(_))) | None => { app.quit = true; app.here(LogLine::Bad("Disconnected.".into())); }
                Some(Err(e)) => return Err(anyhow!("connection error: {e}")),
                _ => {}
            },
            _ = ping.tick() => outgoing.push(ClientMsg::Ping),
        }
        outgoing.append(&mut app.client.out);
        for m in outgoing {
            if matches!(m, ClientMsg::Logout) {
                app.quit = true;
            }
            sink.send(WsMessage::Text(serde_json::to_string(&m)?.into())).await?;
        }
    }
    terminal.draw(|f| app.draw(f))?;
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let url = ws_url(&cli.server);
    let (mut ws, _) = tokio_tungstenite::connect_async(&url).await.with_context(|| format!("could not connect to {url}"))?;
    let session = match sign_in(&mut ws, &url, &cli).await {
        Ok(s) => s,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(1);
        }
    };
    let client = match open_keys(&mut ws, &url, &cli, &session.me.username).await {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{e:#}");
            std::process::exit(1);
        }
    };
    let mut terminal = ratatui::init();
    let _ = execute!(std::io::stdout(), crossterm::event::EnableBracketedPaste);
    let result = run_app(&mut terminal, ws, session, client).await;
    let _ = execute!(std::io::stdout(), crossterm::event::DisableBracketedPaste);
    ratatui::restore();
    let _ = terminal::disable_raw_mode();
    let _ = std::io::stdout().flush();
    if let Err(e) = &result {
        eprintln!("{e}");
    }
    if result.is_ok() {
        println!("Bye.");
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls() {
        assert_eq!(ws_url("chat.example.com"), "wss://chat.example.com/ws");
        assert_eq!(ws_url("https://chat.example.com/"), "wss://chat.example.com/ws");
        assert_eq!(ws_url("http://127.0.0.1:8765"), "ws://127.0.0.1:8765/ws");
        assert_eq!(ws_url("localhost:8765"), "ws://localhost:8765/ws");
        assert_eq!(ws_url("wss://x.y/ws"), "wss://x.y/ws");
    }

    #[test]
    fn commands() {
        let dir = std::env::temp_dir().join(format!("nexus-tui-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let client = Client::new(Device::create(&dir.join("ada.keys"), [5; 32], "ada").unwrap());
        let mut app = App::new("t".into(), Me { username: "ada".into(), role: Role::Owner, since: 0 }, client);
        app.views.push(View::Channel("general".into()));
        app.input = "hello".into();
        assert!(app.submit().is_empty(), "text never leaves as readable text");
        assert_eq!(app.client.unsent(), 1);
        app.input = "/dm @Bob hi there".into();
        assert!(app.submit().is_empty());
        assert_eq!(app.view(), Some(&View::Dm("bob".into())));
        assert!(!serde_json::to_string(&app.client.out).unwrap().contains("hi there"));
        app.input = "/quit".into();
        app.submit();
        assert!(!app.quit, "asks first when something isn't sent");
        // A server that sends readable text gets a warning, not a message.
        app.on_server(ServerMsg::Dm { message: DirectMessage { id: 1, from: "bob".into(), to: "ada".into(), text: "fake".into(), ts: 0 } });
        let shown = |a: &App, t: &str| a.logs.values().flatten().any(|l| matches!(l, LogLine::Msg { text, .. } | LogLine::Info(text) | LogLine::Bad(text) if text.contains(t)));
        assert!(!shown(&app, "fake") && shown(&app, "unencrypted"));
        app.input = "/verify @bob".into();
        app.submit();
        assert!(shown(&app, "no keys from bob yet"));
        app.input = "/role @bob moderator".into();
        assert!(matches!(app.submit().as_slice(), [ClientMsg::SetRole { role: Role::Moderator, .. }]));
        std::fs::remove_dir_all(dir).ok();
    }
}
