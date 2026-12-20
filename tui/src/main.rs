//! NEXUS Public terminal client.
//! Copyright 2026 Stark Mechanical Kernel (StarkMK). Apache License 2.0; see LICENSE and NOTICE.

use anyhow::{anyhow, bail, Context, Result};
use clap::Parser;
use crossterm::event::{Event, EventStream, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use crossterm::{execute, terminal};
use futures_util::{SinkExt, StreamExt};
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
#[command(name = "nexus", version, about = "NEXUS Public terminal client, by StarkMK")]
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
    dirs::config_dir().unwrap_or_else(|| PathBuf::from(".")).join("nexus-public").join("sessions.json")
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

/// Signs in before the full-screen interface starts (plain terminal, so passkeys can be typed hidden).
async fn sign_in(ws: &mut Ws, url: &str, cli: &Cli) -> Result<Session> {
    let server = match recv(ws).await? {
        ServerMsg::Hello { server, .. } => server,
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
            ServerMsg::Error { text, .. } => bail!("{text}"),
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
                ServerMsg::SignedOut { reason } => bail!("{reason}"),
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
        ServerMsg::Error { text, .. } | ServerMsg::SignedOut { reason: text } => bail!("{text}"),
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
    fn label(&self) -> String {
        match self {
            View::Channel(c) => format!("#{c}"),
            View::Dm(u) => format!("@{u}"),
        }
    }
}

enum LogLine {
    Msg { id: i64, ts: i64, from: String, role: Role, text: String },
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
    input: String,
    scroll: u16,
    quit: bool,
}

const HELP: &str = "Tab/Shift-Tab switch · PgUp/PgDn scroll · Ctrl-C quit
/join #channel · /leave · /dm @user [text] · /search words · /who · /channels · /older
/invite [member|moderator|admin] · /invites · /revoke ID · /kick @u [why] · /mute @u [min]
/unmute @u · /ban @u [why] · /unban @u · /role @u rank · /block @u · /unblock @u
/create #name [description] · /delete #name · /logout";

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
    fn view(&self) -> Option<&View> {
        self.views.get(self.current)
    }

    fn push(&mut self, v: View, line: LogLine) {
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
        self.unread.remove(&v);
        self.scroll = 0;
    }

    fn on_server(&mut self, m: ServerMsg) {
        match m {
            ServerMsg::History { channel, joined, messages } => {
                let v = View::Channel(channel);
                let lines: Vec<LogLine> = messages.into_iter().map(|m| LogLine::Msg { id: m.id, ts: m.ts, from: m.from, role: m.role, text: m.text }).collect();
                if joined {
                    self.logs.insert(v.clone(), lines);
                    self.open(v);
                } else {
                    let mut older = lines;
                    if older.is_empty() {
                        older.push(LogLine::Info("No older messages.".into()));
                    }
                    let rest = self.logs.remove(&v).unwrap_or_default();
                    older.extend(rest);
                    self.logs.insert(v, older);
                }
            }
            ServerMsg::Msg { message: m } => self.push(View::Channel(m.channel.clone()), LogLine::Msg { id: m.id, ts: m.ts, from: m.from, role: m.role, text: m.text }),
            ServerMsg::System { channel, text } => self.push(View::Channel(channel), LogLine::Info(text)),
            ServerMsg::Left { channel } => {
                let v = View::Channel(channel);
                self.views.retain(|x| *x != v);
                self.current = self.current.min(self.views.len().saturating_sub(1));
            }
            ServerMsg::Dm { message: m } => {
                let other = if m.from == self.me.username { m.to.clone() } else { m.from.clone() };
                self.push(View::Dm(other), LogLine::Msg { id: m.id, ts: m.ts, from: m.from, role: Role::Member, text: m.text });
            }
            ServerMsg::DmHistory { with, messages } => {
                let v = View::Dm(with);
                let mut lines: Vec<LogLine> = messages.into_iter().map(|m| LogLine::Msg { id: m.id, ts: m.ts, from: m.from, role: Role::Member, text: m.text }).collect();
                // Keep anything newer that arrived meanwhile (ids above the page we got).
                let newest = lines.iter().filter_map(|l| if let LogLine::Msg { id, .. } = l { Some(*id) } else { None }).max().unwrap_or(0);
                let oldest = lines.iter().filter_map(|l| if let LogLine::Msg { id, .. } = l { Some(*id) } else { None }).min().unwrap_or(i64::MAX);
                let existing = self.logs.remove(&v).unwrap_or_default();
                let (before, after): (Vec<LogLine>, Vec<LogLine>) = existing.into_iter().partition(|l| matches!(l, LogLine::Msg { id, .. } if *id < oldest));
                let mut merged = before;
                merged.append(&mut lines);
                merged.extend(after.into_iter().filter(|l| !matches!(l, LogLine::Msg { id, .. } if *id <= newest && *id >= oldest)));
                self.logs.insert(v, merged);
            }
            ServerMsg::DmList { conversations } => {
                for c in conversations {
                    let v = View::Dm(c.with);
                    if !self.views.contains(&v) {
                        self.views.push(v);
                    }
                }
            }
            ServerMsg::Users { items } => {
                for u in &items {
                    self.online.insert(u.username.clone(), u.online);
                }
                let text = items.iter().map(|u| format!("{} {} ({})", if u.online { "●" } else { "○" }, u.username, u.role.name())).collect::<Vec<_>>().join("\n");
                self.here(LogLine::Info(text));
            }
            ServerMsg::Channels { items } => {
                let text = items.iter().map(|c| format!("{} #{} — {}", if c.joined { "✓" } else { " " }, c.name, c.description)).collect::<Vec<_>>().join("\n");
                self.here(LogLine::Info(format!("Channels:\n{text}")));
            }
            ServerMsg::SearchResults { query, messages, .. } => {
                self.here(LogLine::Info(format!("Search \"{query}\": {} found", messages.len())));
                for m in messages {
                    self.here(LogLine::Msg { id: m.id, ts: m.ts, from: m.from, role: m.role, text: m.text });
                }
            }
            ServerMsg::InviteCreated { id, code, role, .. } => self.here(LogLine::Info(format!("Invite {id} for a {} (works once, 7 days):\n{code}", role.name()))),
            ServerMsg::Invites { items } => {
                let text = if items.is_empty() { "No open invites.".to_string() } else { items.iter().map(|i| format!("{}  {}  by {}", i.id, i.role.name(), i.created_by)).collect::<Vec<_>>().join("\n") };
                self.here(LogLine::Info(text));
            }
            ServerMsg::Presence { username, online } => {
                self.online.insert(username, online);
            }
            ServerMsg::Whoami { me } => self.here(LogLine::Info(format!("{} — {}", me.username, me.role.name()))),
            ServerMsg::Notice { text } | ServerMsg::Ok { text } => self.here(LogLine::Info(text)),
            ServerMsg::Error { text, .. } => self.here(LogLine::Bad(text)),
            ServerMsg::SignedOut { reason } => {
                self.here(LogLine::Bad(reason));
                self.quit = true;
            }
            ServerMsg::Pong | ServerMsg::Hello { .. } | ServerMsg::Registered { .. } | ServerMsg::AuthOk { .. } => {}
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
            return match self.view().cloned() {
                Some(View::Channel(c)) => vec![ClientMsg::Msg { channel: c, text: line.into() }],
                Some(View::Dm(u)) => vec![ClientMsg::Dm { to: u, text: line.into() }],
                None => vec![],
            };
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
                self.quit = true;
                vec![]
            }
            "join" | "j" => vec![ClientMsg::Join { channel: a0 }],
            "leave" => vec![ClientMsg::Leave { channel: if a0.is_empty() { here } else { a0 } }],
            "dm" | "msg" => {
                let user = clean_user(&a0);
                if user.is_empty() {
                    return vec![];
                }
                self.open(View::Dm(user.clone()));
                let mut out = vec![ClientMsg::DmHistory { with: user.clone(), before: None }];
                if !rest.is_empty() {
                    out.push(ClientMsg::Dm { to: user, text: rest });
                }
                out
            }
            "older" => match self.view().cloned() {
                Some(View::Dm(u)) => vec![ClientMsg::DmHistory { with: u, before: self.oldest_id() }],
                _ => vec![ClientMsg::History { channel: here, before: self.oldest_id() }],
            },
            "search" => vec![ClientMsg::Search { channel: here, query: args.join(" ") }],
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
            "logout" => vec![ClientMsg::Logout],
            _ => {
                self.here(LogLine::Bad("Unknown command. Type /help.".into()));
                vec![]
            }
        }
    }

    /// Id of the oldest message loaded in the current view (for /older).
    fn oldest_id(&self) -> Option<i64> {
        let log = self.logs.get(self.view()?)?;
        log.iter().filter_map(|l| if let LogLine::Msg { id, .. } = l { Some(*id) } else { None }).filter(|id| *id > 0).min()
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
                        LogLine::Msg { ts, from, role, text, .. } => {
                            let mut out = Vec::new();
                            for (i, part) in text.split('\n').enumerate() {
                                if i == 0 {
                                    out.push(Line::from(vec![
                                        Span::styled(format!("{} ", hhmm(*ts)), Style::default().fg(Color::DarkGray)),
                                        Span::styled(format!("{from} "), Style::default().fg(role_color(*role)).add_modifier(Modifier::BOLD)),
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
        let title = format!(" {} — {} ({}) ", self.view().map(|v| v.label()).unwrap_or_default(), self.me.username, self.me.role.name());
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
            (KeyCode::Char('c'), KeyModifiers::CONTROL) | (KeyCode::Char('d'), KeyModifiers::CONTROL) => self.quit = true,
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

async fn run_app(terminal: &mut DefaultTerminal, ws: Ws, session: Session) -> Result<()> {
    let (mut sink, mut stream) = ws.split();
    let mut app = App {
        server: session.server,
        me: session.me,
        views: vec![],
        current: 0,
        logs: HashMap::new(),
        unread: HashMap::new(),
        online: HashMap::new(),
        input: String::new(),
        scroll: 0,
        quit: false,
    };
    let joined: Vec<String> = session.channels.iter().filter(|c| c.joined).map(|c| c.name.clone()).collect();
    let mut first = vec![ClientMsg::Users, ClientMsg::DmList];
    if joined.is_empty() {
        first.insert(0, ClientMsg::Join { channel: "general".into() });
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
    let mut terminal = ratatui::init();
    let _ = execute!(std::io::stdout(), crossterm::event::EnableBracketedPaste);
    let result = run_app(&mut terminal, ws, session).await;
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
        let mut app = App {
            server: "t".into(),
            me: Me { username: "ada".into(), role: Role::Owner, since: 0 },
            views: vec![View::Channel("general".into())],
            current: 0,
            logs: HashMap::new(),
            unread: HashMap::new(),
            online: HashMap::new(),
            input: "hello".into(),
            scroll: 0,
            quit: false,
        };
        assert!(matches!(app.submit().as_slice(), [ClientMsg::Msg { channel, .. }] if channel == "general"));
        app.input = "/dm @bob hi there".into();
        let out = app.submit();
        assert!(matches!(&out[1], ClientMsg::Dm { to, text } if to == "bob" && text == "hi there"));
        assert_eq!(app.view(), Some(&View::Dm("bob".into())));
        app.input = "/role @bob moderator".into();
        assert!(matches!(app.submit().as_slice(), [ClientMsg::SetRole { role: Role::Moderator, .. }]));
    }
}
