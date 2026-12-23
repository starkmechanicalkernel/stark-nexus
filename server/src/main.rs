//! Stark NEXUS server — self-hosted private messaging for you and your friends.
//! Copyright 2026 Stark Mechanical Kernel (StarkMK). Apache License 2.0; see LICENSE and NOTICE.

mod crypto;
mod db;
mod hub;
mod relay;

use anyhow::{bail, Context, Result};
use axum::extract::ws::{Message as WsMessage, WebSocket, WebSocketUpgrade};
use axum::extract::State;
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use clap::{Parser, Subcommand};
use db::Db;
use futures_util::{SinkExt, StreamExt};
use hub::{Config, Hub, Out};
use nexus_proto::Role;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

const WEB_CLIENT: &str = include_str!("../web/e2e.html");
/// Invitations to big channels are large. Before sign-in, much less is accepted.
const MAX_FRAME: usize = 2 * 1024 * 1024;
const MAX_FRAME_BEFORE: usize = 16 * 1024;

#[derive(Parser)]
#[command(name = "nexus-server", version, about = "Stark NEXUS — private messaging you host yourself, by StarkMK")]
struct Cli {
    /// Folder for the database and key file.
    #[arg(long, global = true, env = "NEXUS_DATA", default_value = "./nexus-data")]
    data: PathBuf,
    /// Read the passphrase from this file instead of asking (for services).
    #[arg(long, global = true, env = "NEXUS_PASSPHRASE_FILE")]
    passphrase_file: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Create a new server: key file, encrypted database and the first (owner) invite.
    Init,
    /// Run the server.
    Run {
        /// Address to listen on. Use 0.0.0.0:8765 to accept connections from other machines.
        #[arg(long, env = "NEXUS_BIND", default_value = "127.0.0.1:8765")]
        bind: SocketAddr,
        /// Name shown in the clients.
        #[arg(long, env = "NEXUS_NAME", default_value = "Stark NEXUS")]
        name: String,
        /// TLS certificate (PEM). With --tls-key, the server speaks HTTPS/WSS itself.
        #[arg(long, env = "NEXUS_TLS_CERT", requires = "tls_key")]
        tls_cert: Option<PathBuf>,
        /// TLS private key (PEM).
        #[arg(long, env = "NEXUS_TLS_KEY", requires = "tls_cert")]
        tls_key: Option<PathBuf>,
        /// Only moderators and above may create invites (default: every member may invite friends).
        #[arg(long, env = "NEXUS_STRICT_INVITES")]
        strict_invites: bool,
    },
    /// Create an invite code from the command line.
    Invite {
        #[arg(long, default_value = "member")]
        role: String,
    },
    /// List accounts.
    Users,
}

fn read_passphrase(file: &Option<PathBuf>, confirm: bool) -> Result<String> {
    if let Some(f) = file {
        let p = std::fs::read_to_string(f).with_context(|| format!("reading {}", f.display()))?;
        return Ok(p.trim_end_matches(['\n', '\r']).to_string());
    }
    let p = rpassword::prompt_password("Passphrase: ")?;
    if confirm {
        if p.chars().count() < 12 {
            bail!("use at least 12 characters; a few random words work well");
        }
        if rpassword::prompt_password("Passphrase again: ")? != p {
            bail!("the passphrases do not match");
        }
    }
    Ok(p)
}

fn paths(data: &Path) -> (PathBuf, PathBuf) {
    (data.join("nexus.db"), data.join("nexus.key"))
}

fn open_db(cli: &Cli) -> Result<Db> {
    let (db_path, key_path) = paths(&cli.data);
    let key = crypto::load_key_file(&key_path, false)?;
    let pass = read_passphrase(&cli.passphrase_file, false)?;
    eprintln!("Unlocking…");
    Db::open(&db_path, &key, &pass)
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    match &cli.cmd {
        Cmd::Init => {
            std::fs::create_dir_all(&cli.data)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&cli.data, std::fs::Permissions::from_mode(0o700))?;
            }
            let (db_path, key_path) = paths(&cli.data);
            if db_path.exists() {
                bail!("{} already exists. Back it up and move it away first if you really want a new server.", db_path.display());
            }
            println!("Choose the server passphrase. It encrypts everything stored. There is no way to recover it.");
            let pass = read_passphrase(&cli.passphrase_file, cli.passphrase_file.is_none())?;
            let key = crypto::load_key_file(&key_path, true)?;
            eprintln!("Creating the encrypted database…");
            let db = Db::create(&db_path, &key, &pass)?;
            let (_, code, _) = db.create_invite(Role::Owner, None)?;
            println!();
            println!("Done. Created {} and {}.", db_path.display(), key_path.display());
            println!("Back up BOTH files and keep the passphrase safe: all three together are needed to read anything.");
            println!();
            println!("Owner invite (use it once to create your own account):");
            println!("    {code}");
            println!();
            println!("Next: nexus-server run   (then open http://127.0.0.1:8765 or run `nexus <address>`)");
        }
        Cmd::Invite { role } => {
            let role = Role::parse(role).context("role must be member, moderator, admin or owner")?;
            let db = open_db(&cli)?;
            let (id, code, _) = db.create_invite(role, None)?;
            println!("{} invite {id} (valid 7 days, works once):\n    {code}", role.name());
        }
        Cmd::Users => {
            let db = open_db(&cli)?;
            for u in db.list_users()? {
                println!("{:<24} {:<10} joined {}", u.name, u.role.name(), u.created);
            }
        }
        Cmd::Run { bind, name, tls_cert, tls_key, strict_invites } => {
            let db = open_db(&cli)?;
            let hub = Hub::new(db, Config { name: name.clone(), members_can_invite: !strict_invites });
            let helper = hub.clone();
            tokio::spawn(async move {
                let mut n = 0u32;
                loop {
                    let h = helper.clone();
                    let clean = n % 720 == 0;
                    n = n.wrapping_add(1);
                    let _ = tokio::task::spawn_blocking(move || {
                        if clean { let _ = h.db.lock().unwrap().e2e_clean(); }
                        h.help_waiting();
                    }).await;
                    tokio::time::sleep(Duration::from_secs(5)).await;
                }
            });
            let app = Router::new()
                .route("/", get(web_client))
                .route("/health", get(|| async { ([(header::CACHE_CONTROL, "no-store")], "{\"ok\":true}") }))
                .route("/ws", get(ws_upgrade))
                .with_state(hub);
            match (tls_cert, tls_key) {
                (Some(cert), Some(key)) => {
                    let tls = axum_server::tls_rustls::RustlsConfig::from_pem_file(cert, key).await.context("loading TLS certificate and key")?;
                    println!("{name} is running on https://{bind}  (WebSocket wss://{bind}/ws)");
                    axum_server::bind_rustls(*bind, tls).serve(app.into_make_service()).await?;
                }
                _ => {
                    println!("{name} is running on http://{bind}  (WebSocket ws://{bind}/ws)");
                    if !bind.ip().is_loopback() {
                        println!("Note: without --tls-cert/--tls-key, traffic is not encrypted. Put it behind HTTPS (see README).");
                    }
                    let listener = tokio::net::TcpListener::bind(bind).await?;
                    axum::serve(listener, app).await?;
                }
            }
        }
    }
    Ok(())
}

fn security_headers(resp: &mut Response) {
    let h = resp.headers_mut();
    h.insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static(
        "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
    ));
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    h.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
}

async fn web_client() -> Response {
    let mut resp = ([(header::CONTENT_TYPE, "text/html; charset=utf-8")], WEB_CLIENT).into_response();
    security_headers(&mut resp);
    resp
}

/// Browsers must come from this same server (stops other websites from using a visitor's session).
/// Terminal clients send no Origin header.
fn origin_ok(headers: &HeaderMap) -> bool {
    let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) else { return true };
    let host = headers.get(header::HOST).and_then(|v| v.to_str().ok()).unwrap_or("");
    let origin_host = origin.split("://").nth(1).unwrap_or("");
    !host.is_empty() && origin_host.eq_ignore_ascii_case(host)
}

async fn ws_upgrade(ws: WebSocketUpgrade, headers: HeaderMap, State(hub): State<Arc<Hub>>) -> Response {
    if !origin_ok(&headers) {
        return (StatusCode::FORBIDDEN, "cross-origin connections are not allowed").into_response();
    }
    ws.max_message_size(MAX_FRAME).max_frame_size(MAX_FRAME).on_upgrade(move |socket| session(socket, hub))
}

async fn session(socket: WebSocket, hub: Arc<Hub>) {
    let (mut sink, mut stream) = socket.split();
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Out>();
    let id = hub.connect(tx);

    let writer = tokio::spawn(async move {
        while let Some(out) = rx.recv().await {
            match out {
                Out::Frame(f) => {
                    if sink.send(WsMessage::Text(f.into())).await.is_err() {
                        break;
                    }
                }
                Out::Close => {
                    let _ = sink.send(WsMessage::Close(None)).await;
                    break;
                }
            }
        }
    });

    let timeout_hub = hub.clone();
    let auth_timer = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(30)).await;
        timeout_hub.close_if_unauthed(id);
    });

    while let Some(Ok(msg)) = stream.next().await {
        match msg {
            WsMessage::Text(t) => {
                if t.len() > MAX_FRAME_BEFORE && !hub.is_authed(id) {
                    break;
                }
                let keep = { let hub = hub.clone(); let t = t.to_string(); tokio::task::spawn_blocking(move || hub.handle(id, &t)).await.unwrap_or(false) };
                if !keep {
                    break;
                }
            }
            WsMessage::Close(_) => break,
            _ => {}
        }
        if writer.is_finished() {
            break;
        }
    }
    auth_timer.abort();
    hub.disconnect(id);
    // Give the writer a moment to flush a last frame (e.g. "signed out"), then stop it.
    let _ = tokio::time::timeout(Duration::from_millis(500), writer).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origins() {
        let mut h = HeaderMap::new();
        h.insert(header::HOST, "chat.example.com".parse().unwrap());
        assert!(origin_ok(&h), "no origin: terminal client");
        h.insert(header::ORIGIN, "https://chat.example.com".parse().unwrap());
        assert!(origin_ok(&h));
        h.insert(header::ORIGIN, "https://evil.example".parse().unwrap());
        assert!(!origin_ok(&h));
    }
}
