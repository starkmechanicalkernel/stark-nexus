//! SQLite storage. Every piece of user text is encrypted with the [`Vault`]; only ids, roles,
//! timestamps and keyed hashes are stored in the clear.

use crate::crypto::{self, Vault};
use anyhow::{bail, Result};
use nexus_proto::{ChannelInfo, Conversation, DirectMessage, InviteInfo, Message, Role};
use rusqlite::{params, Connection, OptionalExtension};
use std::path::Path;

pub const SESSION_TTL: i64 = 30 * 86400;
pub const INVITE_TTL: i64 = 7 * 86400;
pub const HISTORY_PAGE: i64 = 50;

const SCHEMA: &str = r#"
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS users (
  user_id    TEXT PRIMARY KEY,
  name_tag   TEXT UNIQUE NOT NULL,
  name_e     BLOB NOT NULL,
  passkey_id TEXT UNIQUE NOT NULL,
  passkey_h  TEXT NOT NULL,
  role       INTEGER NOT NULL DEFAULT 0,
  created    INTEGER NOT NULL,
  last_seen  INTEGER
);
CREATE TABLE IF NOT EXISTS sessions (
  token_h TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
  expires INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS invites (
  id         TEXT PRIMARY KEY,
  token_h    TEXT UNIQUE NOT NULL,
  role       INTEGER NOT NULL DEFAULT 0,
  created_by TEXT,
  created    INTEGER NOT NULL,
  expires    INTEGER NOT NULL,
  used_at    INTEGER
);
CREATE TABLE IF NOT EXISTS channels (
  name       TEXT PRIMARY KEY,
  desc_e     BLOB NOT NULL,
  created    INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS messages (
  id      INTEGER PRIMARY KEY AUTOINCREMENT,
  channel TEXT NOT NULL REFERENCES channels(name) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
  text_e  BLOB NOT NULL,
  ts      INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS messages_channel ON messages(channel, id);
CREATE TABLE IF NOT EXISTS dms (
  id      INTEGER PRIMARY KEY AUTOINCREMENT,
  from_id TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
  to_id   TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
  text_e  BLOB NOT NULL,
  ts      INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS dms_pair ON dms(from_id, to_id, id);
CREATE TABLE IF NOT EXISTS sanctions (
  user_id TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
  kind    TEXT NOT NULL,           -- mute | ban
  until   INTEGER,                 -- NULL = until lifted
  PRIMARY KEY (user_id, kind)
);
CREATE TABLE IF NOT EXISTS blocks (
  blocker TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
  blocked TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
  PRIMARY KEY (blocker, blocked)
);
"#;

pub fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

#[derive(Clone, Debug)]
pub struct User {
    pub id: String,
    pub name: String,
    pub role: Role,
    pub created: i64,
    pub last_seen: Option<i64>,
}

pub struct NewAccount {
    pub user: User,
    pub passkey: String,
}

pub struct Db {
    conn: Connection,
    vault: Vault,
}

impl Db {
    /// Creates a new database. Fails if one already exists at `path`.
    pub fn create(path: &Path, key_file: &[u8], passphrase: &str) -> Result<Db> {
        if path.exists() {
            bail!("{} already exists; refusing to overwrite it", path.display());
        }
        let conn = Connection::open(path)?;
        conn.execute_batch(SCHEMA)?;
        let salt = crypto::random_bytes(16);
        conn.execute("INSERT INTO meta (k, v) VALUES ('salt', ?1)", params![salt])?;
        let vault = Vault::derive(passphrase, &salt, key_file)?;
        conn.execute("INSERT INTO meta (k, v) VALUES ('check', ?1)", params![vault.seal("nexus-public")])?;
        let db = Db { conn, vault };
        for (name, desc) in [("general", "Everything and anything"), ("random", "Links, jokes and the rest")] {
            db.create_channel(name, desc)?;
        }
        Ok(db)
    }

    /// Opens an existing database and checks the passphrase.
    pub fn open(path: &Path, key_file: &[u8], passphrase: &str) -> Result<Db> {
        if !path.exists() {
            bail!("{} not found (run `nexus-server init` first)", path.display());
        }
        let conn = Connection::open(path)?;
        conn.execute_batch(SCHEMA)?;
        let salt: Vec<u8> = conn.query_row("SELECT v FROM meta WHERE k = 'salt'", [], |r| r.get(0))?;
        let check: Vec<u8> = conn.query_row("SELECT v FROM meta WHERE k = 'check'", [], |r| r.get(0))?;
        let vault = Vault::derive(passphrase, &salt, key_file)?;
        if vault.open(&check).ok().as_deref() != Some("nexus-public") {
            bail!("wrong passphrase or key file");
        }
        Ok(Db { conn, vault })
    }

    fn row_user(&self, id: String, name_e: Vec<u8>, role: i64, created: i64, last_seen: Option<i64>) -> Result<User> {
        Ok(User { id, name: self.vault.open(&name_e)?, role: Role::from_i64(role), created, last_seen })
    }

    // ── users ────────────────────────────────────────────────────────────────

    pub fn username_taken(&self, name: &str) -> Result<bool> {
        Ok(self.conn.query_row("SELECT 1 FROM users WHERE name_tag = ?1", params![self.vault.name_tag(name)], |_| Ok(())).optional()?.is_some())
    }

    pub fn create_user(&self, name: &str, role: Role) -> Result<NewAccount> {
        let id = hex::encode(crypto::random_bytes(8));
        let pk_id = crypto::random_code(8);
        let pk_secret = crypto::random_code(24);
        let passkey = format!("NX-{pk_id}-{pk_secret}");
        let created = now();
        self.conn.execute(
            "INSERT INTO users (user_id, name_tag, name_e, passkey_id, passkey_h, role, created) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![id, self.vault.name_tag(name), self.vault.seal(name), pk_id, crypto::hash_passkey_secret(&pk_secret)?, role.as_i64(), created],
        )?;
        Ok(NewAccount { user: User { id, name: name.to_string(), role, created, last_seen: None }, passkey })
    }

    /// Checks a passkey `NX-<id>-<secret>`; returns the user when it matches.
    pub fn user_by_passkey(&self, passkey: &str) -> Result<Option<User>> {
        let parts: Vec<&str> = passkey.trim().split('-').collect();
        if parts.len() != 3 || parts[0] != "NX" {
            return Ok(None);
        }
        let row = self
            .conn
            .query_row(
                "SELECT user_id, name_e, role, created, last_seen, passkey_h FROM users WHERE passkey_id = ?1",
                params![parts[1].to_ascii_uppercase()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get::<_, String>(5)?)),
            )
            .optional()?;
        match row {
            Some((id, ne, role, c, ls, h)) if crypto::verify_passkey_secret(&parts[2].to_ascii_uppercase(), &h) => {
                Ok(Some(self.row_user(id, ne, role, c, ls)?))
            }
            _ => Ok(None),
        }
    }

    pub fn user_by_id(&self, id: &str) -> Result<Option<User>> {
        let row = self
            .conn
            .query_row("SELECT user_id, name_e, role, created, last_seen FROM users WHERE user_id = ?1", params![id], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
            })
            .optional()?;
        row.map(|(id, ne, role, c, ls)| self.row_user(id, ne, role, c, ls)).transpose()
    }

    pub fn user_by_name(&self, name: &str) -> Result<Option<User>> {
        let row = self
            .conn
            .query_row(
                "SELECT user_id, name_e, role, created, last_seen FROM users WHERE name_tag = ?1",
                params![self.vault.name_tag(name)],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()?;
        row.map(|(id, ne, role, c, ls)| self.row_user(id, ne, role, c, ls)).transpose()
    }

    pub fn list_users(&self) -> Result<Vec<User>> {
        let mut st = self.conn.prepare("SELECT user_id, name_e, role, created, last_seen FROM users")?;
        let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))?;
        let mut out = Vec::new();
        for row in rows {
            let (id, ne, role, c, ls) = row?;
            out.push(self.row_user(id, ne, role, c, ls)?);
        }
        out.sort_by_key(|u| u.name.to_ascii_lowercase());
        Ok(out)
    }

    pub fn touch(&self, user_id: &str) -> Result<()> {
        self.conn.execute("UPDATE users SET last_seen = ?1 WHERE user_id = ?2", params![now(), user_id])?;
        Ok(())
    }

    pub fn set_role(&self, user_id: &str, role: Role) -> Result<()> {
        self.conn.execute("UPDATE users SET role = ?1 WHERE user_id = ?2", params![role.as_i64(), user_id])?;
        Ok(())
    }

    /// Deletes the account and, through foreign keys, everything it wrote.
    pub fn delete_user(&self, user_id: &str) -> Result<()> {
        self.conn.execute("DELETE FROM users WHERE user_id = ?1", params![user_id])?;
        Ok(())
    }

    // ── sessions ─────────────────────────────────────────────────────────────

    pub fn create_session(&self, user_id: &str) -> Result<String> {
        let token = hex::encode(crypto::random_bytes(32));
        self.conn.execute(
            "INSERT INTO sessions (token_h, user_id, expires) VALUES (?1, ?2, ?3)",
            params![crypto::sha256_hex(&token), user_id, now() + SESSION_TTL],
        )?;
        Ok(token)
    }

    pub fn user_by_session(&self, token: &str) -> Result<Option<User>> {
        self.conn.execute("DELETE FROM sessions WHERE expires < ?1", params![now()])?;
        let uid: Option<String> = self
            .conn
            .query_row("SELECT user_id FROM sessions WHERE token_h = ?1", params![crypto::sha256_hex(token)], |r| r.get(0))
            .optional()?;
        match uid {
            Some(uid) => self.user_by_id(&uid),
            None => Ok(None),
        }
    }

    pub fn end_session(&self, token: &str) -> Result<()> {
        self.conn.execute("DELETE FROM sessions WHERE token_h = ?1", params![crypto::sha256_hex(token)])?;
        Ok(())
    }

    /// Signing in somewhere new ends every other session of that account.
    pub fn end_other_sessions(&self, user_id: &str, keep_token: &str) -> Result<()> {
        self.conn.execute(
            "DELETE FROM sessions WHERE user_id = ?1 AND token_h != ?2",
            params![user_id, crypto::sha256_hex(keep_token)],
        )?;
        Ok(())
    }

    pub fn end_all_sessions(&self, user_id: &str) -> Result<()> {
        self.conn.execute("DELETE FROM sessions WHERE user_id = ?1", params![user_id])?;
        Ok(())
    }

    // ── invites ──────────────────────────────────────────────────────────────

    /// Returns (id, code). The code is shown once; only its hash is stored.
    pub fn create_invite(&self, role: Role, created_by: Option<&str>) -> Result<(String, String, i64)> {
        let id = crypto::random_code(6);
        let code = format!("TEMP-{}", crypto::random_code(20));
        let expires = now() + INVITE_TTL;
        self.conn.execute(
            "INSERT INTO invites (id, token_h, role, created_by, created, expires) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![id, crypto::sha256_hex(&code), role.as_i64(), created_by, now(), expires],
        )?;
        Ok((id, code, expires))
    }

    /// Uses up an invite; returns its role when it was valid.
    pub fn consume_invite(&self, code: &str) -> Result<Option<Role>> {
        let h = crypto::sha256_hex(code.trim());
        let role: Option<i64> = self
            .conn
            .query_row(
                "SELECT role FROM invites WHERE token_h = ?1 AND used_at IS NULL AND expires > ?2",
                params![h, now()],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(role) = role {
            let changed = self.conn.execute("UPDATE invites SET used_at = ?1 WHERE token_h = ?2 AND used_at IS NULL", params![now(), h])?;
            if changed == 1 {
                return Ok(Some(Role::from_i64(role)));
            }
        }
        Ok(None)
    }

    pub fn list_invites(&self) -> Result<Vec<InviteInfo>> {
        let mut st = self.conn.prepare(
            "SELECT id, role, created_by, expires FROM invites WHERE used_at IS NULL AND expires > ?1 ORDER BY created",
        )?;
        let rows = st.query_map(params![now()], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?, r.get::<_, Option<String>>(2)?, r.get::<_, i64>(3)?)))?;
        let mut out = Vec::new();
        for row in rows {
            let (id, role, by, expires) = row?;
            let created_by = match by {
                Some(uid) => self.user_by_id(&uid)?.map(|u| u.name).unwrap_or_else(|| "(deleted)".into()),
                None => "server".into(),
            };
            out.push(InviteInfo { id, role: Role::from_i64(role), created_by, expires });
        }
        Ok(out)
    }

    pub fn revoke_invite(&self, id: &str) -> Result<bool> {
        Ok(self.conn.execute("DELETE FROM invites WHERE id = ?1 AND used_at IS NULL", params![id.to_ascii_uppercase()])? == 1)
    }

    // ── channels and messages ────────────────────────────────────────────────

    pub fn create_channel(&self, name: &str, description: &str) -> Result<()> {
        self.conn.execute(
            "INSERT INTO channels (name, desc_e, created) VALUES (?1, ?2, ?3)",
            params![name, self.vault.seal(description), now()],
        )?;
        Ok(())
    }

    pub fn delete_channel(&self, name: &str) -> Result<bool> {
        Ok(self.conn.execute("DELETE FROM channels WHERE name = ?1", params![name])? == 1)
    }

    pub fn channel_exists(&self, name: &str) -> Result<bool> {
        Ok(self.conn.query_row("SELECT 1 FROM channels WHERE name = ?1", params![name], |_| Ok(())).optional()?.is_some())
    }

    pub fn list_channels(&self, joined: &dyn Fn(&str) -> bool) -> Result<Vec<ChannelInfo>> {
        let mut st = self.conn.prepare("SELECT name, desc_e FROM channels ORDER BY name")?;
        let rows = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?)))?;
        let mut out = Vec::new();
        for row in rows {
            let (name, d) = row?;
            out.push(ChannelInfo { joined: joined(&name), description: self.vault.open(&d)?, name });
        }
        Ok(out)
    }

    pub fn store_message(&self, channel: &str, user: &User, text: &str) -> Result<Message> {
        let ts = now();
        self.conn.execute(
            "INSERT INTO messages (channel, user_id, text_e, ts) VALUES (?1, ?2, ?3, ?4)",
            params![channel, user.id, self.vault.seal(text), ts],
        )?;
        Ok(Message { id: self.conn.last_insert_rowid(), channel: channel.into(), from: user.name.clone(), role: user.role, text: text.into(), ts })
    }

    /// Up to one page of messages, oldest first, before message `before` when given.
    pub fn history(&self, channel: &str, before: Option<i64>) -> Result<Vec<Message>> {
        self.messages(channel, before.unwrap_or(i64::MAX), HISTORY_PAGE)
    }

    fn messages(&self, channel: &str, before: i64, limit: i64) -> Result<Vec<Message>> {
        let mut st = self.conn.prepare(
            "SELECT m.id, m.text_e, m.ts, u.name_e, u.role FROM messages m JOIN users u ON u.user_id = m.user_id
             WHERE m.channel = ?1 AND m.id < ?2 ORDER BY m.id DESC LIMIT ?3",
        )?;
        let rows = st.query_map(params![channel, before, limit], |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?, r.get::<_, i64>(2)?, r.get::<_, Vec<u8>>(3)?, r.get::<_, i64>(4)?))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (id, te, ts, ne, role) = row?;
            out.push(Message { id, channel: channel.into(), from: self.vault.open(&ne)?, role: Role::from_i64(role), text: self.vault.open(&te)?, ts });
        }
        out.reverse();
        Ok(out)
    }

    /// Text search in the most recent 5000 messages of a channel (messages are encrypted, so the
    /// search decrypts them in memory; nothing is indexed in the clear).
    pub fn search(&self, channel: &str, query: &str) -> Result<Vec<Message>> {
        let q = query.to_lowercase();
        let mut hits: Vec<Message> = self.messages(channel, i64::MAX, 5000)?.into_iter().filter(|m| m.text.to_lowercase().contains(&q)).collect();
        let skip = hits.len().saturating_sub(50);
        Ok(hits.split_off(skip))
    }

    // ── direct messages ──────────────────────────────────────────────────────

    pub fn store_dm(&self, from: &User, to: &User, text: &str) -> Result<DirectMessage> {
        let ts = now();
        self.conn.execute(
            "INSERT INTO dms (from_id, to_id, text_e, ts) VALUES (?1, ?2, ?3, ?4)",
            params![from.id, to.id, self.vault.seal(text), ts],
        )?;
        Ok(DirectMessage { id: self.conn.last_insert_rowid(), from: from.name.clone(), to: to.name.clone(), text: text.into(), ts })
    }

    pub fn dm_history(&self, me: &User, other: &User, before: Option<i64>) -> Result<Vec<DirectMessage>> {
        let mut st = self.conn.prepare(
            "SELECT id, from_id, text_e, ts FROM dms WHERE ((from_id = ?1 AND to_id = ?2) OR (from_id = ?2 AND to_id = ?1)) AND id < ?3
             ORDER BY id DESC LIMIT ?4",
        )?;
        let rows = st.query_map(params![me.id, other.id, before.unwrap_or(i64::MAX), HISTORY_PAGE], |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, Vec<u8>>(2)?, r.get::<_, i64>(3)?))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (id, from_id, te, ts) = row?;
            let (from, to) = if from_id == me.id { (&me.name, &other.name) } else { (&other.name, &me.name) };
            out.push(DirectMessage { id, from: from.clone(), to: to.clone(), text: self.vault.open(&te)?, ts });
        }
        out.reverse();
        Ok(out)
    }

    pub fn dm_list(&self, me: &User) -> Result<Vec<Conversation>> {
        let mut st = self.conn.prepare(
            "SELECT CASE WHEN from_id = ?1 THEN to_id ELSE from_id END AS other, MAX(id) FROM dms
             WHERE from_id = ?1 OR to_id = ?1 GROUP BY other ORDER BY MAX(id) DESC",
        )?;
        let rows = st.query_map(params![me.id], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?;
        let mut out = Vec::new();
        for row in rows {
            let (other, last) = row?;
            let Some(u) = self.user_by_id(&other)? else { continue };
            let (te, ts): (Vec<u8>, i64) = self.conn.query_row("SELECT text_e, ts FROM dms WHERE id = ?1", params![last], |r| Ok((r.get(0)?, r.get(1)?)))?;
            out.push(Conversation { with: u.name, last_text: self.vault.open(&te)?, last_ts: ts });
        }
        Ok(out)
    }

    // ── moderation ───────────────────────────────────────────────────────────

    pub fn set_sanction(&self, user_id: &str, kind: &str, until: Option<i64>) -> Result<()> {
        self.conn.execute(
            "INSERT INTO sanctions (user_id, kind, until) VALUES (?1, ?2, ?3) ON CONFLICT(user_id, kind) DO UPDATE SET until = excluded.until",
            params![user_id, kind, until],
        )?;
        Ok(())
    }

    pub fn lift_sanction(&self, user_id: &str, kind: &str) -> Result<bool> {
        Ok(self.conn.execute("DELETE FROM sanctions WHERE user_id = ?1 AND kind = ?2", params![user_id, kind])? == 1)
    }

    /// `Some(until)` when the sanction is active (`until` = None means until lifted).
    pub fn sanction(&self, user_id: &str, kind: &str) -> Result<Option<Option<i64>>> {
        let row: Option<Option<i64>> = self
            .conn
            .query_row("SELECT until FROM sanctions WHERE user_id = ?1 AND kind = ?2", params![user_id, kind], |r| r.get(0))
            .optional()?;
        match row {
            Some(Some(t)) if t <= now() => {
                self.lift_sanction(user_id, kind)?;
                Ok(None)
            }
            other => Ok(other),
        }
    }

    pub fn block(&self, blocker: &str, blocked: &str, on: bool) -> Result<()> {
        if on {
            self.conn.execute("INSERT OR IGNORE INTO blocks (blocker, blocked) VALUES (?1, ?2)", params![blocker, blocked])?;
        } else {
            self.conn.execute("DELETE FROM blocks WHERE blocker = ?1 AND blocked = ?2", params![blocker, blocked])?;
        }
        Ok(())
    }

    pub fn is_blocked(&self, blocker: &str, blocked: &str) -> Result<bool> {
        Ok(self.conn.query_row("SELECT 1 FROM blocks WHERE blocker = ?1 AND blocked = ?2", params![blocker, blocked], |_| Ok(())).optional()?.is_some())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_db() -> (Db, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("nexus-test-{}", hex::encode(crypto::random_bytes(6))));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("nexus.db");
        (Db::create(&path, b"0123456789abcdef0123456789abcdef", "pass phrase").unwrap(), dir)
    }

    #[test]
    fn accounts_invites_messages() {
        let (db, dir) = temp_db();
        let (_, code, _) = db.create_invite(Role::Owner, None).unwrap();
        assert_eq!(db.consume_invite(&code).unwrap(), Some(Role::Owner));
        assert_eq!(db.consume_invite(&code).unwrap(), None, "invites work once");
        let ada = db.create_user("Ada", Role::Owner).unwrap();
        assert!(db.username_taken("ada").unwrap());
        assert_eq!(db.user_by_passkey(&ada.passkey).unwrap().unwrap().name, "Ada");
        assert!(db.user_by_passkey("NX-AAAAAAAA-BBBB").unwrap().is_none());
        let tok = db.create_session(&ada.user.id).unwrap();
        assert_eq!(db.user_by_session(&tok).unwrap().unwrap().name, "Ada");
        let m = db.store_message("general", &ada.user, "hello world").unwrap();
        assert_eq!(db.history("general", None).unwrap()[0].id, m.id);
        assert_eq!(db.search("general", "WORLD").unwrap().len(), 1);
        let bob = db.create_user("bob", Role::Member).unwrap();
        db.store_dm(&ada.user, &bob.user, "hi bob").unwrap();
        assert_eq!(db.dm_history(&bob.user, &ada.user, None).unwrap()[0].from, "Ada");
        assert_eq!(db.dm_list(&bob.user).unwrap()[0].with, "Ada");
        db.set_sanction(&bob.user.id, "mute", Some(now() - 1)).unwrap();
        assert_eq!(db.sanction(&bob.user.id, "mute").unwrap(), None, "expired mutes lift");
        db.delete_user(&bob.user.id).unwrap();
        assert!(db.dm_list(&ada.user).unwrap().is_empty(), "deleting an account deletes its messages");
        drop(db);
        assert!(Db::open(&dir.join("nexus.db"), b"0123456789abcdef0123456789abcdef", "wrong").is_err());
        assert!(Db::open(&dir.join("nexus.db"), b"0123456789abcdef0123456789abcdef", "pass phrase").is_ok());
        std::fs::remove_dir_all(dir).ok();
    }
}
