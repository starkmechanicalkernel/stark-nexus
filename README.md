# Stark NEXUS

**Private messaging you host yourself — for you and your friends.**

Stark NEXUS is a small chat server and a terminal app that you run on your own machine: a home server, a Raspberry Pi, or a small cloud server. Nobody else is in the middle. There is no company reading along, no ads, no tracking and no phone-home.

- **End-to-end encrypted.** Only the people in a conversation can read it, not even the person who runs the server. It uses MLS (RFC 9420) with keys that are also made to withstand quantum computers. [How it works](docs/end-to-end-encryption.md). No outside company has checked it yet.
- **Invitation only.** Nobody can sign up without a one-time invite code from someone already inside.
- **Passkey accounts.** Each account gets one passkey, shown once. No passwords to leak and no "forgot password" to trick.
- **Encrypted at rest.** Usernames and everything else that is waiting on the server are encrypted once more on disk (AES-256-GCM). The key comes from a passphrase only you know plus a key file, so a stolen disk is unreadable.
- **Channels and direct messages,** with search, presence and blocking. The history is kept on your own devices.
- **Ranks for running it:** member, moderator, admin and owner. Each rank can act only on ranks below it.
- **One small program.** The server is a single Rust binary. No database server and no dependencies to install.

Made by [Stark Mechanical Kernel (StarkMK)](https://starkmk.com). Free and open source under the Apache License 2.0. You must credit StarkMK; see [Credit and licence](#credit-and-licence).

---

## Contents

1. [Quick start](#quick-start)
2. [Inviting friends](#inviting-friends)
3. [Using it](#using-it)
4. [Running it on a server](#running-it-on-a-server)
5. [Backups](#backups)
6. [How your data is protected](#how-your-data-is-protected)
7. [Server options](#server-options)
8. [Protocol](#protocol)
9. [Credit and licence](#credit-and-licence)

---

## Quick start

**Install** (macOS and Linux, Intel or Apple silicon / ARM):

```sh
curl -fsSL https://raw.githubusercontent.com/starkmechanicalkernel/stark-nexus/main/install.sh | sh
```

The installer downloads the latest [release](https://github.com/starkmechanicalkernel/stark-nexus/releases), checks its SHA-256 checksum and puts two programs in `~/.local/bin`:

| Program | What it is |
|---|---|
| `nexus` | The terminal app |
| `nexus-server` | The server |

**Windows:** download the `.zip` from the [releases page](https://github.com/starkmechanicalkernel/stark-nexus/releases), unpack it and run `nexus.exe` in Windows Terminal or PowerShell.

<details><summary>Build it yourself instead</summary>

You need [Rust](https://www.rust-lang.org/tools/install) 1.89 or newer.

```sh
git clone https://github.com/starkmechanicalkernel/stark-nexus.git
cd stark-nexus
cargo build --release      # programs end up in target/release/
```
</details>

**1. Create your server.** You choose a passphrase. It encrypts everything, and **it cannot be recovered**, so write it down somewhere safe.

```sh
nexus-server init
```

```
Owner invite (use it once to create your own account):
    TEMP-8KQ2M7…
```

**2. Start it.**

```sh
nexus-server run
```

**3. Create your account.** In another terminal window:

```sh
nexus http://127.0.0.1:8765 --invite TEMP-8KQ2M7… --username ada
```

You get two things to save in your password manager. Both are shown **once**:

- Your **passkey** (`NX-…`): signs you in.
- Your **recovery key**: lets a new device read your conversations. Nobody can make a new one for you, not even the server's owner.

## Inviting friends

In the app, type:

```
/invite
```

You get a one-time code (`TEMP-…`) that is valid for 7 days. Send it to your friend with the address of your server. Every member can invite friends by default. Start the server with `--strict-invites` if only moderators and above may invite.

Owners and admins can also invite people with a higher rank: `/invite moderator` or `/invite admin`. Invites are also available from the command line: `nexus-server invite --role member`.

## Using it

```sh
nexus chat.example.com                                       # sign in with your passkey
nexus chat.example.com --invite TEMP-… --username ada         # create an account
```

The app remembers your session, so next time it signs you in by itself. Your encryption keys are kept in a sealed file. The key to that file is in the keychain on macOS and Windows; on Linux, or with `--key-passphrase`, you choose a passphrase. `Tab` switches between channels and conversations, `PgUp`/`PgDn` scroll, and `Ctrl-C` quits.

**Commands:**

| Command | What it does |
|---|---|
| `/join #channel` · `/leave` | Join or leave a channel |
| `/dm @user message` | Send a direct message |
| `/search words` | Search the current conversation, on this device |
| `/who` · `/channels` · `/whoami` | People, channels, yourself |
| `/verify @user` · `/verified @user` | Show the safety number to compare with them · mark it as checked |
| `/accept @user` | Accept someone's new key, after asking them |
| `/devices` · `/forget ID` | Your devices · remove a lost one |
| `/recovery` | Make a new recovery key; the old one stops working |
| `/invite [rank]` | Create an invite |
| `/block @user` · `/unblock @user` | Stop someone's direct messages reaching you (they are not told) |
| `/logout` | Sign out |
| **Moderators** | `/kick @user [reason]` · `/mute @user [minutes]` · `/unmute @user` |
| **Admins** | `/ban @user [reason]` · `/unban @user` · `/role @user member\|moderator\|admin` · `/create #name description` · `/delete #name` · `/invites` · `/revoke ID` |
| `/deleteaccount yourname` | Delete your account and everything you wrote |

**Good to know:**

- Someone who comes into a channel is let in by a member who is online, and reads only what is written from then on.
- A device that hasn't been online for 30 days misses what was sent, and is let in again by itself.
- There is no browser app in version 2. A browser runs whatever code the server sends it, so it can't give the same promise.

One device at a time: signing in somewhere new signs out the old session, so a session left open on a borrowed computer ends when you sign in at home.

## Running it on a server

Your friends need to reach the server over the internet with **HTTPS**. Use one of these two setups.

**A. Behind Caddy (recommended; it gets certificates automatically).** Run NEXUS on `127.0.0.1` and point a domain at your server:

```
chat.example.com {
	reverse_proxy 127.0.0.1:8765
}
```

**B. With your own certificate:**

```sh
nexus-server run --bind 0.0.0.0:443 --tls-cert fullchain.pem --tls-key privkey.pem
```

**Run it as a service (Linux, systemd).** Store the passphrase in a file only root can read, because a service cannot type it:

```sh
sudo useradd -r -m -d /var/lib/nexus nexus
sudo -u nexus nexus-server --data /var/lib/nexus/data init
echo -n 'your passphrase' | sudo tee /etc/nexus-passphrase >/dev/null
sudo chown nexus /etc/nexus-passphrase && sudo chmod 400 /etc/nexus-passphrase
```

`/etc/systemd/system/nexus.service`:

```ini
[Unit]
Description=Stark NEXUS
After=network.target

[Service]
User=nexus
Environment=NEXUS_DATA=/var/lib/nexus/data NEXUS_PASSPHRASE_FILE=/etc/nexus-passphrase NEXUS_NAME=Our chat
ExecStart=/usr/local/bin/nexus-server run
Restart=always
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=/var/lib/nexus

[Install]
WantedBy=multi-user.target
```

```sh
sudo systemctl enable --now nexus
```

A passphrase file is a trade-off: anyone with root on the machine can read it. If you would rather type it yourself after every restart, run `nexus-server run` in `tmux` or `screen` instead.

**How big a server?** Very small. It runs well on 1 GB of memory, and a Raspberry Pi is enough for a group of friends.

## Backups

Everything lives in the data folder (`./nexus-data` by default):

| File | What it is |
|---|---|
| `nexus.db` | All accounts, and sealed messages that are on their way |
| `nexus.key` | Half of the encryption key |

Back up both, and keep the passphrase somewhere else. **All three are needed** to read anything. If you lose one, the data is gone, and nobody (not us either) can get it back. That is the point.

To copy the database safely while the server runs: `sqlite3 nexus.db ".backup backup.db"`.

## How your data is protected

| | |
|---|---|
| In transit | HTTPS/WSS between every device and your server (with Caddy or `--tls-cert`) |
| Messages | End-to-end encrypted with MLS (RFC 9420) through OpenMLS: X25519 together with ML-KEM-768, ChaCha20-Poly1305 and Ed25519. The server has no keys and refuses readable messages. |
| On the server's disk | Usernames, names of private conversations and channel descriptions are encrypted with AES-256-GCM. Usernames are looked up with a keyed hash (HMAC). Channel names, ranks and timestamps are stored in the clear. |
| The server's own key | Argon2id (64 MiB) from your passphrase + a random salt + the key file. The passphrase is never stored. |
| Passkeys | Only an Argon2id hash is stored. Passkeys cannot be shown again or reset. |
| Sessions and invites | Only SHA-256 hashes are stored. Sessions last 30 days, invites 7 days and work once. |
| Other websites | Cannot connect on a visitor's behalf (Origin check). |
| Limits | 30 messages per 10 seconds per connection, 4000 characters per message, sign-in within 30 seconds. |
| Deleting | Deleting an account deletes it and everything waiting for it on the server. Messages others have received stay on their devices. |

**What the server still sees:** who is in which conversation, when something is sent, and roughly how big it is. It can delay or lose messages, but not read, change or invent them. See [what it does not protect against](docs/end-to-end-encryption.md#what-it-does-not-protect-against).

**Coming from version 1:** version 1 apps can't talk to a version 2 server, or the other way around, so everyone updates at the same time. Accounts, channels and passkeys stay. Everyone gets a recovery key the first time they sign in. Older messages are not shown any more; see [the database page](docs/database.md#coming-from-version-1). Make a backup first.

## Server options

| Option | Environment variable | Default |
|---|---|---|
| `--data <folder>` | `NEXUS_DATA` | `./nexus-data` |
| `--passphrase-file <file>` | `NEXUS_PASSPHRASE_FILE` | ask on start |
| `run --bind <address:port>` | `NEXUS_BIND` | `127.0.0.1:8765` |
| `run --name <name>` | `NEXUS_NAME` | `NEXUS` |
| `run --tls-cert <pem> --tls-key <pem>` | `NEXUS_TLS_CERT`, `NEXUS_TLS_KEY` | no built-in TLS |
| `run --strict-invites` | `NEXUS_STRICT_INVITES` | members may invite |

Other commands: `nexus-server invite --role member|moderator|admin|owner`, `nexus-server users`.

## Protocol

The apps talk to the server over a WebSocket at `/ws` with one JSON object per message. Clients send `{"op": "…"}` and the server answers `{"type": "…"}`. All messages are defined in [`proto/src/lib.rs`](proto/src/lib.rs), so you can write your own client or bot. The database layout is described, with a diagram, in [docs/database.md](docs/database.md). Example:

```json
→ {"op":"auth","passkey":"NX-ABCD2345-…"}
← {"type":"auth_ok","token":"…","me":{"username":"ada","role":"owner","since":1797000000},"channels":[…],"online":3}
→ {"op":"join","channel":"general"}
← {"type":"history","channel":"general","joined":true,"messages":[]}
→ {"op":"device","device":"3f9a…"}
← {"type":"synced","groups":[…]}
→ {"op":"sealed","group":"ch/general/…","message":"<sealed, base64>"}
```

`GET /health` answers `{"ok":true}` for uptime checks.

## Building and testing

```sh
cargo test --workspace           # includes attacks on the encryption, and several people on a real server
cargo build --workspace
python3 tests/two_apps.py        # two real apps talking (macOS and Linux)
```

The parts: `proto/` (the shared protocol), `e2e/` (the encryption), `client/` (what an app does with it), `server/` and `tui/` (the terminal app).

## Credit and licence

Stark NEXUS is free and open source under the **[Apache License 2.0](LICENSE)**.
Copyright © 2026 Stark Mechanical Kernel (StarkMK).

You may use it, change it, and run it for yourself, your friends or your organisation. In return, **you must credit StarkMK**:

1. **Keep the [`NOTICE`](NOTICE) file** with every copy you share, changed or not, and keep the copyright lines in the source files. These are conditions of the Apache License 2.0 (section 4).
2. **If you change the code**, say so in the files you changed.
3. **If you run a public server or build on it,** we ask you to show this line somewhere visible, for example on the sign-in page or in an about screen:

   > Powered by Stark NEXUS by StarkMK — https://starkmk.com

The software comes "as is", without warranty; see the licence for details.

Questions, bugs and ideas: open an issue on [GitHub](https://github.com/starkmechanicalkernel/stark-nexus/issues) or write through [starkmk.com/contact](https://starkmk.com/contact/).
