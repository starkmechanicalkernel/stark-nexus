**Stark NEXUS** — private messaging you host yourself, for you and your friends. By [StarkMK](https://starkmk.com).

**New in 2.0.0: end-to-end encryption.** Only the people in a conversation can read it, not even the person who runs the server. No outside company has checked it yet.

**Read this before you update:**
- Version 1 and version 2 can't talk to each other. The server and everyone's apps have to be updated together. Back up the data folder first.
- **The browser app is gone.** Everyone uses the terminal app.
- Older messages are not shown any more.
- Everyone gets a **recovery key** the first time they sign in. Save it: nobody can make a new one for you.

### Install (macOS and Linux)

```sh
curl -fsSL https://raw.githubusercontent.com/starkmechanicalkernel/stark-nexus/main/install.sh | sh
```

This installs two programs into `~/.local/bin`:
- `nexus` — the terminal app: `nexus chat.example.com`
- `nexus-server` — host your own server: `nexus-server init`, then `nexus-server run`

**Windows:** download the `.zip` below, unpack it and run `nexus.exe` from PowerShell or Windows Terminal.

Every download is listed with its SHA-256 checksum in `SHA256SUMS.txt`; the installer checks it for you.

See the [README](https://github.com/starkmechanicalkernel/stark-nexus#readme) for setup, hosting with HTTPS, backups and how your data is protected.
