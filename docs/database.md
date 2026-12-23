# Stark NEXUS database

Stark NEXUS keeps everything in one **SQLite** file, `nexus.db`, in the server's data folder. There is no separate database server to run. Text that people write or that identifies them is **encrypted** before it is stored (columns ending in `_e`), and secrets are stored only as **hashes** (columns ending in `_h`).

## Diagram

```mermaid
erDiagram
    USERS ||--o{ SESSIONS : "signs in with"
    USERS ||--o{ SANCTIONS : "can have"
    USERS ||--o{ BLOCKS : "blocks (blocker)"
    USERS ||--o{ BLOCKS : "is blocked (blocked)"
    USERS |o--o{ INVITES : "creates (created_by)"

    USERS {
        text user_id PK "random id"
        text name_tag UK "keyed hash of the username, for lookup"
        blob name_e "username, encrypted"
        text passkey_id UK "public part of the passkey"
        text passkey_h "Argon2id hash of the passkey secret"
        int role "0 member, 1 moderator, 2 admin, 3 owner"
        int created "unix time"
        int last_seen "unix time"
    }
    SESSIONS {
        text token_h PK "SHA-256 of the session token"
        text user_id FK
        int expires "unix time (30 days)"
    }
    INVITES {
        text id PK "short id, e.g. K7Q2MX"
        text token_h UK "SHA-256 of the invite code"
        int role "rank the new account gets"
        text created_by "user_id, or empty for the server"
        int created "unix time"
        int expires "unix time (7 days)"
        int used_at "set when used; works once"
    }
    CHANNELS {
        text name PK "e.g. general"
        blob desc_e "description, encrypted"
        int created "unix time"
    }
    SANCTIONS {
        text user_id PK,FK
        text kind PK "mute or ban"
        int until "unix time, empty = until lifted"
    }
    BLOCKS {
        text blocker PK,FK
        text blocked PK,FK
    }
    META {
        text k PK "salt, check"
        blob v
    }
```

## Tables

| Table | What it holds | Notes |
|---|---|---|
| `users` | One row per account | The username is stored only encrypted (`name_e`). It is found by a keyed hash (`name_tag`), so the clear name never touches the disk. The passkey secret is stored only as an Argon2id hash |
| `sessions` | Signed-in sessions | Only a SHA-256 hash of each token is stored. Signing in elsewhere removes the account's other sessions |
| `invites` | One-time invite codes | Only a hash of the code is stored. `used_at` is set the moment it is used, so it works once |
| `channels` | Channels such as `#general` | The name is in the clear (it is needed for lookup); the description is encrypted |
| `e2e_…` | Devices, public keys, conversations and sealed messages on their way | See [end-to-end encryption](end-to-end-encryption.md#what-the-server-stores). The server can't open the messages |
| `sanctions` | Active mutes and bans | One per kind per user; expired mutes are removed automatically |
| `blocks` | Who blocked whom | Stops direct messages from reaching the person who blocked |
| `meta` | Server settings | The random salt for the encryption key, and an encrypted check value used to confirm the passphrase at start-up |

## Deleting

Every table that points at `users` uses **`ON DELETE CASCADE`**: deleting an account deletes its sessions, devices, waiting messages, mutes, bans and blocks in the same step. What others have already received stays on their devices.

## Coming from version 1

Version 1 kept readable-to-the-server messages in `messages` and `dms`. Version 2 doesn't show or use them, and leaves them in the file, encrypted at rest as before. When nobody needs them: stop the server, make a backup, and run `sqlite3 nexus.db "DELETE FROM messages; DELETE FROM dms; VACUUM;"`.

## What is readable on disk

| Readable without the passphrase and key file | Encrypted or hashed |
|---|---|
| Ids, ranks, timestamps, channel names, which channels an account id follows, and which device ids share a conversation | Usernames, messages, names of private conversations, channel descriptions, passkeys, session tokens, invite codes |

See [How your data is protected](../README.md#how-your-data-is-protected) and [end-to-end encryption](end-to-end-encryption.md).
