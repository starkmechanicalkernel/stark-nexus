# Stark NEXUS database

Stark NEXUS keeps everything in one **SQLite** file, `nexus.db`, in the server's data folder. There is no separate database server to run. Text that people write or that identifies them is **encrypted** before it is stored (columns ending in `_e`), and secrets are stored only as **hashes** (columns ending in `_h`).

## Diagram

```mermaid
erDiagram
    USERS ||--o{ SESSIONS : "signs in with"
    USERS ||--o{ MESSAGES : writes
    CHANNELS ||--o{ MESSAGES : contains
    USERS ||--o{ DMS : "sends (from_id)"
    USERS ||--o{ DMS : "receives (to_id)"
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
    MESSAGES {
        int id PK "auto-increment"
        text channel FK
        text user_id FK
        blob text_e "message, encrypted"
        int ts "unix time"
    }
    DMS {
        int id PK "auto-increment"
        text from_id FK
        text to_id FK
        blob text_e "message, encrypted"
        int ts "unix time"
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

The same diagram as an image: [database.png](images/database.png).

## Tables

| Table | What it holds | Notes |
|---|---|---|
| `users` | One row per account | The username is stored only encrypted (`name_e`). It is found by a keyed hash (`name_tag`), so the clear name never touches the disk. The passkey secret is stored only as an Argon2id hash |
| `sessions` | Signed-in sessions | Only a SHA-256 hash of each token is stored. Signing in elsewhere removes the account's other sessions |
| `invites` | One-time invite codes | Only a hash of the code is stored. `used_at` is set the moment it is used, so it works once |
| `channels` | Channels such as `#general` | The name is in the clear (it is needed for lookup); the description is encrypted |
| `messages` | Channel messages | Encrypted text, indexed by channel for fast history |
| `dms` | Direct messages | Encrypted text, indexed by sender and receiver |
| `sanctions` | Active mutes and bans | One per kind per user; expired mutes are removed automatically |
| `blocks` | Who blocked whom | Stops direct messages from reaching the person who blocked |
| `meta` | Server settings | The random salt for the encryption key, and an encrypted check value used to confirm the passphrase at start-up |

## Deleting

Every table that points at `users` uses **`ON DELETE CASCADE`**: deleting an account deletes its sessions, messages, direct messages, mutes, bans and blocks in the same step. Deleting a channel deletes its messages.

## What is readable on disk

| Readable without the passphrase and key file | Encrypted or hashed |
|---|---|
| Ids, ranks, timestamps, channel names, who wrote which message and when | Usernames, message text, direct messages, channel descriptions, passkeys, session tokens, invite codes |

See [How your data is protected](../README.md#how-your-data-is-protected) and the plan for [end-to-end encryption](end-to-end-encryption.md).
