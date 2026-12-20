# End-to-end encryption in Stark NEXUS

> **Status: planned.** This page explains how end-to-end encryption will work in Stark NEXUS. It describes the design, not the implementation. Today's release encrypts messages in transit and on the server's disk; see [How your data is protected](../README.md#how-your-data-is-protected).

## In one sentence

With end-to-end encryption, a message is locked on your device and can only be unlocked on the devices of the people you sent it to. The server in the middle only ever carries a sealed envelope it cannot open.

## Today and with end-to-end encryption

```mermaid
flowchart LR
    subgraph Today
        A1["Ada's device"] -- "encrypted in transit" --> S1[("NEXUS server<br/>decrypts, stores encrypted,<br/>can read with the passphrase")]
        S1 -- "encrypted in transit" --> B1["Bob's device"]
    end
    subgraph "With end-to-end encryption"
        A2["Ada's device<br/>🔒 locks the message"] -- "sealed envelope" --> S2[("NEXUS server<br/>stores and forwards<br/>cannot read it")]
        S2 -- "sealed envelope" --> B2["Bob's device<br/>🔓 unlocks it"]
    end
```

**Who can read a message?**

| | Today | With end-to-end encryption |
|---|---|---|
| The people in the conversation | Yes | Yes |
| The person who runs the server | Yes, with the passphrase | **No** |
| Someone who steals the server's disk | No (encrypted at rest) | No |
| Someone listening on the network | No | No |

## The keys

Every device you use (laptop, phone, browser) gets its own set of keys, created **on the device**. The private keys never leave it. The server only receives the matching **public** keys, which are safe to share. They let others lock messages for you, but not unlock them.

```mermaid
flowchart TB
    P["Your passkey (NX-…)<br/>signs you in"] -.->|"does NOT decrypt messages"| X(( ))
    D1["Laptop keys 🔑<br/>(stay on the laptop)"] -->|"public part only"| S[("NEXUS server<br/>public key directory")]
    D2["Phone keys 🔑<br/>(stay on the phone)"] -->|"public part only"| S
    style X fill:none,stroke:none
```

Signing in and reading messages are kept apart on purpose. If someone learns your passkey, they can sign in, but they **cannot read your old messages**, and everyone in your chats sees a new, unverified device appear.

## A direct message, step by step

```mermaid
sequenceDiagram
    autonumber
    participant A as Ada's device
    participant S as NEXUS server
    participant B as Bob's devices
    A->>S: Ask for Bob's public keys
    S-->>A: Bob's public keys (signed by Bob)
    Note over A: Checks Bob's signatures<br/>Sets up a private session with each of Bob's devices
    A->>A: Locks the message once per device 🔒
    A->>S: Sealed envelope
    Note over S: Sees: from Ada, to Bob, a time, a size<br/>Cannot see: the text
    S->>B: Sealed envelope
    B->>B: Unlocks it 🔓
```

Every message gets **its own key**, and used keys are thrown away. Even if a device were compromised later, earlier messages stay unreadable (*forward secrecy*). After a compromise, the keys renew themselves as the conversation continues, so the attacker is locked out again (*post-compromise security*).

## Channels (group chats)

```mermaid
sequenceDiagram
    participant A as Ada (sender)
    participant S as NEXUS server
    participant M as Every member's devices
    A->>M: Shares a channel key, privately, with each member (via their direct sessions)
    A->>S: Channel message, locked once with the channel key 🔒
    S->>M: Same sealed message to everyone
    M->>M: Unlock 🔓
    Note over A,M: When someone leaves or is removed, a new channel key is made<br/>so they cannot read anything sent after that
```

- **People who leave or are removed** can't read new messages, because the channel key is replaced.
- **New members** can read messages from the moment they join, but not the history from before, unless someone chooses to share it with them.
- Channel keys are also replaced regularly (after a number of messages or days).

## New devices, lost devices and backups

- **Adding a device:** sign in with your passkey, then confirm the new device from one you already use, by scanning a QR code or comparing a few emoji. Your contacts then trust it automatically.
- **Losing a device:** remove it from any of your other devices. Its keys stop working, and your channels switch to new keys.
- **Backup (optional):** your message keys can be stored on the server **locked with a recovery key** that only you have. If you lose every device *and* the recovery key, old messages are gone for good. Nobody can recover them, not even the server's owner. That's the point.

## Checking who you're talking to

- Every contact has a **safety number**, also shown as a QR code. Compare it in person or on a call. If it matches, nobody is secretly in the middle.
- When a contact **adds a device or resets their keys**, the conversation shows a warning, so you can check again before sharing something sensitive.
- Admins can make a channel **verified devices only**.

## What the server stores (planned database)

End-to-end encryption adds a few tables to the server's database. Look at what is in them: only **public** keys and **sealed** data that the server cannot open. Private keys and the recovery key never appear anywhere on the server.

```mermaid
erDiagram
    USERS ||--o{ DEVICES : "has"
    DEVICES ||--o{ ONE_TIME_KEYS : "publishes"
    USERS ||--o| CROSS_SIGNING_KEYS : "signs devices with"
    DEVICES ||--o{ TO_DEVICE_QUEUE : "receives"
    USERS ||--o| KEY_BACKUPS : "may keep"
    CHANNELS ||--o{ MESSAGES : contains
    DEVICES ||--o{ MESSAGES : "sends"

    USERS {
        text user_id PK "existing table"
    }
    CHANNELS {
        text name PK "existing table"
        bool encrypted "NEW: once on, never off"
    }
    DEVICES {
        text device_id PK "random id"
        text user_id FK
        text identity_key "PUBLIC key (X25519)"
        text signing_key "PUBLIC key (Ed25519)"
        text signature "signed by the owner's keys"
        text display_name "e.g. Ada's laptop"
        int created "unix time"
        int last_seen "unix time"
    }
    ONE_TIME_KEYS {
        text key_id PK
        text device_id FK
        text public_key "PUBLIC key, used once then deleted"
        bool fallback "used only when the others run out"
    }
    CROSS_SIGNING_KEYS {
        text user_id PK,FK
        text master_key "PUBLIC key"
        text self_signing_key "PUBLIC key"
        text user_signing_key "PUBLIC key"
    }
    TO_DEVICE_QUEUE {
        int id PK
        text to_device FK
        text from_device "sender's device id"
        blob sealed "SEALED: only that device can open it"
        int created "deleted once delivered"
    }
    MESSAGES {
        int id PK "existing table"
        text channel FK
        text sender_device FK "NEW"
        text session_id "NEW: which channel key was used"
        blob sealed "NEW: SEALED message, padded size"
        int ts "unix time"
    }
    KEY_BACKUPS {
        text user_id PK,FK
        int version
        blob sealed "SEALED with the user's recovery key"
        int updated "unix time"
    }
```

The same diagram as an image: [end-to-end-encryption-database.png](images/end-to-end-encryption-database.png).

| Table | What it holds | Can the server read it? |
|---|---|---|
| `devices` | Each device's **public** keys, signed by its owner | They are public on purpose: others need them to lock messages for you |
| `one_time_keys` | A stock of **public** one-time keys per device | Public; each is used once to start a conversation, then deleted |
| `cross_signing_keys` | The **public** keys that prove "these devices are mine" | Public |
| `to_device_queue` | Sealed key handovers and direct messages waiting for a device | **No.** Sealed for that one device; deleted after delivery |
| `messages` (encrypted channels) | Sealed channel messages with the id of the channel key used | **No.** Only members with the channel key can open them |
| `key_backups` | Your sealed key backup | **No.** Sealed with a recovery key that only you have |

**Never stored on the server:** private keys, channel keys in readable form, the recovery key, or readable message text.

## What the server still sees

End-to-end encryption hides **what** you say, not the fact **that** you talk.

| The server can see | The server cannot see |
|---|---|
| Who is in which channel | Message text, edits, reactions |
| Who sent something to which conversation, and when | Files and file names |
| Roughly how big a message is | Your searches (search happens on your device) |
| Your devices' public keys and online status | Your private keys or recovery key |

Message sizes are rounded up to fixed steps, so the size reveals as little as possible.

## Moderation

Moderators can't read encrypted messages. When someone **reports** a message, the reporter's own device sends that one message, with proof of who wrote it, to the moderators. Kicking, muting and banning work as before.

## What it does not protect against

- **A device that is unlocked and in someone else's hands.** Remove it remotely as soon as you can.
- **Malware on your device.** No messaging app can protect against that.
- **Metadata.** Who talks to whom, and when, is reduced but not hidden.
- **The web app in a browser.** A browser runs the code the server sends it. A dishonest server could, in theory, send a changed web app. For sensitive chats, use the terminal app or the future phone apps. The web app will be published as a signed bundle that can be checked.

## Built on proven cryptography

Stark NEXUS will not invent its own encryption. It will use the same well-studied building blocks as leading private messengers:

- **X25519** and **Ed25519** keys.
- The **Double Ratchet** for direct messages.
- A **group ratchet** for channels, later **MLS** (the IETF standard for group encryption, RFC 9420) for very large channels.
- **AES-256** with authentication.

These come from an independently audited library. Before end-to-end encryption is called stable, it will get an **external security audit**.

Found a security problem? Please tell us privately through [starkmk.com/contact](https://starkmk.com/contact/) rather than publicly, so we can fix it before others misuse it.
