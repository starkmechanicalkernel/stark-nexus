# End-to-end encryption in Stark NEXUS

> **Status: early.** In the server and the terminal app since version 2.0.0, and tested automatically. It has not been checked by an outside security company yet.

## In one sentence

With end-to-end encryption, a message is locked on your device and can only be unlocked on the devices of the people you sent it to. The server in the middle only ever carries a sealed envelope it cannot open.

## Before and after

```mermaid
flowchart LR
    subgraph "Version 1"
        A1["Ada's device"] -- "encrypted in transit" --> S1[("NEXUS server<br/>decrypts, stores encrypted,<br/>can read with the passphrase")]
        S1 -- "encrypted in transit" --> B1["Bob's device"]
    end
    subgraph "Version 2"
        A2["Ada's device<br/>🔒 locks the message"] -- "sealed envelope" --> S2[("NEXUS server<br/>stores and forwards<br/>cannot read it")]
        S2 -- "sealed envelope" --> B2["Bob's device<br/>🔓 unlocks it"]
    end
```

**Who can read a message?**

| | Version 1 | Version 2 |
|---|---|---|
| The people in the conversation | Yes | Yes |
| The person who runs the server | Yes, with the passphrase | **No** |
| Someone who steals the server's disk | No (encrypted at rest) | No |
| Someone listening on the network | No | No |

## The keys

Every device you use (a laptop and a home computer, for example) gets its own set of keys, created **on the device**. The private keys never leave it. The server only receives the matching **public** keys, which are safe to share. They let others lock messages for you, but not unlock them.

```mermaid
flowchart TB
    P["Your passkey (NX-…)<br/>signs you in"] -.->|"does NOT decrypt messages"| X(( ))
    D1["Laptop keys 🔑<br/>(stay on the laptop)"] -->|"public part only"| S[("NEXUS server<br/>public key directory")]
    D2["Home computer keys 🔑<br/>(stay there)"] -->|"public part only"| S
    style X fill:none,stroke:none
```

Signing in and reading messages are kept apart on purpose. If someone learns your passkey, they can sign in, but they **cannot read your messages**. For that they also need your recovery key. If they start over with a new key, everyone in your chats gets a clear warning.

## A message, step by step

Private conversations and channels work the same way: each is an encrypted **group** of devices.

```mermaid
sequenceDiagram
    autonumber
    participant A as Ada's device
    participant S as NEXUS server
    participant B as Bob's device
    A->>S: I want to talk to Bob
    S-->>A: The public keys of Bob's devices
    Note over A: Checks that they are signed with Bob's account key,<br/>and that it is the same key as before
    A->>S: Sealed invitation for Bob's devices
    S->>B: Sealed invitation
    Note over B: Checks everyone in the conversation
    A->>S: Sealed message 🔒
    Note over S: Sees: which device, which conversation, a time, a size<br/>Cannot see: the text
    S->>B: Sealed message
    B->>B: Unlocks it 🔓
```

- **Every message gets its own key,** and used keys are thrown away. Someone who recorded the traffic can't open it later, even with a stolen device's keys (*forward secrecy*). The messages your own device keeps are in a sealed file on it.
- **The keys renew themselves** after 100 messages from a device, or a week. If keys were ever copied, the copy stops working (*post-compromise security*).
- **People who leave or are removed** can't read new messages, because the others get new keys.
- **New members** can read what is written after they come in, not what was written before.

## New devices, lost devices and the recovery key

- **Adding a device:** sign in with your passkey and type your recovery key. A device that is online in each conversation lets the new one in, and everyone sees that. It can read what is written from then on, not older messages.
- **Losing a device:** type `/devices` and `/forget ID` on another one. The conversations get new keys, so the lost device can't read on.
- **Losing everything:** you can start over with a new key. The others get a clear warning and have to accept it before they can write to you.

## Checking who you're talking to

- `/verify @name` shows a **safety number**. Compare it in person or on a call. If it matches, nobody is secretly in the middle.
- If someone's key changes, the conversation stops until you accept the new key.

## What the server stores

| Table | What it holds | Can the server read it? |
|---|---|---|
| `e2e_devices` | A random id per device, and when it was last used | Yes |
| `e2e_packages` | **Public** keys, used to let a device in | They are public on purpose |
| `e2e_groups`, `e2e_members` | Which devices are in which conversation | While it runs, yes. On the disk the names are encrypted |
| `e2e_queue` | Sealed messages until every device has them, at most 30 days | **No** |
| `e2e_backups` | Your account key, sealed with your recovery key | **No** |

There is no message history on the server. Each device keeps its own.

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

Moderators can't read messages. Kicking, muting and banning work as before. When someone is banned, the others get new keys without them.

## What it does not protect against

- **A device that is unlocked and in someone else's hands.** Remove it remotely as soon as you can.
- **Malware on your device.** No messaging app can protect against that.
- **Metadata.** Who talks to whom, and when, is reduced but not hidden.
- **The web app.** It is switched off, because a browser runs whatever code the server sends it. Use the terminal app.
- **A dishonest server** can delay or lose messages. It can also let a new account into an open channel, but everyone in the channel sees that.

## Built on proven cryptography

Stark NEXUS doesn't invent its own encryption. It uses **MLS** (RFC 9420, the internet standard for encrypted groups) through the open-source library OpenMLS, with **X25519 together with ML-KEM-768**, so that a future quantum computer can't open messages recorded today. Messages are sealed with ChaCha20-Poly1305 and signed with Ed25519.

Found a security problem? Please tell us privately through [starkmk.com/contact](https://starkmk.com/contact/) rather than publicly, so we can fix it before others misuse it.
