//! End-to-end encryption for Stark NEXUS. Copyright 2026 Stark Mechanical Kernel (StarkMK). Apache License 2.0; see LICENSE and NOTICE.
//!
//! No home-made cryptography: messages and groups are MLS (RFC 9420) through OpenMLS. What this crate adds is who may be in a
//! conversation, how devices belong to people, and safe storage. The server only passes sealed messages on and is never trusted.

pub mod device;
pub mod identity;
pub mod store;

pub use device::{Commit, Conversation, Device, Event, KeyChanged, Line};
pub use identity::{safety_number, Cert, Trust};
