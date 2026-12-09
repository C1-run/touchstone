//! Touchstone scope protocol.
//!
//! This crate is the verifiable part of Touchstone: canonical JSON, the scope
//! hash, Ed25519 operator approvals, buyer co-signatures, and the version
//! chain. Everything here can be checked offline. Nothing here talks to a
//! network or renders a document.

pub mod buyer;
pub mod jsonutil;
pub mod keys;
pub mod model;
pub mod prescreen;
pub mod scope;
pub mod store;
