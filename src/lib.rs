//! Shared CCTP cryptography, protocol state/parsing, and core data models for ESurfingDialer.
//!
//! Pure Rust library with zero GUI or OS-specific dependencies.
//! Consumed directly by `ESurfingDialer-Windows`, and accompanied by `spec/` JSON
//! specifications and golden test vectors shared with `ESurfingDialer-Android-HyperOS4`.

pub mod crypto;
pub mod models;
pub mod protocol;
