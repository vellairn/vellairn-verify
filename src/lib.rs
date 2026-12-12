//! vellairn-verify: standalone, zero-trust verification of Vellairn Systems
//! public artifacts.
//!
//! Created by Matthew Moser, Founder & Principal Systems Architect,
//! Vellairn Systems (<https://vellairn.com>).
//!
//! Every verifier in this crate is offline and deterministic. Nothing here
//! opens a network socket, and nothing here holds or needs a private key.
//! The auditor fetches artifacts with a tool they already trust (for example
//! `curl`), then hands the bytes to this crate.
//!
//! Modules:
//!
//! * [`manifest`]: `RELEASE_MANIFEST.json` (canonical SHA-512 asset digest
//!   plus an ML-DSA-87 signature).
//! * [`btlog`]: the append-only SHA-512 hash-chained Binary Transparency Log
//!   with one ML-DSA-87 checkpoint signature per entry, and split-witness
//!   consistency checking.
//! * [`sevsnp`]: AMD SEV-SNP attestation reports and the ARK, ASK, VCEK
//!   certificate chain.
//! * [`tdx`]: Intel TDX DCAP v4 quotes.
//! * [`ledger`] and [`pohi`]: hash-chained ML-DSA-87 decision ledgers with
//!   Four-Eyes co-signatures and FIDO2 Proof-of-Human-Intent receipts.
//! * [`selftest`]: the embedded positive and negative self-verification suite.
//! * [`testkit`]: ephemeral fixture generators used by the self-test and the
//!   test suite. Keys are generated in memory and discarded.

#![forbid(unsafe_code)]

pub mod btlog;
pub mod der;
pub mod ledger;
pub mod manifest;
pub mod mldsa;
pub mod pohi;
pub mod report;
pub mod selftest;
pub mod sevsnp;
pub mod tdx;
pub mod testkit;
pub mod util;

use std::fmt;

/// Failure classes. `Input` means the artifact could not be read or parsed;
/// `Verification` means it was parsed and a security check rejected it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    Input(String),
    Verification(String),
}

impl Error {
    pub fn input(msg: impl Into<String>) -> Self {
        Error::Input(msg.into())
    }

    pub fn verification(msg: impl Into<String>) -> Self {
        Error::Verification(msg.into())
    }

    pub fn message(&self) -> &str {
        match self {
            Error::Input(m) | Error::Verification(m) => m,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Input(m) => write!(f, "input error: {m}"),
            Error::Verification(m) => write!(f, "verification failed: {m}"),
        }
    }
}

impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;
