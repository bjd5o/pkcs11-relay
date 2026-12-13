//! The client side of the protocol, without a C ABI: blocking relay calls, discovery (the
//! verified manifest and the relay's key list, cached on disk) and the request flow (build and
//! sign a request, submit it, wait, verify the response and open the sealed result).
//!
//! Used by the PKCS#11 provider and, later, the keychain extension (spec: Crates). Every
//! security check is a `relay_core` function; this crate only moves bytes and calls them.
//!
//! Rules it keeps for the provider (spec: PKCS#11 provider):
//! - no threads, no async runtime, and nothing happens before a call is made;
//! - the client identity signs through [`relay_core::signing::DeviceSigner`], so a Secure
//!   Enclave key works as well as a software one;
//! - the caller passes in time ([`Clock`]) and logging ([`Log`]): nothing here reads the system
//!   clock or writes a log of its own.
#![forbid(unsafe_code)]

pub mod discovery;
pub mod keychain;
pub mod local;
pub mod operation;
pub mod relay;
pub mod token;

/// Seconds since the Unix epoch, from the caller.
pub trait Clock: Send + Sync {
    fn now(&self) -> u64;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Error,
    Warn,
    Info,
    Debug,
}

/// Where this crate's log lines go. Callers never receive PINs, keys or operation results
/// here: only requests, their outcomes and failures.
pub trait Log: Send + Sync {
    fn log(&self, level: Level, msg: &str);
}

impl dyn Log + '_ {
    pub fn error(&self, msg: &str) {
        self.log(Level::Error, msg)
    }
    pub fn warn(&self, msg: &str) {
        self.log(Level::Warn, msg)
    }
    pub fn info(&self, msg: &str) {
        self.log(Level::Info, msg)
    }
    pub fn debug(&self, msg: &str) {
        self.log(Level::Debug, msg)
    }
}
