//! Calls into the Secure Enclave shim (`swift/RelayEnclave.swift`, linked by `build.rs` on
//! Apple targets). The `unsafe` stays here, in the C ABI module; everything else uses the safe
//! functions below. The shim keeps no state between calls and never calls back into Rust.

use std::os::raw::c_int;

/// The key kinds the shim knows (its `kind` argument).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// CryptoKit `SecureEnclave.P256`.
    P256 = 0,
    /// CryptoKit `SecureEnclave.MLDSA87`.
    MlDsa87 = 1,
    /// A `SecKey` P-384 Enclave key (unsupported by Apple; prototypes P13 and P14).
    P384 = 2,
}

extern "C" {
    fn relay_se_available() -> c_int;
    fn relay_se_create(kind: c_int, out: *mut u8, cap: usize, out_len: *mut usize) -> c_int;
    fn relay_se_public_key(
        kind: c_int,
        blob: *const u8,
        blob_len: usize,
        out: *mut u8,
        cap: usize,
        out_len: *mut usize,
    ) -> c_int;
    fn relay_se_sign(
        kind: c_int,
        blob: *const u8,
        blob_len: usize,
        msg: *const u8,
        msg_len: usize,
        out: *mut u8,
        cap: usize,
        out_len: *mut usize,
    ) -> c_int;
}

/// Room for any result: an ML-DSA-87 signature (4 627 bytes), public key (2 592) or wrapped
/// blob (about 3 KB).
const CAP: usize = 16 * 1024;

/// Run one shim call with a fresh output buffer; `Err` carries the shim's message.
fn call(f: impl FnOnce(*mut u8, usize, *mut usize) -> c_int) -> Result<Vec<u8>, String> {
    let mut out = vec![0u8; CAP];
    let mut len = 0usize;
    let status = f(out.as_mut_ptr(), out.len(), &mut len);
    // The shim never reports more than `cap`; clamp anyway rather than trust it.
    out.truncate(len.min(CAP));
    match status {
        0 => Ok(out),
        _ => Err(String::from_utf8_lossy(&out).into_owned()),
    }
}

/// Whether this device has a Secure Enclave.
pub fn available() -> bool {
    // SAFETY: takes no arguments and only reads CryptoKit's availability flag.
    unsafe { relay_se_available() == 1 }
}

/// Make a new Enclave key; returns its wrapped blob.
pub fn create(kind: Kind) -> Result<Vec<u8>, String> {
    // SAFETY: `out` is valid for writes of `cap` bytes and `out_len` for one usize, for the
    // duration of the call (both come from `call`); the shim writes at most `cap` bytes.
    call(|out, cap, out_len| unsafe { relay_se_create(kind as c_int, out, cap, out_len) })
}

/// The public key of a wrapped blob's key. Loading the blob is also the check that this
/// device's Enclave accepts it.
pub fn public_key(kind: Kind, blob: &[u8]) -> Result<Vec<u8>, String> {
    // SAFETY: `blob` is valid for reads of `blob.len()` bytes; `out`/`out_len` as in `create`.
    call(|out, cap, out_len| unsafe {
        relay_se_public_key(kind as c_int, blob.as_ptr(), blob.len(), out, cap, out_len)
    })
}

/// Sign `msg` with a wrapped blob's key.
pub fn sign(kind: Kind, blob: &[u8], msg: &[u8]) -> Result<Vec<u8>, String> {
    // SAFETY: `blob` and `msg` are valid for reads of their lengths; `out`/`out_len` as in
    // `create`. The shim copies its inputs before returning.
    call(|out, cap, out_len| unsafe {
        relay_se_sign(
            kind as c_int,
            blob.as_ptr(),
            blob.len(),
            msg.as_ptr(),
            msg.len(),
            out,
            cap,
            out_len,
        )
    })
}
