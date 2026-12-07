//! Prototype 0(d): Secure Enclave dual keys (P-256 + ML-DSA-87) through a Swift CryptoKit shim,
//! from inside whatever process loads this library.
//!
//! The dylib exports `C_GetFunctionList`, so PKCS#11 hosts (`pkcs11-tool`, `ssh-keygen -D`) load
//! it and call into it. That call runs the probe and then fails with `CKR_GENERAL_ERROR`, so the
//! host stops. The probe:
//!
//! 1. creates the two Enclave keys if `$PQC_PROBE_DIR` (default `~/Library/Caches/pqc-se-probe`)
//!    has no blobs yet, and writes the blobs there (0600);
//! 2. loads both blobs, signs one message with each, and verifies both signatures in Rust
//!    (`p256`, `ml-dsa` pure with an empty context), as `sign_checked` would in the provider;
//! 3. appends one line to `probe.log` there: host executable, whether the keys were made or
//!    reused, and the outcome.

use std::io::Write;
use std::path::PathBuf;

const KIND_P256: i32 = 0;
const KIND_MLDSA87: i32 = 1;

unsafe extern "C" {
    fn pqc_se_available() -> i32;
    fn pqc_se_create(kind: i32, out: *mut u8, cap: usize, out_len: *mut usize) -> i32;
    fn pqc_se_public_key(
        kind: i32,
        blob: *const u8,
        blob_len: usize,
        out: *mut u8,
        cap: usize,
        out_len: *mut usize,
    ) -> i32;
    fn pqc_se_sign(
        kind: i32,
        blob: *const u8,
        blob_len: usize,
        msg: *const u8,
        msg_len: usize,
        out: *mut u8,
        cap: usize,
        out_len: *mut usize,
    ) -> i32;
}

const CAP: usize = 16 * 1024;

/// Turn a shim call's (status, buffer) into a Result.
fn finish(rc: i32, mut buf: Vec<u8>, len: usize) -> Result<Vec<u8>, String> {
    buf.truncate(len);
    if rc == 0 {
        Ok(buf)
    } else {
        Err(String::from_utf8_lossy(&buf).into_owned())
    }
}

pub fn available() -> bool {
    // SAFETY: no arguments; the shim only reads SecureEnclave.isAvailable.
    unsafe { pqc_se_available() == 1 }
}

pub fn create(kind: i32) -> Result<Vec<u8>, String> {
    let mut buf = vec![0u8; CAP];
    let mut len = 0usize;
    // SAFETY: buf is CAP bytes long and len is a valid out-pointer; the shim writes at most CAP.
    let rc = unsafe { pqc_se_create(kind, buf.as_mut_ptr(), CAP, &mut len) };
    finish(rc, buf, len)
}

pub fn public_key(kind: i32, blob: &[u8]) -> Result<Vec<u8>, String> {
    let mut buf = vec![0u8; CAP];
    let mut len = 0usize;
    // SAFETY: blob is a valid slice for its length; buf/len as in `create`.
    let rc = unsafe {
        pqc_se_public_key(
            kind,
            blob.as_ptr(),
            blob.len(),
            buf.as_mut_ptr(),
            CAP,
            &mut len,
        )
    };
    finish(rc, buf, len)
}

pub fn sign(kind: i32, blob: &[u8], msg: &[u8]) -> Result<Vec<u8>, String> {
    let mut buf = vec![0u8; CAP];
    let mut len = 0usize;
    // SAFETY: blob and msg are valid slices for their lengths; buf/len as in `create`.
    let rc = unsafe {
        pqc_se_sign(
            kind,
            blob.as_ptr(),
            blob.len(),
            msg.as_ptr(),
            msg.len(),
            buf.as_mut_ptr(),
            CAP,
            &mut len,
        )
    };
    finish(rc, buf, len)
}

pub fn verify_p256(pubkey: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), String> {
    use p256::ecdsa::signature::Verifier;
    let vk = p256::ecdsa::VerifyingKey::from_sec1_bytes(pubkey).map_err(|e| e.to_string())?;
    let sig = p256::ecdsa::Signature::from_slice(sig).map_err(|e| e.to_string())?;
    vk.verify(msg, &sig).map_err(|e| e.to_string())
}

pub fn verify_mldsa87(pubkey: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), String> {
    use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa87, Signature, VerifyingKey};
    let enc_vk = EncodedVerifyingKey::<MlDsa87>::try_from(pubkey)
        .map_err(|_| format!("ML-DSA-87 public key is {} bytes, want 2592", pubkey.len()))?;
    let enc_sig = EncodedSignature::<MlDsa87>::try_from(sig)
        .map_err(|_| format!("ML-DSA-87 signature is {} bytes, want 4627", sig.len()))?;
    let vk = VerifyingKey::<MlDsa87>::decode(&enc_vk);
    let sig = Signature::<MlDsa87>::decode(&enc_sig).ok_or("malformed ML-DSA-87 signature")?;
    if vk.verify_with_context(msg, &[], &sig) {
        Ok(())
    } else {
        Err("ML-DSA-87 signature does not verify (pure, empty context)".into())
    }
}

pub fn probe_dir() -> PathBuf {
    if let Some(d) = std::env::var_os("PQC_PROBE_DIR") {
        return d.into();
    }
    let home = std::env::var_os("HOME").unwrap_or_else(|| "/tmp".into());
    PathBuf::from(home).join("Library/Caches/pqc-se-probe")
}

fn write_private(path: &PathBuf, data: &[u8]) -> Result<(), String> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .and_then(|mut f| f.write_all(data))
        .map_err(|e| format!("writing {}: {e}", path.display()))
}

/// Run the probe and return a one-line report.
pub fn run_probe() -> String {
    let host = std::env::current_exe()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| "?".into());
    let pid = std::process::id();
    let outcome = (|| -> Result<String, String> {
        if !available() {
            return Err("SecureEnclave.isAvailable is false".into());
        }
        let dir = probe_dir();
        std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let mut made = Vec::new();
        let mut blobs = Vec::new();
        for (kind, name) in [(KIND_P256, "p256.blob"), (KIND_MLDSA87, "mldsa87.blob")] {
            let path = dir.join(name);
            let blob = match std::fs::read(&path) {
                Ok(b) => b,
                Err(_) => {
                    let b = create(kind).map_err(|e| format!("create {name}: {e}"))?;
                    write_private(&path, &b)?;
                    made.push(name);
                    b
                }
            };
            blobs.push(blob);
        }
        let msg = format!("pqc-se-probe pid {pid} host {host}");
        let msg = msg.as_bytes();
        let p_pub =
            public_key(KIND_P256, &blobs[0]).map_err(|e| format!("p256 public key: {e}"))?;
        let m_pub =
            public_key(KIND_MLDSA87, &blobs[1]).map_err(|e| format!("mldsa87 public key: {e}"))?;
        let t0 = std::time::Instant::now();
        let p_sig = sign(KIND_P256, &blobs[0], msg).map_err(|e| format!("p256 sign: {e}"))?;
        let t1 = std::time::Instant::now();
        let m_sig = sign(KIND_MLDSA87, &blobs[1], msg).map_err(|e| format!("mldsa87 sign: {e}"))?;
        let t2 = std::time::Instant::now();
        verify_p256(&p_pub, msg, &p_sig).map_err(|e| format!("p256 verify: {e}"))?;
        verify_mldsa87(&m_pub, msg, &m_sig)?;
        Ok(format!(
            "ok: keys {}; blobs {}+{} B; pub {}+{} B; sig {}+{} B; sign {} ms + {} ms; both verify in Rust",
            if made.is_empty() { "reused".to_string() } else { format!("made {}", made.join(",")) },
            blobs[0].len(),
            blobs[1].len(),
            p_pub.len(),
            m_pub.len(),
            p_sig.len(),
            m_sig.len(),
            (t1 - t0).as_millis(),
            (t2 - t1).as_millis(),
        ))
    })();
    let line = match outcome {
        Ok(s) => format!("host={host} pid={pid} {s}"),
        Err(e) => format!("host={host} pid={pid} FAILED: {e}"),
    };
    let dir = probe_dir();
    let _ = std::fs::create_dir_all(&dir);
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join("probe.log"))
    {
        let _ = writeln!(f, "{line}");
    }
    line
}

/// PKCS#11 entry point. Runs the probe, then fails so the host stops.
#[unsafe(no_mangle)]
pub extern "C" fn C_GetFunctionList(_pp: *mut *mut std::ffi::c_void) -> std::ffi::c_ulong {
    let _ = std::panic::catch_unwind(|| {
        let line = run_probe();
        eprintln!("pqc-se-probe: {line}");
    });
    5 // CKR_GENERAL_ERROR
}
