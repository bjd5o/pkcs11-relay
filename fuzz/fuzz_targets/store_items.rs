//! The keychain extension's shared store read back as untrusted input
//! (`relay_core::store`): arbitrary item names and values, then the parsing, listing and
//! cleanup both sides run. Names that parse must print back unchanged.
#![no_main]
use libfuzzer_sys::fuzz_target;
use std::sync::Arc;

use relay_core::store::{self, Backend, ItemName, MemoryBackend, MemoryLiveness, Waiters};

fuzz_target!(|data: &[u8]| {
    if data.len() < 8 {
        return;
    }
    let now = u64::from_be_bytes(data[..8].try_into().unwrap());
    let b = MemoryBackend::new();
    let state = Arc::new(MemoryLiveness::new());
    let waiters = Waiters::new(state, &[7; 32]);
    // Items: a one-byte name length, the name, a two-byte value length, the value.
    let mut rest = &data[8..];
    while let Some((&n, r)) = rest.split_first() {
        if r.len() < n as usize + 2 {
            break;
        }
        let (name, r) = r.split_at(n as usize);
        let len = u16::from_be_bytes([r[0], r[1]]) as usize;
        let r = &r[2..];
        let (value, r) = r.split_at(len.min(r.len()));
        let name = String::from_utf8_lossy(name).into_owned();
        if let Some(p) = ItemName::parse(&name) {
            assert_eq!(p.to_string(), name);
        }
        let _ = b.write(&name, value);
        rest = r;
    }
    if let Ok(recs) = store::records(&b) {
        for id in recs.keys() {
            // Some marked, some not: cleanup keeps or drops their responses.
            if id[0] & 1 == 1 {
                let _ = waiters.mark(*id, now.wrapping_sub(u64::from(id[1])));
            }
            let _ = waiters.alive(*id, now);
        }
    }
    let _ = store::sweep(&b, &waiters, now);
});
