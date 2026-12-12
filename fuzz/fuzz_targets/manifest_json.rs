//! Manifest JSON parsing and validation (run after the signature check in production),
//! including `keys[].certificates` and `keys[].accepts_digest`, and the draft round trip.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(m) = relay_core::Manifest::from_json_unverified(data) {
        let _ = m.tokens();
        let json = relay_core::ManifestDraft::from_json(data)
            .and_then(|d| d.to_json())
            .expect("a valid manifest survives the draft round trip");
        let again = relay_core::Manifest::from_json_unverified(&json).expect("round trip parses");
        for (a, b) in m.keys.iter().zip(&again.keys) {
            assert_eq!(a.certificates, b.certificates);
            assert_eq!(a.accepts_digest, b.accepts_digest);
        }
    }
});
