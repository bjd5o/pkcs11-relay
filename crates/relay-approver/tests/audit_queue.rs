//! The app's queue of local operations for the relay's log: what each relay answer does to an
//! entry, the 7-day limit, and a restart.

use std::cell::RefCell;
use std::path::PathBuf;

use relay_approver::audit_queue::{decode_entry, AuditQueue, AuditSink, Posted, KEEP_SECS};
use relay_core::manifest::{DraftKey, ManifestDraft};
use relay_core::request::{RequestContext, UnsignedRequest};
use relay_core::seal::ReplyKey;
use relay_core::signing::SoftwareKey;
use relay_core::{Manifest, Mechanism, Op, Role};

const NOW: u64 = 1_800_000_000;

fn temp_dir() -> PathBuf {
    let mut b = [0u8; 8];
    relay_core::signing::random_bytes(&mut b);
    std::env::temp_dir().join(format!("relay-audit-queue-{}", hex::encode(b)))
}

/// A signed request (the queue keys entries by its id).
fn request(msg: &[u8]) -> Vec<u8> {
    let key = SoftwareKey::generate_p256();
    let draft = ManifestDraft {
        version: 1,
        issued_at: NOW - 100,
        valid_until: NOW + 86_400,
        keys: vec![DraftKey::new(
            Role::Sign,
            "sign",
            vec![1],
            "yk",
            key.public_key(),
        )],
        ..Default::default()
    };
    let m = Manifest::from_json_unverified(&draft.to_json().unwrap()).unwrap();
    let client = SoftwareKey::generate_dual();
    let u = UnsignedRequest::new(
        "phone-keychain",
        &m.keys[0],
        Op::Sign,
        Mechanism::EcdsaSha256,
        msg.to_vec(),
        RequestContext {
            host: "phone".into(),
            purpose: "Keychain on phone".into(),
            consumer: "keychain".into(),
        },
        ReplyKey::generate().public_bytes(),
        NOW,
        NOW + 90,
    )
    .unwrap();
    let sig = client.sign(&u.to_be_signed());
    u.with_signature(sig).bytes().to_vec()
}

/// Answers from a script, recording what was posted.
struct Script {
    answers: RefCell<Vec<Posted>>,
    posted: RefCell<Vec<Vec<u8>>>,
}

impl Script {
    fn new(answers: Vec<Posted>) -> Self {
        Script {
            answers: RefCell::new(answers),
            posted: RefCell::new(Vec::new()),
        }
    }
}

impl AuditSink for Script {
    fn post_local_audit(&self, request: &[u8], _response: &[u8]) -> Posted {
        self.posted.borrow_mut().push(request.to_vec());
        self.answers.borrow_mut().remove(0)
    }
}

#[test]
fn entries_survive_a_restart_and_go_oldest_first() {
    let dir = temp_dir();
    let (a, b) = (request(b"a"), request(b"b"));
    {
        let q = AuditQueue::open(&dir).unwrap();
        q.push(&b, b"resp-b", NOW + 5).unwrap();
        q.push(&a, b"resp-a", NOW).unwrap();
    }
    // The app restarted: the same directory, a new queue.
    let q = AuditQueue::open(&dir).unwrap();
    assert_eq!(q.len().unwrap(), 2);
    let sink = Script::new(vec![Posted::Logged, Posted::Duplicate]);
    let r = q.flush(&sink, NOW + 10).unwrap();
    assert_eq!(*sink.posted.borrow(), vec![a, b], "oldest first");
    assert_eq!((r.logged, r.remaining), (2, 0));
    assert!(q.is_empty().unwrap());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn refused_entries_stay_and_an_unreachable_relay_stops_the_flush() {
    let dir = temp_dir();
    let q = AuditQueue::open(&dir).unwrap();
    let (a, b, c) = (request(b"a"), request(b"b"), request(b"c"));
    q.push(&a, b"r", NOW).unwrap();
    q.push(&b, b"r", NOW + 1).unwrap();
    q.push(&c, b"r", NOW + 2).unwrap();
    let sink = Script::new(vec![
        Posted::Refused("HTTP 403 KeyNotApproved".into()),
        Posted::Unavailable("connection refused".into()),
    ]);
    let r = q.flush(&sink, NOW + 10).unwrap();
    assert_eq!(
        sink.posted.borrow().len(),
        2,
        "stopped at the unreachable relay"
    );
    assert_eq!(r.refused.len(), 1);
    assert_eq!(r.unavailable.as_deref(), Some("connection refused"));
    assert_eq!((r.logged, r.remaining), (0, 3));
    // Next time it is logged.
    let sink = Script::new(vec![Posted::Logged, Posted::Logged, Posted::Logged]);
    let r = q.flush(&sink, NOW + 20).unwrap();
    assert_eq!((r.logged, r.remaining), (3, 0));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn entries_are_dropped_after_seven_days_with_a_reason() {
    let dir = temp_dir();
    let q = AuditQueue::open(&dir).unwrap();
    q.push(&request(b"old"), b"r", NOW).unwrap();
    std::fs::write(dir.join("0123.post"), b"not an entry").unwrap();
    std::fs::write(dir.join("other.txt"), b"left alone").unwrap();
    let sink = Script::new(vec![Posted::Refused("x".into())]);
    // Kept at exactly 7 days, dropped after.
    let r = q.flush(&sink, NOW + KEEP_SECS).unwrap();
    assert_eq!(r.remaining, 1);
    assert_eq!(r.dropped.len(), 1, "the unreadable one");
    assert_eq!(r.dropped[0].req_id, None);
    let sink = Script::new(vec![]);
    let r = q.flush(&sink, NOW + KEEP_SECS + 1).unwrap();
    assert!(sink.posted.borrow().is_empty());
    assert_eq!(r.dropped.len(), 1);
    assert!(r.dropped[0].req_id.is_some());
    assert!(q.is_empty().unwrap());
    assert!(dir.join("other.txt").exists());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn entries_hold_exactly_the_bytes_and_nothing_else_parses() {
    let dir = temp_dir();
    let q = AuditQueue::open(&dir).unwrap();
    let req = request(b"m");
    q.push(&req, b"sealed response", NOW).unwrap();
    let file = std::fs::read_dir(&dir)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let bytes = std::fs::read(&file).unwrap();
    assert_eq!(
        decode_entry(&bytes),
        Some((NOW, req.clone(), b"sealed response".to_vec()))
    );
    for n in 0..bytes.len() {
        assert_eq!(decode_entry(&bytes[..n]), None, "truncated at {n}");
    }
    let mut extra = bytes.clone();
    extra.push(0);
    assert_eq!(decode_entry(&extra), None);
    // Not a request: refused at push.
    assert!(q.push(b"\xa0", b"r", NOW).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}
