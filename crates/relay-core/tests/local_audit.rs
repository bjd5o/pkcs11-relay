//! `verify_local_audit`: the relay's checks of a pair an approver answered locally and posts
//! afterwards (wire-format §10, `POST /v1/audit/local`).

mod common;

use common::*;
use relay_core::response::{verify_local_audit, LOCAL_AUDIT_MAX_LATE_SECS};
use relay_core::{Error, Role};

fn check(fx: &Fx, req: &[u8], resp: &[u8], now: u64) -> Result<(), Error> {
    verify_local_audit(
        req,
        resp,
        CLIENT_ID,
        &fx.client.public_key(),
        &[fx.key(Role::Sign).fingerprint.clone()],
        Some(&fx.manifest),
        &fx.device.public_key(),
        now,
        SKEW,
    )
    .map(|_| ())
}

#[test]
fn a_valid_pair_is_accepted_late_but_not_too_late() {
    let fx = load();
    let (req, _, sig) = fx.sign_request(b"m");
    let resp = fx.approve(&req, &sig, &fx.attestation(), &fx.device);
    let exp = req.fields.expires_at;
    assert_eq!(check(&fx, req.bytes(), &resp, NOW), Ok(()));
    // Queued while the relay was unreachable: past expires_at, within 7 days.
    assert_eq!(
        check(&fx, req.bytes(), &resp, exp + LOCAL_AUDIT_MAX_LATE_SECS),
        Ok(())
    );
    assert_eq!(
        check(&fx, req.bytes(), &resp, exp + LOCAL_AUDIT_MAX_LATE_SECS + 1),
        Err(Error::RequestExpired)
    );
    // Not from the future.
    assert_eq!(
        check(&fx, req.bytes(), &resp, req.fields.created_at - SKEW - 1),
        Err(Error::RequestExpired)
    );
    // A denial is logged too.
    let denied = fx.deny(&req, None);
    assert_eq!(check(&fx, req.bytes(), &denied, NOW), Ok(()));
}

#[test]
fn the_request_must_be_the_clients_and_granted() {
    let fx = load();
    let (req, _, sig) = fx.sign_request(b"m");
    let resp = fx.approve(&req, &sig, &fx.attestation(), &fx.device);
    // Unsigned: the signature cut off or replaced.
    let mut forged = req.bytes().to_vec();
    let n = forged.len();
    forged[n - 2] ^= 1;
    assert!(check(&fx, &forged, &resp, NOW).is_err());
    // Another client's id.
    let other = verify_local_audit(
        req.bytes(),
        &resp,
        "someone-else",
        &fx.client.public_key(),
        &[fx.key(Role::Sign).fingerprint.clone()],
        Some(&fx.manifest),
        &fx.device.public_key(),
        NOW,
        SKEW,
    );
    assert_eq!(other.map(|_| ()), Err(Error::RequestSignatureInvalid));
    // A key the client wasn't granted.
    let ungranted = verify_local_audit(
        req.bytes(),
        &resp,
        CLIENT_ID,
        &fx.client.public_key(),
        &[],
        Some(&fx.manifest),
        &fx.device.public_key(),
        NOW,
        SKEW,
    );
    assert_eq!(ungranted.map(|_| ()), Err(Error::KeyNotApproved));
}

#[test]
fn the_response_must_be_the_posting_devices_and_for_this_request() {
    let fx = load();
    let (req, _, sig) = fx.sign_request(b"m");
    let resp = fx.approve(&req, &sig, &fx.attestation(), &fx.device);
    // Mismatched: a response to another request.
    let (other, _, sig2) = fx.sign_request(b"n");
    let resp2 = fx.approve(&other, &sig2, &fx.attestation(), &fx.device);
    assert!(matches!(
        check(&fx, req.bytes(), &resp2, NOW),
        Err(Error::ResponseNotBound(_))
    ));
    // Foreign device: signed by a device that isn't the one posting.
    let foreign = fx.approve(
        &req,
        &sig,
        &fx.attestation_with(&fx.attest, &fx.rogue_device, ISSUED_AT, VALID_UNTIL),
        &fx.rogue_device,
    );
    assert_eq!(
        check(&fx, req.bytes(), &foreign, NOW),
        Err(Error::ResponseSignerMismatch)
    );
    // Undecodable.
    assert!(check(&fx, req.bytes(), b"\xa0", NOW).is_err());
    assert_eq!(check(&fx, req.bytes(), &resp, NOW), Ok(()));
}
