//! One operation end to end: build and sign the request (the core checks role, mechanism and
//! length first), submit it, wait until the deadline, verify the response and open the result.
//! [`run`] does all four; the pieces are public so a client that carries requests another way
//! can reuse them.

use relay_core::error::ckr;
use relay_core::request::{RequestContext, SignedRequest, UnsignedRequest};
use relay_core::seal::ReplyKey;
use relay_core::{verify_response, Error, Manifest, ManifestKey, Mechanism, Op, Outcome};
use zeroize::Zeroizing;

use crate::relay::RelayClient;
use crate::Log;

/// What building a request and opening its response need: the client key, the time and the
/// log. [`RelayClient`] is one; the keychain extension's local route is another.
pub trait Context {
    fn key(&self) -> &dyn relay_core::signing::DeviceSigner;
    fn now(&self) -> u64;
    fn log(&self) -> &dyn Log;
}

impl Context for RelayClient {
    fn key(&self) -> &dyn relay_core::signing::DeviceSigner {
        RelayClient::key(self)
    }
    fn now(&self) -> u64 {
        RelayClient::now(self)
    }
    fn log(&self) -> &dyn Log {
        RelayClient::log(self)
    }
}

/// Why an operation produced no result. [`RunError::ckr`] gives its PKCS#11 return code
/// (Failure handling table).
#[derive(Debug)]
pub enum RunError {
    /// The core refused: building the request (role, mechanism, length), or the response.
    Rejected(Error),
    /// Signing failed, or the relay refused the request, was unreachable or answered oddly.
    Device,
    /// No answer before `expires_at`, or the relay expired the request.
    Canceled,
    /// A signed denial or a signed error from the approver.
    Refused(Outcome),
}

impl Clone for RunError {
    fn clone(&self) -> Self {
        match self {
            RunError::Rejected(e) => RunError::Rejected(e.clone()),
            RunError::Device => RunError::Device,
            RunError::Canceled => RunError::Canceled,
            RunError::Refused(Outcome::Denied(r)) => RunError::Refused(Outcome::Denied(*r)),
            RunError::Refused(Outcome::Error(r)) => RunError::Refused(Outcome::Error(*r)),
            // Never built: an approval is a result, not a refusal.
            RunError::Refused(Outcome::Approved(_)) => RunError::Device,
        }
    }
}

impl RunError {
    pub fn ckr(&self) -> u64 {
        match self {
            RunError::Rejected(e) => e.ckr().unwrap_or(ckr::DEVICE_ERROR),
            RunError::Device => ckr::DEVICE_ERROR,
            RunError::Canceled => ckr::FUNCTION_CANCELED,
            RunError::Refused(o) => o.ckr(),
        }
    }
}

/// A signed request and the one-time reply key that opens its result.
pub struct Pending {
    pub request: SignedRequest,
    /// `req_id` in hex, as the relay's paths and the log name it.
    pub id: String,
    pub deadline: u64,
    reply: ReplyKey,
}

/// Build and sign a request that expires `timeout_secs` from now.
#[allow(clippy::too_many_arguments)]
pub fn build(
    relay: &dyn Context,
    client_id: &str,
    key: &ManifestKey,
    op: Op,
    mechanism: Mechanism,
    input: Vec<u8>,
    ctx: RequestContext,
    timeout_secs: u64,
) -> Result<Pending, RunError> {
    let t = relay.now();
    let deadline = t + timeout_secs;
    let reply = ReplyKey::generate();
    let u = UnsignedRequest::new(
        client_id,
        key,
        op,
        mechanism,
        input,
        ctx,
        reply.public_bytes(),
        t,
        deadline,
    )
    .map_err(RunError::Rejected)?;
    let sig = relay_core::signing::sign_checked(relay.key(), &u.to_be_signed()).map_err(|e| {
        relay.log().error(&format!("signing the request: {e}"));
        RunError::Device
    })?;
    let request = u.with_signature(sig);
    let id = hex::encode(request.fields.req_id);
    relay.log().info(&format!(
        "request {id}: {} with {} on {}",
        op.as_str(),
        request.fields.mechanism.name(),
        key.label
    ));
    Ok(Pending {
        request,
        id,
        deadline,
        reply,
    })
}

/// Hand the request to the relay. Failure handling: a relay unreachable for a request fails
/// immediately.
pub fn submit(relay: &RelayClient, p: &Pending) -> Result<(), RunError> {
    let id = &p.id;
    match relay.post_cbor("/v1/requests", p.request.bytes()) {
        Ok(r) if r.status == 202 => Ok(()),
        Ok(r) => {
            relay.log().warn(&format!(
                "request {id} refused by the relay: HTTP {} {}",
                r.status,
                r.error_kind()
            ));
            Err(RunError::Device)
        }
        Err(e) => {
            relay
                .log()
                .warn(&format!("relay unreachable for request {id}: {e}"));
            Err(RunError::Device)
        }
    }
}

/// Long-poll the relay until a response arrives or the deadline passes; the response's bytes,
/// not yet verified.
pub fn wait(relay: &RelayClient, p: &Pending) -> Result<Vec<u8>, RunError> {
    let id = &p.id;
    loop {
        let t = relay.now();
        if t >= p.deadline {
            relay
                .log()
                .warn(&format!("request {id}: no answer before expires_at"));
            return Err(RunError::Canceled);
        }
        let wait = (p.deadline - t).min(25);
        let r = match relay.get(&format!("/v1/requests/{id}/result?wait={wait}")) {
            Ok(r) => r,
            Err(e) => {
                relay
                    .log()
                    .warn(&format!("request {id}: polling failed ({e}); retrying"));
                std::thread::sleep(std::time::Duration::from_secs(1));
                continue;
            }
        };
        match r.status {
            200 => return Ok(r.body),
            204 => continue,
            404 => {
                relay
                    .log()
                    .warn(&format!("request {id}: expired at the relay"));
                return Err(RunError::Canceled);
            }
            s => {
                relay
                    .log()
                    .warn(&format!("request {id}: HTTP {s} {}", r.error_kind()));
                return Err(RunError::Device);
            }
        }
    }
}

/// Verify a response with `verify_response` against `manifest` and open the result with the
/// reply key, which this consumes.
pub fn open(
    relay: &dyn Context,
    p: Pending,
    response: &[u8],
    manifest: &Manifest,
    skew_secs: u64,
) -> Result<Zeroizing<Vec<u8>>, RunError> {
    let id = &p.id;
    let log = relay.log();
    match verify_response(
        response,
        p.request.bytes(),
        manifest,
        relay.now(),
        skew_secs,
        p.reply,
    ) {
        Ok(Outcome::Approved(result)) => {
            log.info(&format!("request {id}: approved"));
            Ok(result)
        }
        Ok(o @ Outcome::Denied(reason)) => {
            log.warn(&format!(
                "request {id}: denied ({:?})",
                reason.map(|r| r.as_str())
            ));
            Err(RunError::Refused(o))
        }
        Ok(o @ Outcome::Error(reason)) => {
            log.warn(&format!(
                "request {id}: approver reported an error ({:?})",
                reason.map(|r| r.as_str())
            ));
            Err(RunError::Refused(o))
        }
        Err(e) => {
            if e.is_tampering() {
                log.error(&format!(
                    "request {id}: RESPONSE REJECTED, POSSIBLE TAMPERING: {e}"
                ));
            } else {
                log.warn(&format!("request {id}: response rejected: {e}"));
            }
            Err(RunError::Rejected(e))
        }
    }
}

/// [`build`], [`submit`], [`wait`] and [`open`] in turn.
#[allow(clippy::too_many_arguments)]
pub fn run(
    relay: &RelayClient,
    manifest: &Manifest,
    client_id: &str,
    key: &ManifestKey,
    op: Op,
    mechanism: Mechanism,
    input: Vec<u8>,
    ctx: RequestContext,
    timeout_secs: u64,
    skew_secs: u64,
) -> Result<Zeroizing<Vec<u8>>, RunError> {
    let p = build(
        relay,
        client_id,
        key,
        op,
        mechanism,
        input,
        ctx,
        timeout_secs,
    )?;
    submit(relay, &p)?;
    let response = wait(relay, &p)?;
    open(relay, p, &response, manifest, skew_secs)
}
