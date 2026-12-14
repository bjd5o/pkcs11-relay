//! The approver app's side of the keychain extension's local route (docs/cryptotokenkit.md,
//! "The local route"): requests the extension left in the shared store
//! (`relay_core::store`) are checked by [`Engine::check_request`] exactly as relayed ones, and
//! every answer is a signed response written back for the extension to verify.
//!
//! Only requests whose extension is still waiting are listed, and [`approve`] asks again
//! inside the engine, just before the card is used, so a request left behind by a killed or
//! replaced extension never runs.
//!
//! Each approval or denial is also queued for the relay's log ([`AuditQueue`]), after the
//! answer is written. Rejections aren't: they stay in the app's local history, as on the relay
//! route, where the relay logs its own refusals.

use relay_core::store::{self, read_capped, Backend, ItemKind, ItemName, Waiters, MAX_ITEM_LEN};

use crate::audit_queue::AuditQueue;
use crate::{Approval, ApproverError, CardTransport, Engine, PendingRequest, Rejection};

type Result<T> = std::result::Result<T, ApproverError>;

/// A request waiting in the store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Waiting {
    pub req_id: [u8; 16],
    /// The signed request envelope, unchecked: give it to [`Engine::check_request`].
    pub request: Vec<u8>,
}

/// The requests to show at `now`: unanswered, with a live extension behind them, oldest
/// listing order first (by `req_id`, which is random). Items that can't be read are skipped and
/// left for [`relay_core::store::sweep`], which this runs first.
pub fn pending(store: &dyn Backend, waiters: &Waiters, now: u64) -> Result<Vec<Waiting>> {
    store::sweep(store, waiters, now)?;
    let mut out = Vec::new();
    for (req_id, kinds) in store::records(store)? {
        if !kinds.contains(&ItemKind::Request) || kinds.contains(&ItemKind::Response) {
            continue;
        }
        if !waiters.alive(req_id, now) {
            continue;
        }
        if let Ok(Some(request)) = read_capped(
            store,
            &ItemName::new(req_id, ItemKind::Request),
            MAX_ITEM_LEN,
        ) {
            out.push(Waiting { req_id, request });
        }
    }
    Ok(out)
}

/// Whether the extension that made `req_id` is still waiting for it at `now`: its request is
/// still there and its liveness time is fresh.
pub fn still_waiting(store: &dyn Backend, waiters: &Waiters, req_id: [u8; 16], now: u64) -> bool {
    let present = store
        .read(&ItemName::new(req_id, ItemKind::Request).to_string())
        .is_ok_and(|r| r.is_some());
    present && waiters.alive(req_id, now)
}

/// Write a signed response for the extension. Only one answer per request: a second one is
/// refused.
pub fn answer(store: &dyn Backend, req_id: [u8; 16], response: &[u8]) -> Result<()> {
    let name = ItemName::new(req_id, ItemKind::Response).to_string();
    if store.create(&name, response)? {
        Ok(())
    } else {
        Err(ApproverError::Invalid(
            "this keychain request was answered already".into(),
        ))
    }
}

/// Queue an answered pair for the relay's log.
fn queue(audit: &AuditQueue, p: &PendingRequest, response: &[u8], now: u64) -> Result<()> {
    audit
        .push(p.request.bytes(), response, now)
        .map_err(|e| ApproverError::AuditNotQueued(e.to_string()))
}

/// Approve a local request: [`Engine::approve_while`], asking the store whether the extension
/// is still waiting (with the time from `clock` at each ask), then the response written back
/// and queued for the relay's log. [`ApproverError::Abandoned`] when it stopped waiting: then
/// nothing ran and nothing is written. [`ApproverError::AuditNotQueued`] when only the queuing
/// failed.
#[allow(clippy::too_many_arguments)]
pub fn approve(
    engine: &Engine,
    store: &dyn Backend,
    waiters: &Waiters,
    audit: &AuditQueue,
    p: &PendingRequest,
    card: &mut dyn CardTransport,
    pin: &[u8],
    clock: &dyn Fn() -> u64,
) -> Result<Approval> {
    let id = p.req_id();
    let waiting = || still_waiting(store, waiters, id, clock());
    let a = engine.approve_while(p, card, pin, clock(), &waiting)?;
    answer(store, id, &a.response)?;
    queue(audit, p, &a.response, clock())?;
    Ok(a)
}

/// Deny a local request: the signed denial is written back and queued for the relay's log.
pub fn deny(
    engine: &Engine,
    store: &dyn Backend,
    audit: &AuditQueue,
    p: &PendingRequest,
    now: u64,
) -> Result<()> {
    let response = engine.deny(p, now)?;
    answer(store, p.req_id(), &response)?;
    queue(audit, p, &response, now)
}

/// Answer a local request that failed its checks with the signed denial, as the relay route
/// does, so the extension stops waiting.
pub fn reject(engine: &Engine, store: &dyn Backend, r: &Rejection, now: u64) -> Result<()> {
    let response = engine.sign_rejection(r, now)?;
    answer(store, r.req_id, &response)
}
