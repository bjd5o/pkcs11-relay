//! The keychain extension's local route (docs/cryptotokenkit.md, "The local route"): the
//! signed request goes into the shared store (`relay_core::store`) instead of to the relay,
//! this device's approver app answers it there, and the response is verified and opened
//! exactly as a relayed one ([`operation::open`]).
//!
//! While it waits, the call refreshes its liveness time ([`Waiters`]); the app runs nothing
//! for a request whose time has gone stale. Repeats of one operation within this process (same key,
//! mechanism and input, [`operation_key`]) are answered as the design says: a repeat while the
//! first is pending waits for it; a repeat within [`LocalConfig::signature_repeat_secs`] of an
//! approved signature gets the same signature; a repeat after a denial gets the denial until
//! the request would have expired; a decrypt or key exchange is asked again, since plaintexts
//! are never kept. A restarted process knows none of this and simply asks again.

use std::collections::HashMap;
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use relay_core::request::RequestContext;
use relay_core::signing::DeviceSigner;
use relay_core::store::{
    self, delete_record, operation_key, read_capped, Backend, ItemKind, ItemName, Waiters,
    MAX_ITEM_LEN,
};
use relay_core::{Manifest, ManifestKey, Mechanism, Op, Outcome};
use zeroize::Zeroizing;

use crate::operation::{self, Context, RunError};
use crate::{Clock, Log};

/// What one operation produced.
pub type RunResult = Result<Zeroizing<Vec<u8>>, RunError>;

#[derive(Debug, Clone)]
pub struct LocalConfig {
    /// This client's id: `<device-id>-keychain`.
    pub client_id: String,
    /// How long a request may wait for its answer.
    pub timeout_secs: u64,
    pub skew_secs: u64,
    /// How often the store is read for the response.
    pub poll: Duration,
    /// How often the liveness time is set again, in seconds. Well under
    /// `relay_core::store::STALE_AFTER_SECS`.
    pub refresh_secs: u64,
    /// How long an approved signature answers repeats.
    pub signature_repeat_secs: u64,
}

impl LocalConfig {
    pub fn new(client_id: &str, timeout_secs: u64) -> Self {
        LocalConfig {
            client_id: client_id.into(),
            timeout_secs,
            skew_secs: 60,
            poll: Duration::from_millis(250),
            refresh_secs: 1,
            signature_repeat_secs: 10,
        }
    }
}

/// Told when a call has put a new request in the store: on iOS and iPadOS the extension posts
/// the notification that opens the approval screen.
pub trait Events: Send + Sync {
    fn request_created(&self, req_id: &str, key_label: &str);
}

/// One operation in this process, shared by the call that runs it and any repeats that wait.
struct Shared {
    done: Mutex<Option<RunResult>>,
    cv: Condvar,
}

enum Entry {
    /// Being asked for now.
    Pending(Arc<Shared>),
    /// Kept to answer repeats until `until`.
    Kept { result: RunResult, until: u64 },
}

pub struct LocalClient {
    store: Arc<dyn Backend>,
    waiters: Waiters,
    key: Arc<dyn DeviceSigner>,
    clock: Arc<dyn Clock>,
    log: Arc<dyn Log>,
    events: Option<Arc<dyn Events>>,
    cfg: LocalConfig,
    ops: Mutex<HashMap<[u8; 32], Entry>>,
}

impl Context for LocalClient {
    fn key(&self) -> &dyn DeviceSigner {
        &*self.key
    }
    fn now(&self) -> u64 {
        self.clock.now()
    }
    fn log(&self) -> &dyn Log {
        &*self.log
    }
}

impl LocalClient {
    pub fn new(
        store: Arc<dyn Backend>,
        waiters: Waiters,
        key: Arc<dyn DeviceSigner>,
        clock: Arc<dyn Clock>,
        log: Arc<dyn Log>,
        events: Option<Arc<dyn Events>>,
        cfg: LocalConfig,
    ) -> Self {
        LocalClient {
            store,
            waiters,
            key,
            clock,
            log,
            events,
            cfg,
            ops: Mutex::new(HashMap::new()),
        }
    }

    /// Ask this device's approver app for one operation and wait for its answer. `key` must
    /// come from `manifest`, which the response is verified against.
    pub fn run(
        &self,
        manifest: &Manifest,
        key: &ManifestKey,
        op: Op,
        mechanism: Mechanism,
        input: Vec<u8>,
        ctx: RequestContext,
    ) -> RunResult {
        let id = operation_key(&key.fingerprint, &mechanism, &input);
        let now = self.clock.now();
        let shared = {
            let mut ops = self.ops.lock().expect("lock");
            ops.retain(|_, e| !matches!(e, Entry::Kept { until, .. } if *until <= now));
            match ops.get(&id) {
                Some(Entry::Kept { result, .. }) => {
                    self.log.info(&format!(
                        "repeat of {} on {}: answered again",
                        op.as_str(),
                        key.label
                    ));
                    return result.clone();
                }
                Some(Entry::Pending(s)) => {
                    let s = s.clone();
                    drop(ops);
                    return self.join(&s, now + self.cfg.timeout_secs);
                }
                None => {
                    let s = Arc::new(Shared {
                        done: Mutex::new(None),
                        cv: Condvar::new(),
                    });
                    ops.insert(id, Entry::Pending(s.clone()));
                    s
                }
            }
        };
        let (result, expires_at) = self.ask(manifest, key, op, mechanism, input, ctx);
        let keep_until = match &result {
            Ok(_) if op == Op::Sign => Some(self.clock.now() + self.cfg.signature_repeat_secs),
            Err(RunError::Refused(Outcome::Denied(_))) => expires_at,
            _ => None,
        };
        {
            let mut ops = self.ops.lock().expect("lock");
            match keep_until {
                Some(until) => {
                    ops.insert(
                        id,
                        Entry::Kept {
                            result: result.clone(),
                            until,
                        },
                    );
                }
                None => {
                    ops.remove(&id);
                }
            }
        }
        // Hand the result to the repeats already waiting; it goes when the last one drops it.
        *shared.done.lock().expect("lock") = Some(result.clone());
        shared.cv.notify_all();
        result
    }

    /// Wait for another call's result, until `deadline`.
    fn join(&self, s: &Shared, deadline: u64) -> RunResult {
        let mut done = s.done.lock().expect("lock");
        loop {
            if let Some(r) = done.as_ref() {
                return r.clone();
            }
            if self.clock.now() >= deadline {
                return Err(RunError::Canceled);
            }
            done = s.cv.wait_timeout(done, self.cfg.poll).expect("lock").0;
        }
    }

    /// Put the request in the store, wait for the response, and open it. Also the request's
    /// `expires_at`, once there is a request.
    fn ask(
        &self,
        manifest: &Manifest,
        key: &ManifestKey,
        op: Op,
        mechanism: Mechanism,
        input: Vec<u8>,
        ctx: RequestContext,
    ) -> (RunResult, Option<u64>) {
        let store = &*self.store;
        if let Err(e) = store::sweep(store, &self.waiters, self.clock.now()) {
            self.log.warn(&format!("cleaning the shared store: {e}"));
        }
        let p = match operation::build(
            self,
            &self.cfg.client_id,
            key,
            op,
            mechanism,
            input,
            ctx,
            self.cfg.timeout_secs,
        ) {
            Ok(p) => p,
            Err(e) => return (Err(e), None),
        };
        let expires_at = Some(p.request.fields.expires_at);
        let req_id = p.request.fields.req_id;
        let result = self.send_and_wait(manifest, key, p);
        self.waiters.release(req_id);
        (result, expires_at)
    }

    /// [`Self::ask`] once the request is built: mark, store, wait, open.
    fn send_and_wait(
        &self,
        manifest: &Manifest,
        key: &ManifestKey,
        p: operation::Pending,
    ) -> RunResult {
        let store = &*self.store;
        let req_id = p.request.fields.req_id;
        let name = |kind| ItemName::new(req_id, kind).to_string();
        let fail = |what: &str, e: store::StoreError| {
            self.log.error(&format!("request {}: {what}: {e}", p.id));
            let _ = delete_record(store, req_id);
            RunError::Device
        };
        // Waiting first, so the app never sees the request without it.
        let mut marked = self.clock.now();
        if let Err(e) = self.waiters.mark(req_id, marked) {
            return Err(fail("setting the liveness time", e));
        }
        match store.create(&name(ItemKind::Request), p.request.bytes()) {
            Ok(true) => {}
            Ok(false) => {
                let e = store::StoreError("a request with this id exists already".into());
                return Err(fail("creating the request", e));
            }
            Err(e) => return Err(fail("creating the request", e)),
        }
        if let Some(ev) = &self.events {
            ev.request_created(&p.id, &key.label);
        }
        let response = loop {
            match read_capped(
                store,
                &ItemName::new(req_id, ItemKind::Response),
                MAX_ITEM_LEN,
            ) {
                Ok(Some(r)) => break r,
                Ok(None) => {}
                Err(e) => return Err(fail("reading the response", e)),
            }
            let t = self.clock.now();
            if t >= p.deadline {
                self.log
                    .warn(&format!("request {}: no answer before expires_at", p.id));
                let _ = delete_record(store, req_id);
                return Err(RunError::Canceled);
            }
            if t >= marked + self.cfg.refresh_secs {
                marked = t;
                if let Err(e) = self.waiters.mark(req_id, t) {
                    return Err(fail("refreshing the liveness time", e));
                }
            }
            std::thread::sleep(self.cfg.poll);
        };
        if let Err(e) = delete_record(store, req_id) {
            self.log.warn(&format!(
                "request {}: removing it from the store: {e}",
                p.id
            ));
        }
        operation::open(self, p, &response, manifest, self.cfg.skew_secs)
    }
}
