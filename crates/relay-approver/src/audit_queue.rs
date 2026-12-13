//! The approver app's queue of local operations still to post for the relay's log
//! (wire-format §10, `POST /v1/audit/local`; keychain plan, step 6).
//!
//! Each answer the app gives on the keychain extension's local route is queued here, on disk,
//! as the exact bytes it handled: the signed request and the signed response, whose result is
//! sealed to the extension's reply key. Nothing is kept in the clear. [`AuditQueue::flush`]
//! posts entries oldest first and deletes each one the relay logged, or had logged already. An
//! entry the relay refuses stays and is tried again next time. When the relay can't be
//! reached, the flush stops until the next one. An entry not logged within
//! [`KEEP_SECS`] is dropped, and reported, so the app adds a line to its local history.
//!
//! Files are written whole and renamed into place, so a crash leaves either the old state or
//! the new one. Everything read back is capped and parsed as untrusted.

use std::path::{Path, PathBuf};

use relay_core::request::SignedRequest;

use crate::relay::RelayClient;
use crate::ApproverError;

type Result<T> = std::result::Result<T, ApproverError>;

/// How long an entry is kept: the relay accepts a pair up to this long past the request's
/// `expires_at`, and an entry is queued before then.
pub const KEEP_SECS: u64 = relay_core::response::LOCAL_AUDIT_MAX_LATE_SECS;

const MAGIC: &[u8; 4] = b"RLQ1";
const EXT: &str = "post";
/// Largest request or response in an entry.
const MAX_PART: usize = relay_core::cbor::MAX_MESSAGE_LEN;

/// What the relay said to one post.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Posted {
    /// `204`: logged.
    Logged,
    /// `409`: the relay holds this request id already, from an earlier post or because it
    /// carried the request itself.
    Duplicate,
    /// `400` or `403`: refused; kept, and tried again until it is dropped.
    Refused(String),
    /// Not reached, or not now (`429`, `5xx`, a network error): the flush stops.
    Unavailable(String),
}

/// Where entries are posted: the relay in the app, a fake in tests.
pub trait AuditSink {
    fn post_local_audit(&self, request: &[u8], response: &[u8]) -> Posted;
}

impl AuditSink for RelayClient {
    fn post_local_audit(&self, request: &[u8], response: &[u8]) -> Posted {
        use base64::Engine as _;
        let b64 = base64::engine::general_purpose::STANDARD;
        let body = serde_json::json!({
            "request": b64.encode(request),
            "response": b64.encode(response),
        });
        let reply = match self.call(
            "POST",
            "/v1/audit/local",
            body.to_string().as_bytes(),
            "application/json",
        ) {
            Ok(r) => r,
            Err(e) => return Posted::Unavailable(e.to_string()),
        };
        let detail = || {
            format!(
                "HTTP {} {}",
                reply.status,
                String::from_utf8_lossy(&reply.body)
            )
        };
        match reply.status {
            204 | 200 => Posted::Logged,
            409 => Posted::Duplicate,
            400 | 403 => Posted::Refused(detail()),
            _ => Posted::Unavailable(detail()),
        }
    }
}

/// An entry that left the queue without being logged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dropped {
    /// Hex; `None` when the entry couldn't be read.
    pub req_id: Option<String>,
    pub why: String,
}

/// What one [`AuditQueue::flush`] did.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct FlushReport {
    /// Logged now, or found logged already.
    pub logged: usize,
    /// Refused this time, kept: request id (hex) and the relay's answer.
    pub refused: Vec<(String, String)>,
    /// Dropped: too old, or unreadable. Each gets a line in the local history.
    pub dropped: Vec<Dropped>,
    /// Why the flush stopped early, if the relay couldn't be reached.
    pub unavailable: Option<String>,
    /// Entries still queued.
    pub remaining: usize,
}

struct Entry {
    path: PathBuf,
    queued_at: u64,
    request: Vec<u8>,
    response: Vec<u8>,
}

/// The queue: one file per entry in a directory of the app's own container.
#[derive(Debug, Clone)]
pub struct AuditQueue {
    dir: PathBuf,
}

fn io(what: &str, path: &Path, e: std::io::Error) -> ApproverError {
    ApproverError::Invalid(format!("audit queue: {what} {}: {e}", path.display()))
}

fn encode(queued_at: u64, request: &[u8], response: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(20 + request.len() + response.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&queued_at.to_be_bytes());
    for part in [request, response] {
        out.extend_from_slice(&(part.len() as u32).to_be_bytes());
        out.extend_from_slice(part);
    }
    out
}

/// An entry's queue time, request and response; `None` unless it is exactly one entry.
pub fn decode_entry(bytes: &[u8]) -> Option<(u64, Vec<u8>, Vec<u8>)> {
    let rest = bytes.strip_prefix(MAGIC)?;
    let (at, mut rest) = rest.split_first_chunk::<8>()?;
    let mut parts = Vec::with_capacity(2);
    for _ in 0..2 {
        let (len, r) = rest.split_first_chunk::<4>()?;
        let len = u32::from_be_bytes(*len) as usize;
        if len > MAX_PART || r.len() < len {
            return None;
        }
        let (part, r) = r.split_at(len);
        parts.push(part.to_vec());
        rest = r;
    }
    if !rest.is_empty() {
        return None;
    }
    let response = parts.pop()?;
    let request = parts.pop()?;
    Some((u64::from_be_bytes(*at), request, response))
}

impl AuditQueue {
    /// The queue in `dir`, made if missing.
    pub fn open(dir: &Path) -> Result<Self> {
        std::fs::create_dir_all(dir).map_err(|e| io("creating", dir, e))?;
        Ok(AuditQueue {
            dir: dir.to_path_buf(),
        })
    }

    /// Queue a local operation's request and signed response. Queuing one request id again
    /// replaces its entry.
    pub fn push(&self, request: &[u8], response: &[u8], now: u64) -> Result<()> {
        if request.len() > MAX_PART || response.len() > MAX_PART {
            return Err(ApproverError::Invalid(
                "audit queue: entry too large".into(),
            ));
        }
        let req = SignedRequest::decode(request)
            .map_err(|e| ApproverError::Invalid(format!("audit queue: request: {e}")))?;
        let name = format!("{}.{EXT}", hex::encode(req.fields.req_id));
        let path = self.dir.join(&name);
        let tmp = self.dir.join(format!("{name}.tmp"));
        std::fs::write(&tmp, encode(now, request, response)).map_err(|e| io("writing", &tmp, e))?;
        std::fs::rename(&tmp, &path).map_err(|e| io("renaming", &path, e))
    }

    /// Entry files, by name.
    fn files(&self) -> Result<Vec<PathBuf>> {
        let mut out = Vec::new();
        for e in std::fs::read_dir(&self.dir).map_err(|e| io("listing", &self.dir, e))? {
            let path = e.map_err(|e| io("listing", &self.dir, e))?.path();
            if path.extension().is_some_and(|x| x == EXT) {
                out.push(path);
            }
        }
        out.sort();
        Ok(out)
    }

    /// How many entries are queued.
    pub fn len(&self) -> Result<usize> {
        Ok(self.files()?.len())
    }

    pub fn is_empty(&self) -> Result<bool> {
        Ok(self.len()? == 0)
    }

    /// Post what is queued, oldest first; see the module documentation.
    pub fn flush(&self, sink: &dyn AuditSink, now: u64) -> Result<FlushReport> {
        let mut report = FlushReport::default();
        let mut entries = Vec::new();
        for path in self.files()? {
            let bytes = std::fs::read(&path).map_err(|e| io("reading", &path, e))?;
            match decode_entry(&bytes) {
                Some((queued_at, request, response)) => entries.push(Entry {
                    path,
                    queued_at,
                    request,
                    response,
                }),
                None => {
                    self.remove(&path)?;
                    report.dropped.push(Dropped {
                        req_id: None,
                        why: "unreadable queue entry".into(),
                    });
                }
            }
        }
        entries.sort_by_key(|e| e.queued_at);
        for e in entries {
            let id = e
                .path
                .file_stem()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();
            if report.unavailable.is_some() {
                report.remaining += 1;
                continue;
            }
            if now > e.queued_at.saturating_add(KEEP_SECS) {
                self.remove(&e.path)?;
                report.dropped.push(Dropped {
                    req_id: Some(id),
                    why: "not logged by the relay within 7 days".into(),
                });
                continue;
            }
            match sink.post_local_audit(&e.request, &e.response) {
                Posted::Logged | Posted::Duplicate => {
                    self.remove(&e.path)?;
                    report.logged += 1;
                }
                Posted::Refused(why) => {
                    report.refused.push((id, why));
                    report.remaining += 1;
                }
                Posted::Unavailable(why) => {
                    report.unavailable = Some(why);
                    report.remaining += 1;
                }
            }
        }
        Ok(report)
    }

    fn remove(&self, path: &Path) -> Result<()> {
        match std::fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(io("removing", path, e)),
        }
    }
}
