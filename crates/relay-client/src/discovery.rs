//! Discovery (spec: Key discovery): the verified manifest decides trust, the relay's list says
//! which manifest keys are reachable. Both are cached on disk, so a restart during an outage
//! still finds its keys.

use std::path::{Path, PathBuf};

use base64::Engine as _;
use relay_core::{
    verify_manifest, Fingerprint, HardwarePolicy, Manifest, ManifestKey, ManifestSigner, PublicKey,
    Role,
};
use serde::{Deserialize, Serialize};

use crate::relay::{fetch, RelayClient};
use crate::Log;

/// What discovery needs from the client's configuration.
#[derive(Debug, Clone)]
pub struct ClientConfig {
    /// `https://relay.example:8443`
    pub relay_url: String,
    /// PEM trust anchors for the relay, read again at each manifest fetch from the relay.
    pub relay_ca_file: Option<PathBuf>,
    /// `https://…/manifest.json` or `file://`; the signature is at the same URL plus `.asc`.
    pub manifest_url: String,
    /// The cached manifest; its signature sits beside it with `.asc`, and the relay's key list
    /// in `relay-keys.json` in the same directory.
    pub manifest_cache: PathBuf,
    pub client_id: String,
    /// The host name sent with a pairing registration.
    pub host: String,
    pub skew_secs: u64,
    pub keys_cache_secs: u64,
    pub manifest_refresh_secs: u64,
    pub policy: HardwarePolicy,
}

#[derive(Serialize, Deserialize)]
struct KeysCache {
    fetched_at: u64,
    fingerprints: Vec<String>,
}

/// One slot per manifest token; its objects are the manifest keys the relay also lists.
#[derive(Debug, Clone)]
pub struct SlotView {
    pub token: String,
    pub keys: Vec<ManifestKey>,
}

pub struct Discovery {
    manifest: Option<Manifest>,
    manifest_checked_at: u64,
    keys: Option<(Vec<Fingerprint>, u64)>,
    pairing_logged: bool,
    /// Whether "this client is revoked in the manifest" was logged (once per process).
    revoked_logged: bool,
}

fn sig_path(p: &Path) -> PathBuf {
    let mut s = p.as_os_str().to_owned();
    s.push(".asc");
    PathBuf::from(s)
}

fn keys_cache_path(cfg: &ClientConfig) -> PathBuf {
    cfg.manifest_cache.with_file_name("relay-keys.json")
}

fn write_atomic(path: &Path, data: &[u8], log: &dyn Log) {
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let tmp = path.with_extension("tmp");
    if std::fs::write(&tmp, data)
        .and_then(|_| std::fs::rename(&tmp, path))
        .is_err()
    {
        log.warn(&format!("could not write cache {}", path.display()));
    }
}

impl Discovery {
    /// Load the on-disk caches, re-verifying the cached manifest exactly as a fetched one at
    /// time `t`.
    pub fn load(cfg: &ClientConfig, signer: &ManifestSigner, t: u64, log: &dyn Log) -> Self {
        let manifest = match (
            std::fs::read(&cfg.manifest_cache),
            std::fs::read(sig_path(&cfg.manifest_cache)),
        ) {
            (Ok(b), Ok(s)) => {
                match verify_manifest(&b, &s, signer, &cfg.policy, None, t, cfg.skew_secs) {
                    Ok(m) => Some(m),
                    Err(e) => {
                        log.warn(&format!("cached manifest rejected: {e}"));
                        None
                    }
                }
            }
            _ => None,
        };
        let keys = std::fs::read(keys_cache_path(cfg))
            .ok()
            .and_then(|b| serde_json::from_slice::<KeysCache>(&b).ok())
            .map(|c| {
                (
                    c.fingerprints
                        .iter()
                        .filter_map(|f| Fingerprint::parse(f).ok())
                        .collect(),
                    c.fetched_at,
                )
            });
        Discovery {
            manifest,
            manifest_checked_at: 0,
            keys,
            pairing_logged: false,
            revoked_logged: false,
        }
    }

    pub fn manifest(&self) -> Option<&Manifest> {
        self.manifest.as_ref()
    }

    /// Refetch the manifest if due. On failure keep a valid cached copy (Failure handling:
    /// "Manifest signature invalid, rolled back or expired").
    fn refresh_manifest(
        &mut self,
        cfg: &ClientConfig,
        signer: &ManifestSigner,
        log: &dyn Log,
        t: u64,
    ) {
        if let Some(m) = &self.manifest {
            if m.check_fresh(t, cfg.skew_secs).is_err() {
                log.warn("cached manifest expired");
                self.manifest = None;
            }
        }
        let due = self.manifest.is_none()
            || t.saturating_sub(self.manifest_checked_at) >= cfg.manifest_refresh_secs;
        if !due {
            return;
        }
        self.manifest_checked_at = t;
        let ca = if relay_core::manifest::served_by_relay(&cfg.manifest_url, &cfg.relay_url) {
            cfg.relay_ca_file
                .as_ref()
                .map(std::fs::read)
                .transpose()
                .map_err(|e| format!("relay CA: {e}"))
        } else {
            Ok(None)
        };
        let fetched = ca.and_then(|ca| {
            fetch(&cfg.manifest_url, ca.as_deref()).and_then(|b| {
                fetch(&format!("{}.asc", cfg.manifest_url), ca.as_deref()).map(|s| (b, s))
            })
        });
        match fetched {
            Ok((bytes, sig)) => match verify_manifest(
                &bytes,
                &sig,
                signer,
                &cfg.policy,
                self.manifest.as_ref(),
                t,
                cfg.skew_secs,
            ) {
                Ok(m) => {
                    if self.manifest.as_ref().map(|c| c.bytes()) != Some(m.bytes()) {
                        write_atomic(&cfg.manifest_cache, m.bytes(), log);
                        write_atomic(&sig_path(&cfg.manifest_cache), &sig, log);
                        log.info(&format!("manifest version {} verified", m.version));
                    }
                    self.manifest = Some(m);
                }
                Err(e) => log.warn(&format!("fetched manifest rejected ({}): {e}", e.kind())),
            },
            Err(e) => log.warn(&format!("manifest unreachable: {e}")),
        }
    }

    /// Refetch the relay's key list if the cached one is stale. On failure keep it until it
    /// expires (Failure handling: "Relay unreachable during discovery").
    fn refresh_keys(&mut self, cfg: &ClientConfig, relay: &RelayClient, t: u64) {
        let fresh = self
            .keys
            .as_ref()
            .is_some_and(|(_, at)| t.saturating_sub(*at) < 30);
        if fresh {
            return;
        }
        match relay.get("/v1/keys") {
            Ok(r) if r.status == 200 => {
                let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap_or_default();
                let b64 = base64::engine::general_purpose::STANDARD;
                // The provider recomputes each fingerprint from the key the relay sends.
                let fps: Vec<Fingerprint> = v["keys"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|k| b64.decode(k["public_key"].as_str()?).ok())
                    .filter_map(|spki| PublicKey::from_spki(&spki).ok())
                    .map(|pk| pk.fingerprint().clone())
                    .collect();
                let cache = KeysCache {
                    fetched_at: t,
                    fingerprints: fps.iter().map(|f| f.to_string()).collect(),
                };
                write_atomic(
                    &keys_cache_path(cfg),
                    &serde_json::to_vec(&cache).expect("json"),
                    relay.log(),
                );
                self.keys = Some((fps, t));
            }
            Ok(r) if r.status == 403 && r.error_kind() == "UnpairedClient" => {
                self.keys = None;
                self.pair(cfg, relay);
            }
            Ok(r) => relay.log().warn(&format!(
                "relay key list: HTTP {} {}",
                r.status,
                r.error_kind()
            )),
            Err(e) => relay
                .log()
                .warn(&format!("relay unreachable during discovery: {e}")),
        }
        if let Some((_, at)) = &self.keys {
            if t.saturating_sub(*at) > cfg.keys_cache_secs {
                relay.log().warn("cached relay key list expired");
                self.keys = None;
            }
        }
    }

    /// Client pairing from the provider side: register as pending and log the code.
    fn pair(&mut self, cfg: &ClientConfig, relay: &RelayClient) {
        let spki = relay.key().public_key().spki().to_vec();
        let code = relay_core::pairing::pairing_code(&spki);
        let body = serde_json::json!({
            "client_id": cfg.client_id,
            "public_key": base64::engine::general_purpose::STANDARD.encode(&spki),
            "host": cfg.host,
        });
        match relay.post_json("/v1/clients/pending", &body) {
            Ok(r) if r.status == 202 || r.status == 200 => {
                if !self.pairing_logged {
                    relay.log().warn(&format!(
                        "client {} is not paired yet. Pairing code: {code}. Compare it in the approver app and approve; operations fail until then.",
                        cfg.client_id
                    ));
                    self.pairing_logged = true;
                }
            }
            Ok(r) => relay.log().warn(&format!(
                "pairing registration refused: HTTP {} {}",
                r.status,
                r.error_kind()
            )),
            Err(e) => relay
                .log()
                .warn(&format!("pairing registration failed: {e}")),
        }
    }

    /// Refresh as needed at time `t` and return the slots.
    pub fn slots(
        &mut self,
        cfg: &ClientConfig,
        signer: &ManifestSigner,
        relay: &RelayClient,
        t: u64,
    ) -> Vec<SlotView> {
        let log = relay.log();
        self.refresh_manifest(cfg, signer, log, t);
        let Some(m) = self.manifest.as_ref() else {
            return Vec::new();
        };
        // Failure handling: "This client's own key is in the manifest's revoked_clients": the
        // slots stay, with no keys in them, and the relay isn't asked.
        let own = relay.key().public_key();
        if m.client_revoked(own.fingerprint()) {
            if !self.revoked_logged {
                log.warn(&format!(
                    "this client's key {} is in the manifest's revoked_clients: no keys are offered",
                    own.fingerprint()
                ));
                self.revoked_logged = true;
            }
            return visible_slots(m, own.fingerprint(), &[]);
        }
        self.refresh_keys(cfg, relay, t);
        let reachable: &[Fingerprint] =
            self.keys.as_ref().map(|(k, _)| k.as_slice()).unwrap_or(&[]);
        let Some(m) = self.manifest.as_ref() else {
            return Vec::new();
        };
        visible_slots(m, own.fingerprint(), reachable)
    }
}

/// One slot per manifest token, holding the manifest's non-attest keys the relay says are
/// reachable; none at all when the manifest revokes this client's key (`own`).
fn visible_slots(m: &Manifest, own: &Fingerprint, reachable: &[Fingerprint]) -> Vec<SlotView> {
    let revoked = m.client_revoked(own);
    m.tokens()
        .into_iter()
        .map(|token| SlotView {
            keys: m
                .keys
                .iter()
                .filter(|k| {
                    !revoked
                        && k.token == token
                        && k.role != Role::Attest
                        && reachable.contains(&k.fingerprint)
                })
                .cloned()
                .collect(),
            token,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use relay_core::manifest::{DraftKey, ManifestDraft};
    use relay_core::signing::SoftwareKey;

    /// Failure handling: "This client's own key is in the manifest's revoked_clients" → slots
    /// without keys.
    #[test]
    fn a_client_revoked_in_the_manifest_sees_slots_without_keys() {
        let sign = SoftwareKey::generate_p256().public_key();
        let me = SoftwareKey::generate_dual().public_key();
        let draft = |revoked: Vec<Fingerprint>| ManifestDraft {
            version: 1,
            issued_at: 1,
            valid_until: 2,
            require_hardware_attestation: false,
            keys: vec![DraftKey {
                role: Role::Sign,
                label: "sign".into(),
                id: vec![1],
                token: "yk".into(),
                public_key: sign.clone(),
                certificates: Vec::new(),
                accepts_digest: false,
                hardware_attestation: None,
            }],
            revoked_clients: revoked,
            ..Default::default()
        };
        let m = |d: ManifestDraft| Manifest::from_json_unverified(&d.to_json().unwrap()).unwrap();
        let reachable = vec![sign.fingerprint().clone()];
        let ok = visible_slots(&m(draft(vec![])), me.fingerprint(), &reachable);
        assert_eq!((ok.len(), ok[0].keys.len()), (1, 1));
        let other = SoftwareKey::generate_dual().public_key();
        let not_me = visible_slots(
            &m(draft(vec![other.fingerprint().clone()])),
            me.fingerprint(),
            &reachable,
        );
        assert_eq!(not_me[0].keys.len(), 1, "someone else's revocation");
        let revoked = visible_slots(
            &m(draft(vec![me.fingerprint().clone()])),
            me.fingerprint(),
            &reachable,
        );
        assert_eq!(revoked.len(), 1, "the slot stays");
        assert!(revoked[0].keys.is_empty(), "with no keys in it");
    }
}
