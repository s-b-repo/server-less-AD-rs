//! The directory runtime: dual-factor TOTP sign-in with attempt burning,
//! revocable device sessions, revision guards and authorization decisions.
//!
//! Ported from `directory.Directory` with the same two-phase authentication
//! (burn and verify, then confirm nothing changed) so a wrong pair consumes
//! both codes for the window, exactly like the Python original.

use hmac::digest::KeyInit;
use hmac::{Hmac, Mac};
use pd_common::{constant_time_eq, token_valid, PdError, require};
use pd_policy::Policy;
use pd_store::SealedState;
use pd_totp::{decode_base32, totp, STEP};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha384};
use std::time::{SystemTime, UNIX_EPOCH};

/// Session lifetime, as `SESSION_SECONDS` in `directory.py`.
pub const SESSION_SECONDS: i64 = 300;
/// Enrollment window, as `ENROLL_SECONDS`.
pub const ENROLL_SECONDS: i64 = 900;

type HmacSha384 = Hmac<Sha384>;

/// The outcome of a sign-in attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthOutcome {
    /// Enrollment confirmed, no session issued.
    Activated,
    /// A device-bound session was issued.
    Signed { token: String, expires: i64 },
    /// Both codes are required; fresh codes must be used.
    Failed,
    /// Rate limited; wait this many seconds for fresh codes.
    RateLimited { retry_after: i64 },
}

/// Optional live-AD gateway, mirroring `ad_ldap.ActiveDirectory.groups`.
pub trait AdGateway {
    fn groups(&self, user: &str) -> Option<Vec<String>>;
}

/// The clock injected for tests, matching the Python `clock` parameter.
pub type Clock = fn() -> i64;

fn now_unix() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or_default()
}

/// What phase one (burn and verify) concluded.
enum PhaseOne {
    /// Both codes verified and nothing was consumed: carry the proof forward.
    Verified { epoch: Value, seeds: Vec<String> },
    RateLimited,
    Failed,
}

/// The directory runtime.
pub struct Directory<'a> {
    self_id: String,
    policy: &'a Policy,
    store: &'a SealedState,
    clock: Clock,
    ad: Option<Box<dyn AdGateway>>,
}

impl<'a> Directory<'a> {
    pub fn new(self_id: &str, policy: &'a Policy, store: &'a SealedState, clock: Clock, ad: Option<Box<dyn AdGateway>>) -> Self {
        Self { self_id: self_id.to_string(), policy, store, clock, ad }
    }

    fn load(&self) -> Result<Value, PdError> {
        let payload = self.store.read()?;
        serde_json::from_slice(&payload).map_err(PdError::from)
    }

    /// Run a read-modify-write transaction over the sealed state without the
    /// policy guard (used by `accept`, whose job is to move the state onto the
    /// new policy).
    fn with_state_raw<T, F>(&self, write: bool, operation: F) -> Result<T, PdError>
    where
        F: FnOnce(&mut Value) -> Result<T, PdError>,
    {
        let mut state = self.load()?;
        let outcome = operation(&mut state)?;
        if write {
            self.store.write(&pd_store::canonical(&state))?;
        }
        Ok(outcome)
    }

    /// Run a read-modify-write transaction, guarded by the policy match.
    fn with_state<T, F>(&self, write: bool, operation: F) -> Result<T, PdError>
    where
        F: FnOnce(&mut Value) -> Result<T, PdError>,
    {
        let mut state = self.load()?;
        self.assert_policy(&state)?;
        let outcome = operation(&mut state)?;
        if write {
            self.store.write(&pd_store::canonical(&state))?;
        }
        Ok(outcome)
    }

    fn assert_policy(&self, state: &Value) -> Result<(), PdError> {
        let matches = state.get("revision").and_then(Value::as_i64) == Some(self.policy.document.revision)
            && state.get("policy").and_then(Value::as_str) == Some(self.policy.stamp.as_str());
        require(matches, "Active policy no longer matches the accepted revision.")
    }

    /// Accept a policy revision into the local state, as `Store.accept` does:
    /// refuse rollbacks and conflicting revisions, drop sessions and keep
    /// only the accounts this peer still verifies on an advance.
    pub fn accept(&self) -> Result<(), PdError> {
        self.with_state_raw(true, |state| {
            let current = state.get("revision").and_then(Value::as_i64).unwrap_or(0);
            let stamp = state.get("policy").and_then(Value::as_str).unwrap_or_default().to_string();
            let revision = self.policy.document.revision;
            if !(revision > current || (revision == current && self.policy.stamp == stamp)) {
                return Err(PdError::Integrity("Policy rollback or conflicting revision detected.".into()));
            }
            if revision > current {
                state["sessions"] = json!({});
                let peer = self.self_id.clone();
                let stamp = self.policy.stamp.clone();
                let accounts = state.get("accounts").and_then(Value::as_object).cloned().unwrap_or_default();
                let users = &self.policy.document.users;
                let kept: serde_json::Map<String, Value> = accounts
                    .into_iter()
                    .filter(|(user, record)| {
                        users.get(user).map(|account| account.verifier == peer).unwrap_or(false)
                            && users.get(user).and_then(|account| account.ad_sid.clone()).as_deref()
                                == record.get("ad_sid").and_then(Value::as_str)
                    })
                    .collect();
                let mut refreshed = serde_json::Map::new();
                for (user, record) in kept {
                    refreshed.insert(user, record);
                }
                let _ = stamp;
                state["accounts"] = Value::Object(refreshed);
            }
            state["revision"] = json!(revision);
            state["policy"] = json!(self.policy.stamp);
            Ok(())
        })
    }

    /// Confirm the local state matches the active policy.
    pub fn confirm_state(&self) -> Result<(), PdError> {
        self.with_state(false, |state| {
            self.assert_policy(state)
        })
    }

    /// Enroll two fresh TOTP factors for a user this peer verifies.
    pub fn provision(&self, user: &str) -> Result<[String; 2], PdError> {
        let account = self.policy.document.users.get(user);
        require(account.map(|a| a.verifier == self.self_id).unwrap_or(false), "This peer is not the user's verifier.")?;
        let seeds = [
            pd_totp::base32_seed(&pd_totp::generate_seed()),
            pd_totp::base32_seed(&pd_totp::generate_seed()),
        ];
        self.with_state(true, |state| {
            let accounts = state.get_mut("accounts").and_then(Value::as_object_mut).expect("accounts map");
            let now = (self.clock)();
            let mut record = Map::new();
            record.insert("seeds".into(), json!(seeds));
            record.insert("status".into(), json!("pending"));
            record.insert("ad_sid".into(), account.and_then(|a| a.ad_sid.clone()).map(Value::String).unwrap_or(Value::Null));
            record.insert("expires".into(), json!(now + ENROLL_SECONDS));
            record.insert("epoch".into(), json!(random_hex(16)));
            accounts.insert(user.to_string(), Value::Object(record));
            if let Some(sessions) = state.get_mut("sessions").and_then(Value::as_object_mut) {
                sessions.remove(user);
            }
            Ok(())
        })?;
        Ok(seeds)
    }

    /// Revoke sessions; `disable` also removes the seeds.
    pub fn revoke(&self, user: &str, disable: bool) -> Result<(), PdError> {
        let account = self.policy.document.users.get(user);
        require(account.map(|a| a.verifier == self.self_id).unwrap_or(false), "This peer is not the user's verifier.")?;
        self.with_state(true, |state| {
            if let Some(sessions) = state.get_mut("sessions").and_then(Value::as_object_mut) {
                sessions.remove(user);
            }
            if disable {
                if let Some(accounts) = state.get_mut("accounts").and_then(Value::as_object_mut) {
                    accounts.remove(user);
                }
            } else if let Some(record) = state
                .get_mut("accounts")
                .and_then(Value::as_object_mut)
                .and_then(|accounts| accounts.get_mut(user))
                .and_then(Value::as_object_mut)
            {
                record.insert("epoch".into(), json!(random_hex(16)));
            }
            Ok(())
        })
    }

    /// The Python `authenticate` two-phase flow.
    pub fn authenticate(&self, device: &str, user: &str, first: &str, second: &str, activate: bool) -> Result<AuthOutcome, PdError> {
        let known = self.policy.document.users.get(user).map(|account| {
            account.verifier == self.self_id && account.devices.iter().any(|d| d == device)
        }).unwrap_or(false);
        if !known {
            return Ok(AuthOutcome::Failed);
        }

        // Phase one: burn the attempt, verify both codes, keep the receipts.
        let (window, phase_one) = self.with_state(true, |state| {
            let now = (self.clock)();
            let window = now / STEP;
            let current = state.get("window").and_then(Value::as_i64).unwrap_or(-1);
            if window < current {
                return Err(PdError::ClockBehind);
            }
            if window != current {
                state["window"] = json!(window);
                state["attempts"] = json!({});
                state["replay"] = json!({});
            }
            let attempts = state.get("attempts").and_then(Value::as_object).cloned().unwrap_or_default();
            if attempts.get(device).and_then(Value::as_i64).unwrap_or(0) >= 15
                || attempts.get(user).and_then(Value::as_i64).unwrap_or(0) >= 3
            {
                return Ok((window, PhaseOne::RateLimited));
            }
            attempts_increment(state, device);
            attempts_increment(state, user);

            let entry = state.get("accounts").and_then(|accounts| accounts.get(user)).cloned();
            let expected = if activate { "pending" } else { "active" };
            let usable = entry.as_ref().map(|entry| {
                entry.get("status").and_then(Value::as_str) == Some(expected)
                    && (!activate || entry.get("expires").and_then(Value::as_i64).map(|expires| expires > now).unwrap_or(false))
            }).unwrap_or(false);
            let Some(entry) = entry.filter(|_| usable) else {
                return Ok((window, PhaseOne::Failed));
            };
            let seeds: Vec<String> = entry
                .get("seeds")
                .and_then(Value::as_array)
                .map(|items| items.iter().filter_map(Value::as_str).map(String::from).collect())
                .unwrap_or_default();
            if seeds.len() != 2 {
                return Ok((window, PhaseOne::Failed));
            }

            // Mark both submitted codes used for this window before judging
            // them: a wrong pair consumes the correct factor.
            let replay = state.get_mut("replay").and_then(Value::as_object_mut).expect("replay map");
            let receipts = replay.entry(user.to_string()).or_insert_with(|| json!([[], []]));
            let mut valid = [false, false];
            let mut reused = false;
            for index in 0..2 {
                let candidate = if index == 0 { first } else { second };
                let receipt = self.store.replay_receipt(user, index, window, candidate);
                let already = receipts.get(index).and_then(Value::as_array).map(|list| list.iter().any(|item| item.as_str() == Some(&receipt))).unwrap_or(false);
                if already {
                    reused = true;
                } else if let Some(list) = receipts.get_mut(index).and_then(Value::as_array_mut) {
                    list.push(json!(receipt));
                }
                let expected_code = decode_base32(&seeds[index]).map(|seed| totp(&seed, window)).unwrap_or_default();
                valid[index] = pd_common::code_valid(candidate) && constant_time_eq(expected_code.as_bytes(), candidate.as_bytes());
            }
            if reused || !valid[0] || !valid[1] || (self.clock)() / STEP != window {
                return Ok((window, PhaseOne::Failed));
            }
            Ok((window, PhaseOne::Verified { epoch: entry.get("epoch").cloned().unwrap_or(Value::Null), seeds }))
        })?;

        // Live-AD group check between phases, as the Python code does.
        if self.policy.document.ad.is_some() && self.ad.as_ref().and_then(|ad| ad.groups(user)).is_none() {
            return Ok(AuthOutcome::Failed);
        }
        let PhaseOne::Verified { epoch, seeds } = phase_one else {
            return Ok(match phase_one {
                PhaseOne::RateLimited => {
                    let now = (self.clock)();
                    AuthOutcome::RateLimited { retry_after: STEP - now % STEP }
                }
                _ => AuthOutcome::Failed,
            });
        };

        // Phase two: confirm nothing changed, then issue or activate.
        self.with_state(true, |state| {
            let entry = state.get("accounts").and_then(|accounts| accounts.get(user)).cloned();
            let granted_at = (self.clock)();
            let expected = if activate { "pending" } else { "active" };
            let consistent = entry.as_ref().map(|entry| {
                entry.get("status").and_then(Value::as_str) == Some(expected)
                    && entry.get("epoch") == Some(&epoch)
                    && entry.get("seeds").and_then(Value::as_array).map(|items| items.iter().filter_map(Value::as_str).map(String::from).collect::<Vec<_>>()) == Some(seeds.clone())
                    && granted_at / STEP == window
                    && (!activate || entry.get("expires").and_then(Value::as_i64).map(|expires| expires > granted_at).unwrap_or(false))
            }).unwrap_or(false);
            if !consistent {
                return Ok(AuthOutcome::Failed);
            }
            if activate {
                if let Some(record) = state
                    .get_mut("accounts")
                    .and_then(Value::as_object_mut)
                    .and_then(|accounts| accounts.get_mut(user))
                    .and_then(Value::as_object_mut)
                {
                    record.insert("status".into(), json!("active"));
                    record.remove("expires");
                }
                return Ok(AuthOutcome::Activated);
            }
            let token = random_token();
            let session = json!({"hash": hex::encode(Sha384::digest(token.as_bytes())), "expires": granted_at + SESSION_SECONDS, "policy": self.policy.stamp});
            let sessions = state.get_mut("sessions").and_then(Value::as_object_mut).expect("sessions map");
            let user_sessions = sessions.entry(user.to_string()).or_insert_with(|| Value::Object(Map::new()));
            user_sessions[device] = session;
            Ok(AuthOutcome::Signed { token, expires: granted_at + SESSION_SECONDS })
        })
    }

    /// A live session that also passes the policy decision for `action`.
    pub fn authorized_session(&self, user: &str, device: &str, resource: &str, action: &str, token: &str) -> Result<bool, PdError> {
        if !token_valid(token) || !self.active_session(user, device, token)? {
            return Ok(false);
        }
        if self.policy.document.ad.is_none() {
            return Ok(self.policy.allows(user, device, resource, action, None));
        }
        let Some(groups) = self.ad.as_ref().and_then(|ad| ad.groups(user)) else {
            self.logout(user, device, token)?;
            return Ok(false);
        };
        if !self.policy.allows(user, device, resource, action, Some(&groups)) {
            return Ok(false);
        }
        self.active_session(user, device, token)
    }

    /// Check a session token without authorizing an action.
    pub fn active_session(&self, user: &str, device: &str, token: &str) -> Result<bool, PdError> {
        if !token_valid(token) {
            return Ok(false);
        }
        self.with_state(false, |state| {
            let now = (self.clock)();
            let current = state.get("window").and_then(Value::as_i64).unwrap_or(-1);
            require(now / STEP >= current, "Clock moved behind the last authentication window.")?;
            let entry = state.get("accounts").and_then(|accounts| accounts.get(user));
            let session = state.get("sessions").and_then(|sessions| sessions.get(user)).and_then(|devices| devices.get(device));
            let ok = match (entry, session) {
                (Some(entry), Some(session)) => {
                    entry.get("status").and_then(Value::as_str) == Some("active")
                        && session.get("expires").and_then(Value::as_i64).map(|expires| now < expires).unwrap_or(false)
                        && session.get("policy").and_then(Value::as_str) == Some(self.policy.stamp.as_str())
                        && session
                            .get("hash")
                            .and_then(Value::as_str)
                            .map(|stored| constant_time_eq(stored.as_bytes(), hex::encode(Sha384::digest(token.as_bytes())).as_bytes()))
                            .unwrap_or(false)
                }
                _ => false,
            };
            Ok(ok)
        })
    }

    /// End a device session when the token matches.
    pub fn logout(&self, user: &str, device: &str, token: &str) -> Result<bool, PdError> {
        if !token_valid(token) {
            return Ok(false);
        }
        self.with_state(true, |state| {
            let hash = hex::encode(Sha384::digest(token.as_bytes()));
            let sessions = state.get_mut("sessions").and_then(Value::as_object_mut);
            let Some(sessions) = sessions else { return Ok(false) };
            let user_sessions = sessions.get_mut(user).and_then(Value::as_object_mut);
            let Some(user_sessions) = user_sessions else { return Ok(false) };
            let matches = user_sessions
                .get(device)
                .and_then(|session| session.get("hash"))
                .and_then(Value::as_str)
                .map(|stored| constant_time_eq(stored.as_bytes(), hash.as_bytes()))
                .unwrap_or(false);
            if !matches {
                return Ok(false);
            }
            user_sessions.remove(device);
            Ok(true)
        })
    }
}

fn attempts_increment(state: &mut Value, key: &str) {
    let attempts = state.get_mut("attempts").and_then(Value::as_object_mut).expect("attempts map");
    let next = attempts.get(key).and_then(Value::as_i64).unwrap_or(0) + 1;
    attempts.insert(key.to_string(), json!(next));
}

/// A URL-safe 43-character session token, like `secrets.token_urlsafe(32)`.
fn random_token() -> String {
    const CHARS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut bytes = [0u8; 43];
    getrandom::fill(&mut bytes).expect("OS RNG");
    bytes.iter().map(|b| CHARS[(*b as usize) % CHARS.len()] as char).collect()
}

/// Random lowercase hex, like `secrets.token_hex`.
fn random_hex(bytes: usize) -> String {
    let mut raw = vec![0u8; bytes];
    getrandom::fill(&mut raw).expect("OS RNG");
    hex::encode(raw)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pd_certs::peer_id;
    use pd_store::SealedState;

    const FIXED_NOW: i64 = 4_102_444_800;

    fn test_policy() -> Policy {
        let signing = pd_mldsa::SigningKey::generate().expect("keygen");
        let leaf = pd_certs::issue_leaf("pc1", &signing, "260101000000Z", "370101000000Z").expect("issue");
        let id = peer_id(&leaf.certificate_pem).expect("id");
        let raw = format!(
            r#"{{"revision": 1, "expires": {expires}, "peers": {{"{id}": {{"ip": "127.0.0.1", "port": 9443, "certificate": {cert}}}}},
            "users": {{"alice": {{"verifier": "{id}", "devices": ["{id}"], "groups": ["staff"]}}}},
            "resources": {{"handbook": {{"owner": "{id}", "allow": {{"read": ["group:staff"]}}, "deny": {{"write": ["user:alice"]}}}}}}}}"#,
            expires = FIXED_NOW,
            id = id,
            cert = serde_json::to_string(&leaf.certificate_pem).expect("json"),
        );
        Policy::from_raw(raw.as_bytes(), FIXED_NOW - 3600).map_err(|e| panic!("policy: {e}")).expect("policy")
    }

    thread_local! {
        static NOW: std::cell::Cell<i64> = const { std::cell::Cell::new(FIXED_NOW) };
    }

    fn clock() -> i64 {
        NOW.with(|now| now.get())
    }

    fn advance(seconds: i64) {
        NOW.with(|now| now.set(now.get() + seconds));
    }

    fn reset_clock() {
        NOW.with(|now| now.set(FIXED_NOW));
    }

    fn codes(seeds: &[String], window: i64) -> (String, String) {
        (
            totp(&decode_base32(&seeds[0]).expect("seed"), window),
            totp(&decode_base32(&seeds[1]).expect("seed"), window),
        )
    }

    struct Harness {
        _dir: std::path::PathBuf,
        policy: Policy,
        store: SealedState,
    }

    fn harness(name: &str) -> Harness {
        let mut dir = std::env::temp_dir();
        dir.push(format!("pd-directory-test-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let policy = test_policy();
        let store = SealedState::open(&dir.join("state"), &[5u8; 32], "p-aa").expect("store");
        Harness { _dir: dir, policy, store }
    }

    fn peer_of(policy: &Policy) -> String {
        policy.document.peers.keys().next().expect("peer").clone()
    }

    #[test]
    fn two_code_sign_in_and_session_lifecycle() {
        let harness = harness("signin");
        let peer = peer_of(&harness.policy);
        let directory = Directory::new(&peer, &harness.policy, &harness.store, clock, None);
        reset_clock();
        directory.accept().expect("accept");
        let seeds = directory.provision("alice").expect("provision");
        let (first, second) = codes(&seeds, clock() / STEP);
        assert_eq!(directory.authenticate(&peer, "alice", &first, &second, true).expect("activate"), AuthOutcome::Activated);
        // A fresh window for the sign-in, as the Python tests do.
        advance(STEP);
        let (first, second) = codes(&seeds, clock() / STEP);
        let AuthOutcome::Signed { token, .. } = directory.authenticate(&peer, "alice", &first, &second, false).expect("authenticate") else {
            panic!("expected a session")
        };
        assert!(directory.active_session("alice", &peer, &token).expect("active"));
        assert!(directory.authorized_session("alice", &peer, "handbook", "read", &token).expect("authorized"));
        // Explicit deny beats allow.
        assert!(!directory.authorized_session("alice", &peer, "handbook", "write", &token).expect("deny"));
        assert!(directory.logout("alice", &peer, &token).expect("logout"));
        assert!(!directory.active_session("alice", &peer, &token).expect("revoked"));
    }

    #[test]
    fn a_wrong_pair_burns_both_codes() {
        let harness = harness("burn");
        let peer = peer_of(&harness.policy);
        let directory = Directory::new(&peer, &harness.policy, &harness.store, clock, None);
        reset_clock();
        directory.accept().expect("accept");
        let seeds = directory.provision("alice").expect("provision");
        let (first, second) = codes(&seeds, clock() / STEP);
        assert_eq!(directory.authenticate(&peer, "alice", &first, &second, true).expect("activate"), AuthOutcome::Activated);
        // Same window: a wrong pair consumes both codes, including the
        // correct factor, so the honest retry cannot succeed.
        assert_eq!(directory.authenticate(&peer, "alice", &first, "00000000", false).expect("attempt"), AuthOutcome::Failed);
        assert_eq!(directory.authenticate(&peer, "alice", &first, &second, false).expect("retry"), AuthOutcome::Failed);
    }

    #[test]
    fn rate_limit_after_three_failed_users() {
        let harness = harness("rate");
        let peer = peer_of(&harness.policy);
        let directory = Directory::new(&peer, &harness.policy, &harness.store, clock, None);
        reset_clock();
        directory.accept().expect("accept");
        let seeds = directory.provision("alice").expect("provision");
        let (first, second) = codes(&seeds, clock() / STEP);
        assert_eq!(directory.authenticate(&peer, "alice", &first, &second, true).expect("activate"), AuthOutcome::Activated);
        // Activation plus two failures reach the user limit of three
        // attempts per window (Python counts them the same way).
        for _ in 0..2 {
            assert_eq!(directory.authenticate(&peer, "alice", &first, "00000000", false).expect("attempt"), AuthOutcome::Failed);
        }
        // The window limit holds; even good codes wait for the window.
        let outcome = directory.authenticate(&peer, "alice", &first, &second, false).expect("attempt");
        assert!(matches!(outcome, AuthOutcome::RateLimited { .. }), "{outcome:?}");
        advance(STEP);
        let (first, second) = codes(&seeds, clock() / STEP);
        let AuthOutcome::Signed { .. } = directory.authenticate(&peer, "alice", &first, &second, false).expect("sign in") else {
            panic!("a fresh window must accept fresh codes")
        };
    }

    #[test]
    fn revoke_removes_sessions_and_seeds() {
        let harness = harness("revoke");
        let peer = peer_of(&harness.policy);
        let directory = Directory::new(&peer, &harness.policy, &harness.store, clock, None);
        reset_clock();
        directory.accept().expect("accept");
        let seeds = directory.provision("alice").expect("provision");
        let (first, second) = codes(&seeds, clock() / STEP);
        assert_eq!(directory.authenticate(&peer, "alice", &first, &second, true).expect("activate"), AuthOutcome::Activated);
        advance(STEP);
        let (first, second) = codes(&seeds, clock() / STEP);
        let AuthOutcome::Signed { token, .. } = directory.authenticate(&peer, "alice", &first, &second, false).expect("sign in") else {
            panic!("session")
        };
        directory.revoke("alice", false).expect("revoke");
        assert!(!directory.active_session("alice", &peer, &token).expect("check"));
        directory.revoke("alice", true).expect("disable");
        assert_eq!(directory.authenticate(&peer, "alice", &first, &second, true).expect("attempt"), AuthOutcome::Failed);
    }
}
