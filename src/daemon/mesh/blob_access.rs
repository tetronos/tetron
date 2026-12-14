//! Who may fetch a roster blob (ROSTER-ACCESS-001..003).
//!
//! The network record is public and names the roster hash and seed peers, so
//! the blob itself must not be served to any caller. The rule reads only the
//! requested roster: it names its members and it holds its invites.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use iroh_blobs::api::Store;
use iroh_blobs::provider::events::{
    AbortReason, ConnectMode, EventMask, EventResult, EventSender, ObserveMode, ProviderMessage,
    RequestMode, ThrottleMode,
};

use super::super::*;
use crate::membership::GroupBlob;

/// How long an accepted invite lets a joiner fetch the roster.
const GRANT_TTL: Duration = Duration::from_secs(60);

/// Invite grants, shared by the accept handlers (which give them) and the
/// blobs protocol (which reads them).
#[derive(Default)]
pub(crate) struct BlobGate {
    grants: DashMap<EndpointId, Vec<(Vec<u8>, Instant)>>,
}

impl BlobGate {
    /// Let `caller` fetch any roster that accepts `secret`, for [`GRANT_TTL`].
    pub(crate) fn grant(&self, caller: EndpointId, secret: Vec<u8>) {
        let now = Instant::now();
        self.grants.retain(|_, v| {
            v.retain(|(_, until)| *until > now);
            !v.is_empty()
        });
        self.grants
            .entry(caller)
            .or_default()
            .push((secret, now + GRANT_TTL));
    }

    fn secrets(&self, caller: &EndpointId) -> Vec<Vec<u8>> {
        let now = Instant::now();
        self.grants
            .get(caller)
            .map(|v| {
                v.iter()
                    .filter(|(_, until)| *until > now)
                    .map(|(secret, _)| secret.clone())
                    .collect()
            })
            .unwrap_or_default()
    }
}

/// Whether `secret` is a live invite or reusable key of this roster. Changes
/// nothing: the secret is consumed only by admission.
pub(crate) fn invite_accepted(
    invites: &BTreeMap<String, crate::membership::InviteEntry>,
    reusable_keys: &BTreeMap<String, crate::membership::ReusableKey>,
    secret: &[u8],
    now: u64,
) -> bool {
    crate::membership::validate_invite(invites, secret, now).is_some()
        || crate::membership::validate_reusable_key(reusable_keys, secret, now).is_some()
}

/// ROSTER-ACCESS-001: may `caller`, presenting these granted `secrets`, fetch
/// this roster?
fn may_fetch(blob: &GroupBlob, caller: EndpointId, secrets: &[Vec<u8>], now: u64) -> bool {
    blob.members.iter().any(|m| m.identity == caller)
        || blob.approved.iter().any(|a| a.identity == caller)
        || secrets
            .iter()
            .any(|s| invite_accepted(&blob.invites, &blob.reusable_keys, s, now))
}

/// Answer one get request. An absent hash is let through so that the store
/// says "not found": a refusal then always means "not on this roster".
async fn decide(
    store: &Store,
    gate: &BlobGate,
    caller: Option<EndpointId>,
    hash: iroh_blobs::Hash,
) -> EventResult {
    match store.blobs().has(hash).await {
        Ok(false) => return Ok(()),
        Ok(true) => {}
        Err(_) => return Err(AbortReason::RateLimited),
    }
    let Some(caller) = caller else {
        return Err(AbortReason::Permission);
    };
    let Ok(bytes) = store.blobs().get_bytes(hash).await else {
        return Err(AbortReason::RateLimited);
    };
    match crate::membership::decode_group_blob(&bytes) {
        Ok(blob) if may_fetch(&blob, caller, &gate.secrets(&caller), now_secs()) => Ok(()),
        _ => Err(AbortReason::Permission),
    }
}

/// The event sender to give `BlobsProtocol::new`, and the task that answers it.
pub(crate) fn access_events(store: Store, gate: Arc<BlobGate>) -> EventSender {
    let mask = EventMask {
        connected: ConnectMode::Intercept,
        get: RequestMode::Intercept,
        get_many: RequestMode::Intercept,
        push: RequestMode::Disabled,
        throttle: ThrottleMode::None,
        observe: ObserveMode::Intercept,
    };
    let (events, mut rx) = EventSender::channel(64, mask);
    tokio::spawn(async move {
        let mut callers: HashMap<u64, EndpointId> = HashMap::new();
        while let Some(message) = rx.recv().await {
            match message {
                ProviderMessage::ClientConnected(msg) => {
                    if let Some(id) = msg.inner.endpoint_id {
                        callers.insert(msg.inner.connection_id, id);
                    }
                    let _ = msg.tx.send(Ok(())).await;
                }
                ProviderMessage::ConnectionClosed(msg) => {
                    callers.remove(&msg.inner.connection_id);
                }
                ProviderMessage::GetRequestReceived(msg) => {
                    let caller = callers.get(&msg.inner.connection_id).copied();
                    let hash = msg.inner.request.hash;
                    let whole_blob = msg.inner.request.ranges.is_blob();
                    let (store, gate) = (store.clone(), gate.clone());
                    tokio::spawn(async move {
                        let answer = if whole_blob {
                            decide(&store, &gate, caller, hash).await
                        } else {
                            Err(AbortReason::Permission)
                        };
                        let _ = msg.tx.send(answer).await;
                    });
                }
                ProviderMessage::GetManyRequestReceived(msg) => {
                    let _ = msg.tx.send(Err(AbortReason::Permission)).await;
                }
                ProviderMessage::ObserveRequestReceived(msg) => {
                    let _ = msg.tx.send(Err(AbortReason::Permission)).await;
                }
                _ => {}
            }
        }
    });
    events
}

/// The serving peer holds the roster and we are not on it.
#[derive(Debug)]
pub(crate) struct RosterRefused;

impl std::fmt::Display for RosterRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the peer refused the roster: we are not on it")
    }
}

impl std::error::Error for RosterRefused {}

/// Whether a failed fetch was refused by the serving peer.
pub(crate) fn refused(error: &iroh_blobs::get::GetError) -> bool {
    error.iroh_error_code() == Some(iroh_blobs::protocol::ERR_PERMISSION)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::membership::{ApprovedList, MemberList, canonical_group_bytes, default_subnet};
    use iroh::endpoint::presets;
    use iroh::protocol::Router;
    use iroh_blobs::{BlobsProtocol, HashAndFormat, store::mem::MemStore};

    async fn endpoint() -> Endpoint {
        Endpoint::builder(presets::Minimal)
            .bind()
            .await
            .expect("bind")
    }

    fn roster(member: EndpointId) -> Vec<u8> {
        let mut members = MemberList::new();
        members
            .add(Member {
                identity: member,
                ip: crate::membership::derive_ip(&member, default_subnet()),
                is_coordinator: false,
                hostname: Some("listed".to_string()),
                collision_index: 0,
                last_seen: None,
                veilid_node_id: None,
            })
            .expect("add member");
        canonical_group_bytes(
            1,
            &members,
            &ApprovedList::new(),
            None,
            &BTreeMap::new(),
            None,
            &BTreeMap::new(),
            &BTreeMap::new(),
            crate::membership::default_nuke_consensus_threshold(),
        )
    }

    /// Over real connections: the listed caller gets the roster, a stranger is
    /// refused, and a hash nobody holds is "not found", not a refusal.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn only_listed_callers_are_served() {
        let server = endpoint().await;
        let member = endpoint().await;
        let stranger = endpoint().await;

        let store = MemStore::new();
        let bytes = roster(member.id());
        let hash = store.blobs().add_slice(&bytes).await.expect("add").hash;
        let events = access_events((*store).clone(), Arc::new(BlobGate::default()));
        let router = Router::builder(server.clone())
            .accept(iroh_blobs::ALPN, BlobsProtocol::new(&store, Some(events)))
            .spawn();

        for (caller, listed) in [(&member, true), (&stranger, false)] {
            let local = MemStore::new();
            let conn = caller
                .connect(server.addr(), iroh_blobs::ALPN)
                .await
                .expect("connect");
            let got = local.remote().fetch(conn, HashAndFormat::raw(hash)).await;
            assert_eq!(got.is_ok(), listed, "{got:?}");
            if let Err(e) = got {
                assert!(refused(&e), "{e:?}");
            }
        }

        let conn = stranger
            .connect(server.addr(), iroh_blobs::ALPN)
            .await
            .expect("connect");
        let missing = iroh_blobs::Hash::new(b"nobody has this");
        let error = MemStore::new()
            .remote()
            .fetch(conn, HashAndFormat::raw(missing))
            .await
            .expect_err("absent hash");
        assert!(!refused(&error), "{error:?}");

        router.shutdown().await.expect("shutdown");
    }

    #[test]
    fn invite_grant_opens_only_a_roster_that_holds_the_invite() {
        let caller = SecretKey::from_bytes(&[5; 32]).public();
        let other = SecretKey::from_bytes(&[6; 32]).public();
        let mut blob = crate::membership::decode_group_blob(&roster(other)).expect("decode");
        let secret = vec![7u8; 16];
        let gate = BlobGate::default();
        gate.grant(caller, secret.clone());
        assert!(!may_fetch(&blob, caller, &gate.secrets(&caller), 100));

        let (key, entry) = crate::membership::InviteEntry::from_secret(&secret, 100, 100);
        blob.invites.insert(key, entry);
        assert!(may_fetch(&blob, caller, &gate.secrets(&caller), 100));
        // expired invite, no grant, and a grant of someone else
        assert!(!may_fetch(&blob, caller, &gate.secrets(&caller), 300));
        assert!(!may_fetch(&blob, caller, &[], 100));
        assert!(gate.secrets(&other).is_empty());
    }
}
