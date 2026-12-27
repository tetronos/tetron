//! What this coordinator itself did to the invite table (INVITE-CONVERGE-001).
//!
//! The invite table travels in the signed network record. When another
//! coordinator publishes a newer record, this node adopts it, but a plain copy
//! would lose this node's own last changes if they were not published yet: a
//! revoked invite would come back to life, and an invite just handed out would
//! disappear. The ledger remembers those changes, so [`InviteLedger::merge`]
//! can apply them on top of the adopted table.
//!
//! In memory only, and pure: no I/O and no clock, so every rule is unit-tested.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Result, bail};

use crate::invite::InviteEntry;
use crate::membership::{consume_invite, restore_invite};

/// The invite table as the signed record carries it, keyed by the hex
/// `blake3` of the secret.
pub type Invites = BTreeMap<String, InviteEntry>;

/// This node's own changes to the invite table.
#[derive(Debug, Default)]
pub struct InviteLedger {
    /// Invites spent here, with their expiry (`0` = never). An older record
    /// may still list them; they must not come back.
    spent: BTreeMap<String, u64>,
    /// Invites made or restored here that no signed record has carried yet.
    /// Only these may be missing from an adopted record without having been
    /// used by someone.
    unpublished: BTreeSet<String>,
    /// Invites spent on a join that is still being decided
    /// (INVITE-REVOKE-PENDING-001). They are out of the table, but may return.
    pending: Invites,
}

/// Where [`InviteLedger::revoke`] found the invite.
#[derive(Debug, PartialEq, Eq)]
pub enum Revoked {
    /// In the table: it is revoked, and the table must be published.
    InTable,
    /// A join is using it right now. If that join is denied, the invite comes
    /// back revoked; if it succeeds, the peer is a member.
    DuringJoin,
}

impl InviteLedger {
    /// Record that the invite stored under `hash` was made here.
    pub fn minted(&mut self, hash: String) {
        self.unpublished.insert(hash);
    }

    /// The invites a publish about to start will carry for the first time.
    /// Hand the result to [`Self::mark_published`] once it succeeded; an
    /// invite made in between is then not marked by mistake.
    pub fn unpublished(&self) -> BTreeSet<String> {
        self.unpublished.clone()
    }

    /// The signed record now carries these. From here on, their absence from a
    /// newer record means that they were used.
    pub fn mark_published(&mut self, hashes: &BTreeSet<String>) {
        self.unpublished.retain(|h| !hashes.contains(h));
    }

    /// Validate and spend an invite in one step ([`consume_invite`]). Once the
    /// join is decided, call [`Self::admitted`] or [`Self::restore`].
    pub fn consume(
        &mut self,
        invites: &mut Invites,
        secret: &[u8],
        now: u64,
    ) -> Option<InviteEntry> {
        let entry = consume_invite(invites, secret, now)?;
        let hash = blake3::hash(secret).to_hex().to_string();
        self.unpublished.remove(&hash);
        self.spent.insert(hash.clone(), entry.expires);
        self.pending.insert(hash, entry.clone());
        Some(entry)
    }

    /// The join that spent this invite succeeded. Returns `true` if the invite
    /// was revoked in the meantime.
    pub fn admitted(&mut self, secret: &[u8]) -> bool {
        let hash = blake3::hash(secret).to_hex().to_string();
        self.pending.remove(&hash).is_some_and(|e| e.revoked)
    }

    /// Revoke an invite by id or unambiguous prefix, whether it is in the
    /// table or being used by a join at this moment.
    pub fn revoke(&mut self, invites: &mut Invites, id: &str) -> Result<Revoked> {
        let mut found: Vec<(&mut InviteEntry, Revoked)> = invites
            .values_mut()
            .map(|e| (e, Revoked::InTable))
            .chain(self.pending.values_mut().map(|e| (e, Revoked::DuringJoin)))
            .filter(|(e, _)| e.id.starts_with(id))
            .collect();
        match found.pop() {
            None => bail!("no invite matching '{id}'"),
            Some(_) if !found.is_empty() => bail!("ambiguous invite id '{id}'"),
            Some((entry, place)) => {
                entry.revoked = true;
                Ok(place)
            }
        }
    }

    /// The join that spent this invite was denied: put the invite back
    /// ([`restore_invite`]), as revoked if it was revoked in the meantime.
    /// Returns whether it was put back. It counts as new, because
    /// the record without it may already be published.
    pub fn restore(&mut self, invites: &mut Invites, secret: &[u8], now: u64) -> bool {
        let hash = blake3::hash(secret).to_hex().to_string();
        let Some(entry) = self.pending.remove(&hash) else {
            return false;
        };
        let restored = restore_invite(invites, secret, entry, now);
        if restored {
            self.spent.remove(&hash);
            self.unpublished.insert(hash);
        }
        restored
    }

    /// The table to use after adopting a signed record that carries `remote`,
    /// where `local` is the table so far. If the result differs from `remote`,
    /// the caller must publish it.
    pub fn merge(&mut self, local: &Invites, remote: &Invites, now: u64) -> Invites {
        // An expired invite admits no one, so there is nothing left to guard.
        self.spent.retain(|_, exp| *exp == 0 || now < *exp);
        // The record has caught up with these.
        self.unpublished.retain(|h| !remote.contains_key(h));

        let mut merged = remote.clone();
        merged.retain(|h, _| !self.spent.contains_key(h));
        for (hash, entry) in local {
            match merged.get_mut(hash) {
                // Revoking is final: no record can undo it.
                Some(m) => m.revoked |= entry.revoked,
                None if self.unpublished.contains(hash) => {
                    merged.insert(hash.clone(), entry.clone());
                }
                // Known to the record before and gone now: used elsewhere.
                None => {}
            }
        }
        merged
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::membership::validate_invite;

    const NOW: u64 = 1_000;

    fn mint(secret: &[u8], ledger: &mut InviteLedger, invites: &mut Invites) {
        let (hash, entry) = InviteEntry::from_secret(secret, 1, 0);
        ledger.minted(hash.clone());
        invites.insert(hash, entry);
    }

    fn table(secrets: &[&[u8]]) -> Invites {
        secrets
            .iter()
            .map(|s| InviteEntry::from_secret(s, 1, 0))
            .collect()
    }

    fn revoke(invites: &mut Invites, secret: &[u8]) {
        let hash = InviteEntry::from_secret(secret, 1, 0).0;
        invites.get_mut(&hash).unwrap().revoked = true;
    }

    #[test]
    fn a_revocation_made_elsewhere_is_adopted() {
        let local = table(&[b"a"]);
        let mut remote = local.clone();
        revoke(&mut remote, b"a");
        let merged = InviteLedger::default().merge(&local, &remote, NOW);
        assert!(validate_invite(&merged, b"a", NOW).is_none());
        assert_eq!(merged, remote, "nothing to publish");
    }

    #[test]
    fn an_invite_used_elsewhere_is_dropped() {
        let local = table(&[b"a", b"b"]);
        let remote = table(&[b"b"]);
        let merged = InviteLedger::default().merge(&local, &remote, NOW);
        assert_eq!(merged, remote);
    }

    #[test]
    fn an_invite_made_elsewhere_is_adopted() {
        let remote = table(&[b"a"]);
        let merged = InviteLedger::default().merge(&Invites::new(), &remote, NOW);
        assert_eq!(merged, remote);
    }

    #[test]
    fn a_revocation_made_here_is_not_undone() {
        let mut local = table(&[b"a"]);
        let remote = local.clone();
        revoke(&mut local, b"a");
        let merged = InviteLedger::default().merge(&local, &remote, NOW);
        assert!(validate_invite(&merged, b"a", NOW).is_none());
        assert_ne!(merged, remote, "the correction must be published");
    }

    #[test]
    fn an_invite_spent_here_does_not_come_back() {
        let mut ledger = InviteLedger::default();
        let mut local = table(&[b"a"]);
        let remote = local.clone();
        ledger.consume(&mut local, b"a", NOW).unwrap();
        // Twice: a second stale record must not bring it back either.
        for _ in 0..2 {
            local = ledger.merge(&local, &remote, NOW);
            assert!(local.is_empty());
        }
    }

    #[test]
    fn an_unpublished_invite_made_here_is_kept_until_a_record_carried_it() {
        let mut ledger = InviteLedger::default();
        let mut local = Invites::new();
        mint(b"a", &mut ledger, &mut local);
        let local = ledger.merge(&local, &Invites::new(), NOW);
        assert!(validate_invite(&local, b"a", NOW).is_some());

        ledger.mark_published(&ledger.unpublished());
        // Published, then missing: someone used it.
        assert!(ledger.merge(&local, &Invites::new(), NOW).is_empty());
    }

    #[test]
    fn an_adopted_record_that_carries_the_invite_counts_as_published() {
        let mut ledger = InviteLedger::default();
        let mut local = Invites::new();
        mint(b"a", &mut ledger, &mut local);
        let local = ledger.merge(&local, &local.clone(), NOW);
        assert!(ledger.merge(&local, &Invites::new(), NOW).is_empty());
    }

    #[test]
    fn an_invite_made_during_a_publish_is_not_marked_published() {
        let mut ledger = InviteLedger::default();
        let mut local = Invites::new();
        let carried = ledger.unpublished();
        mint(b"a", &mut ledger, &mut local);
        ledger.mark_published(&carried);
        assert_eq!(ledger.merge(&local, &Invites::new(), NOW).len(), 1);
    }

    #[test]
    fn a_restored_invite_survives_a_record_without_it() {
        let mut ledger = InviteLedger::default();
        let mut local = table(&[b"a"]);
        ledger.consume(&mut local, b"a", NOW).unwrap();
        assert!(ledger.restore(&mut local, b"a", NOW));
        let merged = ledger.merge(&local, &Invites::new(), NOW);
        assert!(validate_invite(&merged, b"a", NOW).is_some());
    }

    #[test]
    fn expired_invites_are_forgotten() {
        let mut ledger = InviteLedger::default();
        let (hash, entry) = InviteEntry::from_secret(b"a", 1, 10);
        let mut local = Invites::from([(hash, entry)]);
        ledger.consume(&mut local, b"a", 5).unwrap();
        ledger.merge(&local, &Invites::new(), 11);
        assert!(ledger.spent.is_empty());
    }

    // INVITE-REVOKE-PENDING-001
    #[test]
    fn a_revoke_during_a_join_that_is_denied_leaves_the_invite_revoked() {
        let mut ledger = InviteLedger::default();
        let mut invites = table(&[b"a"]);
        let id = ledger.consume(&mut invites, b"a", NOW).unwrap().id;
        assert_eq!(
            ledger.revoke(&mut invites, &id).unwrap(),
            Revoked::DuringJoin
        );
        assert!(ledger.restore(&mut invites, b"a", NOW));
        assert_eq!(invites.len(), 1, "listed, as any revoked invite is");
        assert!(validate_invite(&invites, b"a", NOW).is_none());
        // The record that still has it live does not undo that.
        let merged = ledger.merge(&invites, &table(&[b"a"]), NOW);
        assert!(validate_invite(&merged, b"a", NOW).is_none());
    }

    // INVITE-REVOKE-PENDING-001
    #[test]
    fn a_revoke_during_a_join_that_succeeds_is_reported() {
        let mut ledger = InviteLedger::default();
        let mut invites = table(&[b"a", b"b"]);
        let id = ledger.consume(&mut invites, b"a", NOW).unwrap().id;
        ledger.consume(&mut invites, b"b", NOW).unwrap();
        ledger.revoke(&mut invites, &id).unwrap();
        assert!(ledger.admitted(b"a"));
        assert!(!ledger.admitted(b"b"));
        // Decided: there is nothing left to revoke or to put back.
        assert!(ledger.revoke(&mut invites, &id).is_err());
        assert!(!ledger.restore(&mut invites, b"a", NOW));
    }

    // INVITE-REVOKE-PENDING-001
    #[test]
    fn revoke_finds_table_entries_and_refuses_an_ambiguous_prefix() {
        let mut ledger = InviteLedger::default();
        let mut invites = table(&[b"a", b"b"]);
        let id = InviteEntry::from_secret(b"a", 1, 0).1.id;
        assert_eq!(
            ledger.revoke(&mut invites, &id[..6]).unwrap(),
            Revoked::InTable
        );
        assert!(validate_invite(&invites, b"a", NOW).is_none());
        ledger.consume(&mut invites, b"b", NOW).unwrap();
        // The empty prefix matches one in the table and one in use.
        assert!(ledger.revoke(&mut invites, "").is_err());
        assert!(ledger.revoke(&mut invites, "zz").is_err());
    }

    // Two coordinators change the table at the same time; whichever record
    // wins, both end with the same table and nothing dead comes back.
    #[test]
    fn two_coordinators_converge_after_concurrent_changes() {
        let start = table(&[b"spent", b"revoked"]);
        let (mut la, mut lb) = (InviteLedger::default(), InviteLedger::default());
        let (mut a, mut b) = (start.clone(), start);
        la.consume(&mut a, b"spent", NOW).unwrap();
        mint(b"new-a", &mut la, &mut a);
        revoke(&mut b, b"revoked");
        mint(b"new-b", &mut lb, &mut b);

        // b's record wins; a merges and publishes; b adopts the result.
        lb.mark_published(&lb.unpublished());
        a = la.merge(&a, &b, NOW);
        la.mark_published(&la.unpublished());
        b = lb.merge(&b, &a, NOW);

        assert_eq!(a, b);
        assert!(validate_invite(&a, b"spent", NOW).is_none());
        assert!(validate_invite(&a, b"revoked", NOW).is_none());
        assert!(validate_invite(&a, b"new-a", NOW).is_some());
        assert!(validate_invite(&a, b"new-b", NOW).is_some());
    }
}
