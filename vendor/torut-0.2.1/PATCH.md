# Local patches

**Upstream:** https://github.com/teawithsand/torut (crate `torut`). Not
reported upstream yet.

## Patch 1: allow `_` in `is_valid_event` (TOR-DIAL-001 follow-up)

**File:** `src/utils/mod.rs`, `is_valid_event`.

**Found:** 2026-09-15, live-verifying `iroh-tor-transport`'s new
`HS_DESC`-confirmation wait (`vendor/iroh-tor-transport-0.1.0/PATCH.md`,
Patch 2). `AuthenticatedConn::set_events(false, &mut ["HS_DESC"].into_iter())`
failed every time with `ConnError::InvalidEventName`, even though `HS_DESC`
is a real, documented Tor control-protocol event
(control-spec.txt §4.1.25).

**Root cause:** `is_valid_event` requires every character in the event
name to satisfy `char::is_ascii_uppercase()`. `HS_DESC` (and
`HS_DESC_CONTENT`) contain an underscore, which is not an uppercase ASCII
letter, so the check rejected them outright before the request ever
reached Tor. A pre-existing bug in torut itself, unrelated to Tor or to
this crate's own usage.

**Fix:** widen the check to also accept `_`. No other punctuation appears
in any real control-spec event name, so this isn't a switch to a full
allow-list, just closing the one gap that blocked a real, spec-compliant
name.

**Status: live-verified.** With this patch, `set_events(false, &mut
["HS_DESC"].into_iter())` succeeds (`250 OK`), and `iroh-tor-transport`'s
own `HS_DESC UPLOADED` handler (see its own PATCH.md) starts actually
receiving events instead of silently never being able to subscribe at
all -- confirmed live via `tetron-testsuite`'s `tor-smoke.sh`.

## Patch 2: ed25519-dalek 1 -> 3 (RUSTSEC-2026-0620, RUSTSEC-2024-0344, RUSTSEC-2022-0093)

**Files:** `Cargo.toml` (`ed25519-dalek = "3"` with `hazmat`, `sha2` added to the `v3` feature), `src/onion/v3/key.rs`.

**Why:** ed25519-dalek 1.0.1 pins curve25519-dalek 3.2.0, which carries RUSTSEC-2026-0620 (AVX-512 scalar multiplication bug, no 3.x fix) and RUSTSEC-2024-0344, while ed25519-dalek 1.0.1 itself carries RUSTSEC-2022-0093. torut 0.2.1 is the latest release, so the pin can only move here.

**Change:** `TorSecretKeyV3` keeps tor's 64-byte expanded key format unchanged. `generate` now builds it directly (clamped SHA-512 of a 32-byte random seed, RFC 8032 5.1.5), the same bytes ed25519-dalek 1's `ExpandedSecretKey::to_bytes` returned. `public` uses `hazmat::ExpandedSecretKey::from_bytes` (which reduces the scalar mod l, giving the same public point) and `VerifyingKey`. `TorPublicKeyV3::from_bytes` uses `VerifyingKey::from_bytes`; its error type is still `ed25519_dalek::SignatureError`. New tests: RFC 8032 test 1 expanded key gives its public key, and `generate` output is clamped and round-trips.
