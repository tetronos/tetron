# formal

Machine-checked models of tetron core logic (the FORMAL-* requirements in `spec/formal.py`). Nothing here is part of the build, the plain test suite or `reconcile.py`; the `Formal` CI workflow runs it. For what is proved and what is not, written for readers outside the project, see [`docs/FORMAL_VERIFICATION.md`](../docs/FORMAL_VERIFICATION.md).

## Layout

- `lean/` Lean 4 project (toolchain pinned in `lean-toolchain`, no Mathlib). `TetronFormal/Addressing.lean` models IPv4 derivation and assignment from `src/addressing.rs` (see below). Bit-vector goals are closed by `bv_decide`.
- `lean/AxiomAudit.lean` prints the axioms each theorem depends on.
- `check.sh` builds the Lean project and fails if any theorem depends on `sorry` or on an axiom outside the allowlist (`propext`, `Classical.choice`, `Quot.sound`, and the per-theorem `_native.bv_decide` certificate check).
- `lean/TetronFormal/Drt.lean` builds the `tetron_drt` executable: the same model with a concrete FNV-1a identity hash, reading cases on stdin.
- `drt.sh` runs the differential test `tests/formal_drt_addressing.rs` (ignored by default) against it.
- `kani/` a crate that compiles `src/packet.rs` alone (by `#[path]`) so `cargo kani` checks its `mod kani_proofs` harnesses (FORMAL-007) without building the rest of tetron. Its Cargo.toml has its own empty `[workspace]`.
- `z3/derive_ip_subnet_check.py` states the derivation properties as Z3 bit-vector formulas, as a fast first pass. It checks `derive_ip_with_index` alone, so its broadcast counterexamples are what `assign_ip` excludes.

## Running

Install Lean with elan (<https://github.com/leanprover/elan>), then:

```sh
formal/check.sh
formal/drt.sh
(cd formal/kani && cargo kani)   # Kani: https://model-checking.github.io/kani/install-guide.html
cd formal/z3 && uv run --with z3-solver python3 -I derive_ip_subnet_check.py
```

## What the addressing model shows

`TetronFormal/Addressing.lean` models `subnet_host_mask`, `parse_overlay_subnet`'s prefix bound (/1 to /29), `derive_ip_with_index`, `ip_in_subnet` and `assign_ip` (full check, broadcast skip, bounded probing). The identity hash is abstract, so every theorem holds for every identity.

Proved:

- `subnet_host_mask` equals the intended mask for every prefix `parse_cidr` accepts, /0 included (SUBNET-017);
- for every valid overlay prefix, the derived address is inside the subnet and is neither the network address nor the TUN gateway;
- every valid overlay prefix leaves at least 5 usable addresses (SUBNET-016);
- for every valid overlay prefix, an address `assign_ip` returns is the derived address at the returned index, inside the subnet, none of network, gateway and broadcast, and not held by another identity (SUBNET-018);
- `assign_ip` returns an error on a full subnet and probes at most 2^20 times, so it always terminates (SUBNET-019).

Kept as justification for the guards (they hold of `derive_ip_with_index`, which is unchanged): derivation alone can hit the broadcast address, /31 and /32 escape the subnet, and /30 has a single usable address.

Mutation checked: removing the broadcast skip from the model, or computing the mask with a shift that overflows at /0, makes the build fail.

## What the tiebreak model shows

`TetronFormal/Tiebreak.lean` models `resolve_ip_tiebreak` (IP-TIEBREAK-001) on an identity-sorted roster with distinct identities: a keep pass that keeps each member whose stored address is the one its collision index derives, a usable host address, and not already kept by a lower identity; then a re-seat pass through `assign_ip` for the rest.

Proved:

- no two members the tiebreak places share an address, for any roster and any prefix, full subnet or not;
- no member is dropped: placed plus unplaced is the whole roster;
- stability: a roster whose members all hold valid assignments on distinct addresses comes back exactly as it was, whatever order the members were admitted in.

Worked examples: when the higher of two colliding identities was admitted first, the roster is kept as it is; of two members on one valid address the lower identity keeps it and the higher is re-seated.

Mutation checked: a keep pass that keeps nothing (the old behavior) breaks the stability proofs; one that skips the free-address check breaks the no-duplicates proof.

## Differential testing

The proofs are about the model, so `drt.sh` checks the model against the real code: random cases (all prefixes /0 to /32, biased toward small and nearly full subnets, members placed by `assign_ip`, at random in-subnet addresses and at arbitrary addresses, and identities that are already members) go through `derive_ip_with_index` and `assign_ip` and through `tetron_drt`, and every result must be identical. `TETRON_DRT_CASES` and `TETRON_DRT_SEED` size and seed the run.

The tiebreak test (sized by `TETRON_DRT_TIEBREAK_CASES`) gives the real `resolve_ip_tiebreak` shuffled rosters, built by real admissions in random order or arbitrary (random, out-of-subnet and duplicate addresses), and compares its result with the model's as a sorted list of `(identity, address, index)`. On the Rust side alone it also requires that the result does not depend on input order and that applying the tiebreak twice changes nothing. It reports how many admission-built rosters the tiebreak changed, which should be 0.

Negative controls: an off-by-one in the collision-index suffix fed to the hash, and placing an identity as if it were not already a member, both produce mismatches. Skipping `assign_ip`'s full check does not: on a full subnet the probing loop returns the same error, because every usable address is held (this relies on `MemberList` refusing duplicate addresses; the full check is a fast path, not a change in behavior).

## What the Kani harnesses show

`src/packet.rs`'s `mod kani_proofs` (compiled only under `cfg(kani)`):

- `parse_packet_info_any_input`: for every input of 0 to 80 bytes, `parse_packet_info` does not panic or overflow; a parsed IPv4 packet is at least 20 bytes with IHL of at least 5 and a header that fits, a parsed IPv6 packet is at least 40 bytes, and the addresses match the version; nothing else parses.
- `ip_checksum_any_input`: for every input of 0 to 64 bytes, `ip_checksum` does not panic or overflow. Its value is covered by the unit test `ip_checksum_matches_a_known_good_real_world_header`.

The harnesses check the real code, so there is no model to keep in step; changing these functions only requires the harnesses to stay green.

## Trust

The Lean theorems are about the model, not the Rust code. The model is a hand transcription of the functions named above; a change to those functions needs the matching change here. `bv_decide` adds the Lean compiler to the trusted base (it checks a SAT certificate with compiled code).
