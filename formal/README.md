# formal

Experimental formal models of tetron core logic. Nothing here is part of the
build, the test suite or `reconcile.py`.

## Layout

- `lean/` Lean 4 project (toolchain pinned in `lean-toolchain`, no Mathlib).
  `TetronFormal/Addressing.lean` models IPv4 derivation and assignment from
  `src/addressing.rs` (see below). Bit-vector goals are closed by `bv_decide`.
- `lean/AxiomAudit.lean` prints the axioms each theorem depends on.
- `check.sh` builds the Lean project and fails if any theorem depends on
  `sorry` or on an axiom outside the allowlist (`propext`,
  `Classical.choice`, `Quot.sound`, and the per-theorem
  `_native.bv_decide` certificate check).
- `z3/derive_ip_subnet_check.py` states the derivation properties as Z3
  bit-vector formulas, as a fast first pass. It checks `derive_ip_with_index`
  alone, so its broadcast counterexamples are what `assign_ip` excludes.

## Running

Install Lean with elan (<https://github.com/leanprover/elan>), then:

```sh
formal/check.sh
cd formal/z3 && uv run --with z3-solver python3 -I derive_ip_subnet_check.py
```

## What the addressing model shows

`TetronFormal/Addressing.lean` models `subnet_host_mask`,
`parse_overlay_subnet`'s prefix bound (/1 to /29), `derive_ip_with_index`,
`ip_in_subnet` and `assign_ip` (full check, broadcast skip, bounded probing).
The identity hash is abstract, so every theorem holds for every identity.

Proved:

- `subnet_host_mask` equals the intended mask for every prefix `parse_cidr`
  accepts, /0 included (SUBNET-017);
- for every valid overlay prefix, the derived address is inside the subnet and
  is neither the network address nor the TUN gateway;
- every valid overlay prefix leaves at least 5 usable addresses (SUBNET-016);
- for every valid overlay prefix, an address `assign_ip` returns is the
  derived address at the returned index, inside the subnet, none of network,
  gateway and broadcast, and not held by another identity (SUBNET-018);
- `assign_ip` returns an error on a full subnet and probes at most 2^20 times,
  so it always terminates (SUBNET-019).

Kept as justification for the guards (they hold of `derive_ip_with_index`,
which is unchanged): derivation alone can hit the broadcast address, /31 and
/32 escape the subnet, and /30 has a single usable address.

Mutation checked: removing the broadcast skip from the model, or restoring the
pre-SUBNET-017 shift in the mask, makes the build fail.

## Trust

The Lean theorems are about the model, not the Rust code. The model is a
hand transcription of the functions named above; a change to those functions
needs the matching change here. `bv_decide` adds the Lean compiler to the
trusted base (it checks a SAT certificate with compiled code).
