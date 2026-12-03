# formal

Experimental formal models of tetron core logic. Nothing here is part of the
build, the test suite or `reconcile.py`.

## Layout

- `lean/` Lean 4 project (toolchain pinned in `lean-toolchain`, no Mathlib).
  `TetronFormal/Addressing.lean` models `subnet_host_mask`,
  `derive_ip_with_index` and `ip_in_subnet` from `src/addressing.rs`, with
  the identity hash left abstract so every theorem covers every identity and
  collision index. Bit-vector goals are closed by `bv_decide`.
- `lean/AxiomAudit.lean` prints the axioms each theorem depends on.
- `check.sh` builds the Lean project and fails if any theorem depends on
  `sorry` or on an axiom outside the allowlist (`propext`,
  `Classical.choice`, `Quot.sound`, and the per-theorem
  `_native.bv_decide` certificate check).
- `z3/derive_ip_subnet_check.py` states the same address properties as Z3
  bit-vector formulas, as a fast first pass.

## Running

Install Lean with elan (<https://github.com/leanprover/elan>), then:

```sh
formal/check.sh
cd formal/z3 && uv run --with z3-solver python3 -I derive_ip_subnet_check.py
```

## What the addressing model shows

The model follows Rust release-build semantics for `u32 << n` (shift amount
`n & 31`). `parse_cidr` accepts prefixes 0 to 32.

Proved, for every identity and collision index:

- prefixes 1 to 32: `subnet_host_mask` equals the intended mask;
- prefixes 1 to 30: the derived address is inside the subnet and is neither
  the network address nor the TUN gateway;
- /30: only host parts 2 and 3 are reachable, so `assign_ip`, whose loop
  exits only on a free address, can not place a third member.

Counterexamples (properties that fail):

- the broadcast address is assignable (10.88.0.0/24, hash low byte 0xff,
  gives 10.88.0.255);
- /31 and /32: the derived address lies outside the subnet;
- /0: `subnet_host_mask(0)` shifts by 32, which panics in a debug build and
  yields mask 0 in a release build, so every identity derives the same
  address.

## Trust

The Lean theorems are about the model, not the Rust code. The model is a
hand transcription of the functions named above; a change to those functions
needs the matching change here. `bv_decide` adds the Lean compiler to the
trusted base (it checks a SAT certificate with compiled code).
