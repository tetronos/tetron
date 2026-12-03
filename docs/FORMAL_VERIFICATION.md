# Formal verification of tetron

Parts of tetron core are backed by machine-checked proofs written in [Lean 4](https://lean-lang.org). A proof here is not a test that passed on some inputs: it is a theorem that the Lean kernel has checked for every input. This page says exactly what is proved, what is only tested, and what is not covered. Every claim names the theorem or test behind it, and everything lives in [`formal/`](../formal/README.md), so it can be re-checked by anyone (the FORMAL-* requirements in `spec/formal.py`). New to proofs? [About Lean](https://tetronos.github.io/tetron/Tetron_AboutLean.html) explains how they work.

## What is proved

Overlay address assignment, [`formal/lean/TetronFormal/Addressing.lean`](../formal/lean/TetronFormal/Addressing.lean). The identity hash is left abstract, so each theorem holds for every node identity and every collision index.

| Property | Theorem | Rust code |
|---|---|---|
| The host mask is correct for every prefix /0 to /32 | `hostMask_eq_intended` | `subnet_host_mask` |
| Every allowed overlay prefix (/1 to /29) leaves at least 5 usable addresses | `usable_of_valid` | `parse_overlay_subnet` |
| A derived address lies inside its subnet and is never the network or gateway address | `deriveIp_in_subnet`, `deriveIp_ne_network`, `deriveIp_ne_gateway` | `derive_ip_with_index` |
| An address handed to a joining node is inside the subnet, is not the network, gateway or broadcast address, and is not held by another node | `assignIp_sound` | `assign_ip` |
| Assigning an address in a full subnet is an error, never a hang, and takes at most 2^20 attempts | `assignIp_full`, `probes_le` | `assign_ip` |

Roster tiebreak, [`formal/lean/TetronFormal/Tiebreak.lean`](../formal/lean/TetronFormal/Tiebreak.lean). Every node runs this on the signed roster it applies, so all nodes agree on the address map.

| Property | Theorem | Rust code |
|---|---|---|
| No two members are placed on the same address, for any roster, prefix or fill level | `tiebreak_nodup` | `resolve_ip_tiebreak` |
| No member is dropped | `tiebreak_keeps_all` | `resolve_ip_tiebreak` |
| A valid roster comes back unchanged, whatever order its members joined in | `tiebreak_stable` | `resolve_ip_tiebreak` |

Packet parsing, [`src/packet.rs`](../src/packet.rs) (`mod kani_proofs`). These are bounded proofs by [Kani](https://model-checking.github.io/kani/), a model checker that works on the Rust code itself, not on a transcription. Within the stated input length, every possible byte sequence is checked. tetron reads these bytes from the TUN device and from remote peers, and the daemon stops on any panic, so a panic here would be a remote crash.

| Property | Harness | Rust code |
|---|---|---|
| For every input of 0 to 80 bytes: no panic and no arithmetic overflow; a parsed IPv4 packet has a valid header length that fits the input; a parsed IPv6 packet is at least 40 bytes; nothing else parses | `parse_packet_info_any_input` | `parse_packet_info` |
| For every input of 0 to 64 bytes: no panic and no arithmetic overflow | `ip_checksum_any_input` | `ip_checksum` |

80 bytes reaches every offset the parser reads (a 60-byte IPv4 header plus the TCP flags byte). The value `ip_checksum` computes is tested against a real-world header, not proved.

## What is tested, not proved

The theorems are about a model: a Lean transcription of the Rust functions above. The differential test [`tests/formal_drt_addressing.rs`](../tests/formal_drt_addressing.rs) checks the model against the real code. Random cases (every prefix /0 to /32, weighted toward small and nearly full subnets, rosters built by real admissions or arbitrary ones with out-of-subnet and duplicate addresses) go through the real functions and through the model, with the real FNV-1a identity hash, and every result must be identical. On the Rust side alone it also checks that the tiebreak does not depend on input order and that applying it twice changes nothing. Deliberately introduced faults on either side make it fail, which shows it can detect divergence. This approach follows the one AWS describes for Cedar ([How We Built Cedar: A Verification-Guided Approach](https://arxiv.org/abs/2407.01688)).

The [`Formal` workflow](../.github/workflows/formal.yml) re-checks every proof, runs the differential test and runs the Kani proofs on each change to these files.

## What is not covered

- The link between model and code is tested, not proved. A model is a hand transcription, so a divergence the random cases never hit would go unnoticed.
- Kani proofs are bounded: beyond the input lengths stated above, those properties are tested, not proved.
- Only the functions listed above are covered. The rest of tetron (the network protocol between coordinators, roster publication and reconvergence, packet fragmentation, reassembly and forwarding, transports, the CLI, the operating-system integration) is covered by unit tests and the VM test suite, not by proofs.
- Properties that depend on several nodes over time, such as the whole network converging on one roster, are not proved.

## Trust base

A proof is as trustworthy as the checker and the axioms it rests on. `formal/check.sh` fails if any theorem depends on `sorry` (an unfinished proof) or on an axiom outside this list: Lean's standard `propext`, `Classical.choice` and `Quot.sound`, and the certificate check of `bv_decide`. `bv_decide` proves bit-vector facts with a SAT solver and has Lean check the solver's certificate with compiled code, which adds the Lean compiler to the trusted base ([Lean `bv_decide` documentation](https://lean-lang.org/doc/api/Lean/Elab/Tactic/BVDecide.html)). Kani proofs rest on Kani's translation of Rust and on the CBMC model checker ([Kani documentation](https://model-checking.github.io/kani/)). The Z3 scripts in `formal/z3` were used for exploration and back no claim on this page.

## When a proof fails

A property that can not be proved points either at a defect in the code or at a gap in the model. A defect is fixed like any other change in tetron: a requirement in `spec/`, tests that fail before the fix and pass after it, and an entry in the changelog. The model is then updated so the property is proved for the fixed code, and from then on CI keeps it proved.

## Running it

```sh
# Lean 4 via elan: https://github.com/leanprover/elan
formal/check.sh    # build every proof, audit axioms
formal/drt.sh      # differential test against the real code
# Kani: https://model-checking.github.io/kani/install-guide.html
cd formal/kani && cargo kani   # bounded proofs of src/packet.rs
```

`formal/drt.sh` reads `TETRON_DRT_CASES`, `TETRON_DRT_TIEBREAK_CASES` and `TETRON_DRT_SEED` to size and seed a run. See [`formal/README.md`](../formal/README.md) for the layout.

## References

- Lean 4: <https://lean-lang.org>
- Lean `bv_decide`: <https://lean-lang.org/doc/api/Lean/Elab/Tactic/BVDecide.html>
- Kani Rust Verifier: <https://model-checking.github.io/kani/>
- Verification-guided development at AWS (Cedar): <https://arxiv.org/abs/2407.01688>
