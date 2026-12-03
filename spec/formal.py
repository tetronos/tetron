from libspec import Requirement

# --------------------------------------------------------------------------
# Requirements: formal verification (FORMAL-*)
# --------------------------------------------------------------------------


class FormalModelsLayout(Requirement):
    """REQUIREMENT-ID: FORMAL-001

    Machine-checked models of tetron core logic live in `formal/`: a Lean 4
    project in `formal/lean` (toolchain pinned in `formal/lean/lean-toolchain`,
    no Mathlib), and Z3 scripts in `formal/z3`.

    - Nothing in `formal/` is part of `cargo build`, `cargo test` or
      `reconcile.py`, so core never needs a Lean toolchain to build or pass
      its gate.
    - `formal/check.sh` builds every model and fails if any theorem depends
      on `sorry` or on an axiom outside the allowlist: Lean's `propext`,
      `Classical.choice`, `Quot.sound`, and `bv_decide`'s per-theorem
      certificate check. `formal/lean/AxiomAudit.lean` lists every theorem.
    - A model is a hand transcription of the Rust functions it names; a change
      to one of those functions needs the matching change in the model in the
      same branch.
    """
    req_id = "FORMAL-001"


class FormalAddressingProofs(Requirement):
    """REQUIREMENT-ID: FORMAL-002

    `formal/lean/TetronFormal/Addressing.lean` models `subnet_host_mask`,
    `parse_overlay_subnet`'s prefix bound, `derive_ip_with_index`,
    `ip_in_subnet` and `assign_ip`, with the identity hash abstract, and
    proves for every identity:

    - the host mask is correct for every prefix (`hostMask_eq_intended`,
      SUBNET-017);
    - every valid overlay prefix leaves at least 5 usable addresses
      (`usable_of_valid`, SUBNET-016);
    - for a valid prefix, an address `assign_ip` returns is the derived
      address at the returned index, inside the subnet, none of network,
      gateway and broadcast, and not held by another identity
      (`assignIp_sound`, SUBNET-018);
    - `assign_ip` errors on a full subnet and probes at most 2^20 times
      (`assignIp_full`, `probes_le`, SUBNET-019).

    The counterexamples on `derive_ip_with_index` alone (/31 and /32 escape
    the subnet, the broadcast address is reachable) stay as the reason for
    those guards.

    Depends on FORMAL-001.
    """
    req_id = "FORMAL-002"


class FormalTiebreakProofs(Requirement):
    """REQUIREMENT-ID: FORMAL-003

    `formal/lean/TetronFormal/Tiebreak.lean` models `resolve_ip_tiebreak`
    (IP-TIEBREAK-001) on an identity-sorted roster with distinct identities
    and proves:

    - placed members never share an address (`tiebreak_nodup`);
    - no member is dropped (`tiebreak_keeps_all`);
    - a roster of valid assignments on distinct addresses comes back
      unchanged, whatever order its members were admitted in
      (`tiebreak_stable`).

    Depends on FORMAL-001.
    """
    req_id = "FORMAL-003"


class FormalDifferentialTest(Requirement):
    """REQUIREMENT-ID: FORMAL-004

    Because the proofs are about the models, `tests/formal_drt_addressing.rs`
    checks the models against the real code: random cases go through
    `derive_ip_with_index`, `assign_ip` and `resolve_ip_tiebreak` and through
    the Lean model's `tetron_drt` executable (FNV-1a hash made concrete), and
    every result must be identical. On the Rust side alone it also requires
    the tiebreak to be independent of input order and idempotent.

    - The tests are `#[ignore]`d, so a plain `cargo test` never needs Lean;
      `formal/drt.sh` builds the executable and runs them.
    - `TETRON_DRT_CASES`, `TETRON_DRT_TIEBREAK_CASES` and `TETRON_DRT_SEED`
      size and seed a run; a failure prints the seed and the differing cases.

    Depends on FORMAL-002, FORMAL-003.
    """
    req_id = "FORMAL-004"


class FormalCiWorkflow(Requirement):
    """REQUIREMENT-ID: FORMAL-005

    `.github/workflows/formal.yml` runs `formal/check.sh` and `formal/drt.sh`
    on pushes to main and pull requests that touch `formal/`,
    `src/addressing.rs`, `src/membership.rs`, the differential test or the
    workflow itself, and on manual dispatch.

    - It is a separate workflow, not a step of `ci.yml` or `reconcile.py`,
      so a Lean outage or toolchain change never blocks unrelated work.
    - The elan installer is fetched from a pinned release tag, not a branch.

    Depends on FORMAL-001, FORMAL-004.
    """
    req_id = "FORMAL-005"


class FormalVerificationDoc(Requirement):
    """REQUIREMENT-ID: FORMAL-006

    `docs/FORMAL_VERIFICATION.md` states for readers outside the project what
    is proved, what is only tested, and what is not covered, with the trust
    base of the proofs and how to run them. A claim there must name the
    theorem or test that backs it, and must not describe a property as proved
    when it is only tested. It is user-facing and must not go stale: no lists
    of defects found or fixed, no version numbers, case counts or timings;
    those details are kept outside the published docs.

    Depends on FORMAL-002, FORMAL-003, FORMAL-004.
    """
    req_id = "FORMAL-006"


class FormalPacketKani(Requirement):
    """REQUIREMENT-ID: FORMAL-007

    `src/packet.rs` handles bytes from the TUN device and from remote peers,
    and the daemon aborts on any panic, so its parsing entry points carry
    Kani bounded proofs (`#[kani::proof]` harnesses in `mod kani_proofs`,
    compiled only under `cfg(kani)`):

    - `parse_packet_info`: for every input of 0 to 80 bytes (every offset the
      parser reads, including a 60-byte IPv4 header plus the TCP flags byte),
      no panic and no arithmetic overflow; a parsed IPv4 packet is at least
      20 bytes, has IHL of at least 5 and a header that fits, and IPv4
      source and destination addresses; a parsed IPv6 packet is at least 40
      bytes with IPv6 addresses; nothing else parses.
    - `ip_checksum`: for every input of 0 to 64 bytes (callers pass 20), no
      panic and no arithmetic overflow. The value it computes is not proved;
      it is tested against a known real-world header.

    The bounds are what Kani checks exhaustively; beyond them these
    properties are tested, not proved. The fragmenters and the IPv6
    reassembler are not covered. `formal/kani` compiles `src/packet.rs`
    alone (by path) so `cargo kani` does not build the rest of tetron; the
    `Formal` workflow runs it on changes to `src/packet.rs` or `formal/`.

    Depends on FORMAL-005.
    """
    req_id = "FORMAL-007"
