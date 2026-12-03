import Std.Tactic.BVDecide

/-!
# Model of `src/addressing.rs` IPv4 derivation

A hand-written model of `subnet_host_mask`, `derive_ip_with_index` and
`ip_in_subnet`. The FNV-1a hash of the identity is left abstract (`hash`),
so every theorem below holds for every identity and every collision index.

Shift semantics follow a Rust release build: `u32 << n` with overflow checks
off uses `n & 31` as the shift amount. A debug build panics instead when
`n >= 32`, which only `prefix = 0` reaches.

Prefix lengths are `BitVec 32` constrained to `p ≤ 32`, matching what
`parse_cidr` accepts.
-/

namespace Tetron.Addressing

/-- `subnet_host_mask(prefix)`, release-build shift semantics. -/
def hostMask (p : BitVec 32) : BitVec 32 :=
  if p ≥ 32#32 then 0#32 else (1#32 <<< ((32#32 - p) &&& 31#32)) - 1#32

/-- The host-bit mask the code intends: the low `32 - p` bits set. -/
def intendedHostMask (p : BitVec 32) : BitVec 32 :=
  if p ≥ 32#32 then 0#32 else (1#32 <<< (32#32 - p)) - 1#32

/-- Host part of `derive_ip_with_index`: low hash bits, with 0 and 1 bumped
to 2 and 3 (network address and TUN gateway are reserved). -/
def hostPart (hash mask : BitVec 32) : BitVec 32 :=
  let hb := hash &&& mask
  if hb ≤ 1#32 then hb + 2#32 else hb

/-- `derive_ip_with_index(identity, index, (base, p))` with `hash` the FNV-1a
value of the identity string (plus index). -/
def deriveIp (hash base p : BitVec 32) : BitVec 32 :=
  let m := hostMask p
  (base &&& ~~~m) ||| hostPart hash m

/-- Network address of a subnet. -/
def network (base p : BitVec 32) : BitVec 32 := base &&& ~~~(hostMask p)

/-- Broadcast address of a subnet (all host bits set). -/
def broadcast (base p : BitVec 32) : BitVec 32 := network base p ||| hostMask p

/-- `ip_in_subnet(ip, (base, p))`. -/
def ipInSubnet (ip base p : BitVec 32) : Prop :=
  ip &&& ~~~(hostMask p) = network base p

/-! ## Properties that hold -/

/-- The release-build mask equals the intended mask for every prefix except 0. -/
theorem hostMask_eq_intended (p : BitVec 32) (h1 : 1#32 ≤ p) (h2 : p ≤ 32#32) :
    hostMask p = intendedHostMask p := by
  unfold hostMask intendedHostMask
  bv_decide

/-- For prefixes 1 to 30 the derived address lies inside the subnet. -/
theorem deriveIp_in_subnet (hash base p : BitVec 32) (h1 : 1#32 ≤ p) (h2 : p ≤ 30#32) :
    ipInSubnet (deriveIp hash base p) base p := by
  unfold ipInSubnet deriveIp network hostPart hostMask
  bv_decide

/-- For prefixes 1 to 30 the derived address is never the network address. -/
theorem deriveIp_ne_network (hash base p : BitVec 32) (h1 : 1#32 ≤ p) (h2 : p ≤ 30#32) :
    deriveIp hash base p ≠ network base p := by
  unfold deriveIp network hostPart hostMask
  bv_decide

/-- For prefixes 1 to 30 the derived address is never the TUN gateway. -/
theorem deriveIp_ne_gateway (hash base p : BitVec 32) (h1 : 1#32 ≤ p) (h2 : p ≤ 30#32) :
    deriveIp hash base p ≠ network base p + 1#32 := by
  unfold deriveIp network hostPart hostMask
  bv_decide

/-- In a /30 only host parts 2 and 3 are reachable, for every identity and
every collision index. So at most two members fit, and `assign_ip`, whose
loop only exits on a free address, never terminates for a third member. -/
theorem hostPart_slash30 (hash : BitVec 32) :
    hostPart hash (hostMask 30#32) = 2#32 ∨ hostPart hash (hostMask 30#32) = 3#32 := by
  unfold hostPart hostMask
  bv_decide

/-! ## Counterexamples: properties that fail (each is a concrete input) -/

/-- The broadcast address is assignable: 10.88.0.0/24 with hash low byte 0xff
gives 10.88.0.255. -/
theorem broadcast_assignable :
    deriveIp 0xff#32 0x0a580000#32 24#32 = broadcast 0x0a580000#32 24#32 := by
  decide

/-- /31 escapes the subnet: 10.88.0.0/31 with hash 0 gives 10.88.0.2. -/
theorem slash31_escapes :
    ¬ ipInSubnet (deriveIp 0#32 0x0a580000#32 31#32) 0x0a580000#32 31#32 := by
  unfold ipInSubnet
  decide

/-- /32 escapes the subnet: 10.88.0.0/32 gives 10.88.0.2 for every hash. -/
theorem slash32_escapes (hash : BitVec 32) :
    ¬ ipInSubnet (deriveIp hash 0x0a580000#32 32#32) 0x0a580000#32 32#32 := by
  unfold ipInSubnet deriveIp network hostPart hostMask
  bv_decide

/-- /0: the release-build mask is 0 instead of all ones. -/
theorem slash0_mask_wrong : hostMask 0#32 = 0#32 ∧ intendedHostMask 0#32 = 0xffffffff#32 := by
  decide

/-- /0: so every identity derives the same address (base | 2), and a second
member sends `assign_ip` into its unbounded loop. -/
theorem slash0_all_collide (hash base : BitVec 32) :
    deriveIp hash base 0#32 = base ||| 2#32 := by
  unfold deriveIp hostPart hostMask
  bv_decide

end Tetron.Addressing
