import Std.Tactic.BVDecide

/-!
# Model of `src/addressing.rs` IPv4 derivation and assignment

A hand-written model of `subnet_host_mask`, `parse_overlay_subnet`'s prefix
bound, `derive_ip_with_index`, `ip_in_subnet` and `assign_ip`. The FNV-1a hash
of `(identity, collision index)` is left abstract: a single `hash` value for
`derive_ip_with_index`, a function `hash : Nat → BitVec 32` from collision
index to hash for `assign_ip`. So every theorem holds for every identity.

Prefix lengths are `BitVec 32` constrained to `p ≤ 32`, matching what
`parse_cidr` accepts; new subnets are further bounded to `1..=29` by
`parse_overlay_subnet` (SUBNET-016).
-/

namespace Tetron.Addressing

/-! ## Definitions mirroring the Rust code -/

/-- `subnet_host_mask(prefix)`: `u32::MAX >> prefix`, 0 from /32 on (SUBNET-017). -/
def hostMask (p : BitVec 32) : BitVec 32 :=
  if p ≥ 32#32 then 0#32 else 0xffffffff#32 >>> p

/-- The mask by definition: the low `32 - p` bits set. -/
def intendedHostMask (p : BitVec 32) : BitVec 32 :=
  if p ≥ 32#32 then 0#32 else (1#32 <<< (32#32 - p)) - 1#32

/-- `MAX_OVERLAY_PREFIX` and the bound `parse_overlay_subnet` enforces. -/
def maxOverlayPrefix : BitVec 32 := 29#32

def validOverlayPrefix (p : BitVec 32) : Prop := 1#32 ≤ p ∧ p ≤ maxOverlayPrefix

/-- Host part of `derive_ip_with_index`: low hash bits, with 0 and 1 bumped
to 2 and 3 (network address and TUN gateway are reserved). -/
def hostPart (hash mask : BitVec 32) : BitVec 32 :=
  let hb := hash &&& mask
  if hb ≤ 1#32 then hb + 2#32 else hb

/-- `derive_ip_with_index` with `hash` the FNV-1a value of the identity string
(plus index). Unchanged by SUBNET-016..019. -/
def deriveIp (hash base p : BitVec 32) : BitVec 32 :=
  let m := hostMask p
  (base &&& ~~~m) ||| hostPart hash m

def network (base p : BitVec 32) : BitVec 32 := base &&& ~~~(hostMask p)

def gateway (base p : BitVec 32) : BitVec 32 := network base p + 1#32

def broadcast (base p : BitVec 32) : BitVec 32 := network base p ||| hostMask p

/-- `ip_in_subnet(ip, (base, p))`. -/
def ipInSubnet (ip base p : BitVec 32) : Prop :=
  ip &&& ~~~(hostMask p) = network base p

/-- A roster member, identity abstracted to a number. -/
structure Member where
  id : Nat
  ip : BitVec 32

/-- `members.get_by_ip(ip)` is held by a different identity. -/
def heldByOther (ms : List Member) (me : Nat) (ip : BitVec 32) : Bool :=
  ms.any fun m => m.id != me && m.ip == ip

/-- In the subnet, host part in `2..mask` (not network, gateway, broadcast). -/
def isUsableHost (base p ip : BitVec 32) : Bool :=
  ip &&& ~~~(hostMask p) == network base p &&
    (2#32 ≤ (ip &&& hostMask p) && (ip &&& hostMask p) < hostMask p)

/-- `usable` in `assign_ip`: `u64::from(mask).saturating_sub(2)`. -/
def usable (p : BitVec 32) : Nat := (hostMask p).toNat - 2

/-- `held` in `assign_ip`: other identities on a usable address. -/
def heldCount (ms : List Member) (me : Nat) (base p : BitVec 32) : Nat :=
  (ms.filter fun m => m.id != me && isUsableHost base p m.ip).length

/-- `probes` in `assign_ip`: 64 per usable address, at most 2^20. -/
def probes (p : BitVec 32) : Nat := min (usable p * 64) (2 ^ 20)

/-- The probing loop of `assign_ip`, `for index in 0..probes`. Structural
recursion on `fuel` is the termination argument. -/
def probe (hash : Nat → BitVec 32) (base p : BitVec 32) (ms : List Member) (me : Nat) :
    Nat → Nat → Option (BitVec 32 × Nat)
  | 0, _ => none
  | fuel + 1, idx =>
    let ip := deriveIp (hash idx) base p
    if ip == broadcast base p || heldByOther ms me ip then
      probe hash base p ms me fuel (idx + 1)
    else
      some (ip, idx)

/-- `assign_ip(members, identity, (base, p))`; `none` is the error result. -/
def assignIp (hash : Nat → BitVec 32) (base p : BitVec 32) (ms : List Member) (me : Nat) :
    Option (BitVec 32 × Nat) :=
  if heldCount ms me base p ≥ usable p then none else probe hash base p ms me (probes p) 0

/-! ## Mask -/

/-- The mask is correct for every prefix `parse_cidr` accepts, /0 included. -/
theorem hostMask_eq_intended (p : BitVec 32) (h : p ≤ 32#32) :
    hostMask p = intendedHostMask p := by
  unfold hostMask intendedHostMask
  bv_decide

theorem hostMask_zero : hostMask 0#32 = 0xffffffff#32 := by decide

/-! ## Derivation, for every valid overlay prefix -/

theorem deriveIp_in_subnet (hash base p : BitVec 32) (h : validOverlayPrefix p) :
    ipInSubnet (deriveIp hash base p) base p := by
  obtain ⟨h1, h2⟩ := h
  unfold maxOverlayPrefix at h2
  unfold ipInSubnet deriveIp network hostPart hostMask
  bv_decide

theorem deriveIp_ne_network (hash base p : BitVec 32) (h : validOverlayPrefix p) :
    deriveIp hash base p ≠ network base p := by
  obtain ⟨h1, h2⟩ := h
  unfold maxOverlayPrefix at h2
  unfold deriveIp network hostPart hostMask
  bv_decide

theorem deriveIp_ne_gateway (hash base p : BitVec 32) (h : validOverlayPrefix p) :
    deriveIp hash base p ≠ gateway base p := by
  obtain ⟨h1, h2⟩ := h
  unfold maxOverlayPrefix at h2
  unfold deriveIp gateway network hostPart hostMask
  bv_decide

/-! ## Why the prefix bound and the broadcast skip are needed

`derive_ip_with_index` itself is unchanged, so these still hold of it. -/

/-- Derivation alone can land on the broadcast address: 10.88.0.0/24 with hash
low byte 0xff gives 10.88.0.255. `assign_ip` skips it (`assignIp_sound`). -/
theorem deriveIp_can_hit_broadcast :
    deriveIp 0xff#32 0x0a580000#32 24#32 = broadcast 0x0a580000#32 24#32 := by
  decide

/-- /31 escapes the subnet (10.88.0.0/31, hash 0, gives 10.88.0.2). -/
theorem slash31_escapes :
    ¬ ipInSubnet (deriveIp 0#32 0x0a580000#32 31#32) 0x0a580000#32 31#32 := by
  unfold ipInSubnet
  decide

/-- /32 escapes the subnet for every hash. -/
theorem slash32_escapes (hash : BitVec 32) :
    ¬ ipInSubnet (deriveIp hash 0x0a580000#32 32#32) 0x0a580000#32 32#32 := by
  unfold ipInSubnet deriveIp network hostPart hostMask
  bv_decide

/-- /30 has a single usable address. -/
theorem usable_slash30 : usable 30#32 = 1 := by decide

/-- Every valid overlay prefix leaves at least 5 usable addresses (/29). -/
theorem usable_of_valid (p : BitVec 32) (h : validOverlayPrefix p) : 5 ≤ usable p := by
  obtain ⟨h1, h2⟩ := h
  unfold maxOverlayPrefix at h2
  have hm : 7#32 ≤ hostMask p := by
    unfold hostMask
    bv_decide
  rw [BitVec.le_def] at hm
  unfold usable
  simp at hm
  omega

/-! ## Assignment -/

/-- Each address the probing loop returns is the derived address at the
returned index, is not the broadcast address, and is not held by another
identity. -/
theorem probe_sound (hash : Nat → BitVec 32) (base p : BitVec 32) (ms : List Member) (me : Nat) :
    ∀ fuel idx ip i, probe hash base p ms me fuel idx = some (ip, i) →
      ip = deriveIp (hash i) base p ∧ ip ≠ broadcast base p ∧ heldByOther ms me ip = false := by
  intro fuel
  induction fuel with
  | zero => intro idx ip i h; simp [probe] at h
  | succ n ih =>
    intro idx ip i h
    simp only [probe] at h
    split at h
    · exact ih _ _ _ h
    · rename_i hc
      simp only [Option.some.injEq, Prod.mk.injEq] at h
      obtain ⟨rfl, rfl⟩ := h
      simp only [Bool.or_eq_true, beq_iff_eq, not_or, Bool.not_eq_true] at hc
      exact ⟨rfl, hc.1, hc.2⟩

/-- SUBNET-018, SUBNET-019: for a valid overlay prefix, an address `assign_ip`
returns is in the subnet, is none of network, gateway and broadcast, and is
free of other identities. -/
theorem assignIp_sound (hash : Nat → BitVec 32) (base p : BitVec 32) (ms : List Member)
    (me : Nat) (ip : BitVec 32) (i : Nat) (hp : validOverlayPrefix p)
    (h : assignIp hash base p ms me = some (ip, i)) :
    ip = deriveIp (hash i) base p ∧ ipInSubnet ip base p ∧ ip ≠ network base p ∧
      ip ≠ gateway base p ∧ ip ≠ broadcast base p ∧ heldByOther ms me ip = false := by
  unfold assignIp at h
  split at h
  · simp at h
  · obtain ⟨hd, hb, hh⟩ := probe_sound hash base p ms me _ _ _ _ h
    subst hd
    exact ⟨rfl, deriveIp_in_subnet _ _ _ hp, deriveIp_ne_network _ _ _ hp,
      deriveIp_ne_gateway _ _ _ hp, hb, hh⟩

/-- SUBNET-019: a full subnet is an error, not a hang. -/
theorem assignIp_full (hash : Nat → BitVec 32) (base p : BitVec 32) (ms : List Member) (me : Nat)
    (h : usable p ≤ heldCount ms me base p) : assignIp hash base p ms me = none := by
  unfold assignIp
  simp [h]

/-- SUBNET-019: the loop runs at most 2^20 probes. -/
theorem probes_le (p : BitVec 32) : probes p ≤ 2 ^ 20 := Nat.min_le_right _ _

/-- Worked example: an identity whose index 0 hashes to the broadcast address
of 10.88.0.0/24 is placed at index 1 instead. -/
theorem assignIp_skips_broadcast_example :
    assignIp (fun i => if i = 0 then 0xff#32 else 0x10#32) 0x0a580000#32 24#32 [] 0 =
      some (0x0a580010#32, 1) := by
  decide

end Tetron.Addressing
