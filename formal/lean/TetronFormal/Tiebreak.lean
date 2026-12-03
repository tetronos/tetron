import TetronFormal.Addressing

/-!
# Model of `resolve_ip_tiebreak` (`src/membership.rs`)

`resolve_ip_tiebreak` sorts the roster by identity, then re-seats every member
through `assign_ip` into a fresh list. A member `assign_ip` can not place keeps
its stored address: it joins the list if that address is free, otherwise it is
returned separately (`unplaced`, SUBNET-019).

The model takes the roster already sorted by identity (identities are numbers
in that order) and assumes identities are distinct. `hash id index` is the
FNV-1a value of `(identity, index)`, abstract here.
-/

namespace Tetron.Addressing

structure Entry where
  id : Nat
  ip : BitVec 32
  idx : Nat
  deriving DecidableEq, Repr

def Entry.toMember (e : Entry) : Member := { id := e.id, ip := e.ip }

/-- The loop of `resolve_ip_tiebreak` over identity-sorted members. Returns
`(placed, unplaced)`; Rust returns `placed ++ unplaced`. -/
def tiebreakGo (hash : Nat → Nat → BitVec 32) (base p : BitVec 32) :
    List Entry → List Entry → List Entry → List Entry × List Entry
  | placed, unplaced, [] => (placed, unplaced)
  | placed, unplaced, m :: rest =>
    match assignIp (hash m.id) base p (placed.map Entry.toMember) m.id with
    | some (ip, idx) => tiebreakGo hash base p (placed ++ [{ m with ip, idx }]) unplaced rest
    | none =>
      if placed.any (·.ip == m.ip) then
        tiebreakGo hash base p placed (unplaced ++ [m]) rest
      else
        tiebreakGo hash base p (placed ++ [m]) unplaced rest

def tiebreak (hash : Nat → Nat → BitVec 32) (base p : BitVec 32) (sorted : List Entry) :
    List Entry × List Entry :=
  tiebreakGo hash base p [] [] sorted

/-! ## No duplicate addresses among placed members -/

theorem assignIp_free {hash : Nat → BitVec 32} {base p : BitVec 32} {ms : List Member}
    {me : Nat} {ip : BitVec 32} {idx : Nat} (h : assignIp hash base p ms me = some (ip, idx)) :
    heldByOther ms me ip = false := by
  unfold assignIp at h
  split at h
  · simp at h
  · exact (probe_sound hash base p ms me _ _ _ _ h).2.2

private theorem heldByOther_false {ms : List Member} {me : Nat} {ip : BitVec 32}
    (h : heldByOther ms me ip = false) : ∀ q ∈ ms, q.id ≠ me → q.ip ≠ ip := by
  intro q hq hid hip
  have := List.any_eq_false.mp h q hq
  simp_all

theorem tiebreakGo_nodup (hash : Nat → Nat → BitVec 32) (base p : BitVec 32) :
    ∀ (rest placed unplaced : List Entry),
      (placed.map (·.ip)).Nodup →
      (rest.map (·.id)).Nodup →
      (∀ m ∈ rest, ∀ q ∈ placed, q.id ≠ m.id) →
      ((tiebreakGo hash base p placed unplaced rest).1.map (·.ip)).Nodup := by
  intro rest
  induction rest with
  | nil => intro placed unplaced hp _ _; simpa [tiebreakGo] using hp
  | cons m rest ih =>
    intro placed unplaced hp hids hdis
    have hm_notin : m.id ∉ rest.map (·.id) := (List.nodup_cons.mp hids).1
    have hrest : (rest.map (·.id)).Nodup := (List.nodup_cons.mp hids).2
    simp only [tiebreakGo]
    split
    · rename_i ip idx hsome
      have hfree := assignIp_free hsome
      apply ih
      · rw [List.map_append, List.nodup_append]
        refine ⟨hp, by simp, ?_⟩
        intro a ha b hb
        simp at hb
        subst hb
        obtain ⟨q, hq, rfl⟩ := List.mem_map.mp ha
        exact heldByOther_false hfree q.toMember (List.mem_map_of_mem hq)
          (by simpa [Entry.toMember] using hdis m (List.mem_cons_self) q hq)
      · exact hrest
      · intro m' hm' q hq
        rcases List.mem_append.mp hq with hq | hq
        · exact hdis m' (List.mem_cons_of_mem _ hm') q hq
        · simp at hq; subst hq
          intro h; exact hm_notin (h ▸ List.mem_map_of_mem hm')
    · split
      · apply ih _ _ hp hrest
        intro m' hm' q hq; exact hdis m' (List.mem_cons_of_mem _ hm') q hq
      · rename_i _ hany
        apply ih
        · rw [List.map_append, List.nodup_append]
          refine ⟨hp, by simp, ?_⟩
          intro a ha b hb
          simp at hb
          subst hb
          intro h
          obtain ⟨q, hq, hqip⟩ := List.mem_map.mp ha
          exact hany (List.any_eq_true.mpr ⟨q, hq, by simp [hqip, h]⟩)
        · exact hrest
        · intro m' hm' q hq
          rcases List.mem_append.mp hq with hq | hq
          · exact hdis m' (List.mem_cons_of_mem _ hm') q hq
          · simp at hq; subst hq
            intro h; exact hm_notin (h ▸ List.mem_map_of_mem hm')

/-- For any identity-sorted roster with distinct identities, no two members
the tiebreak places share an address (valid prefix or not, full subnet or
not). Members it can not place are returned separately, never dropped. -/
theorem tiebreak_nodup (hash : Nat → Nat → BitVec 32) (base p : BitVec 32) (sorted : List Entry)
    (hids : (sorted.map (·.id)).Nodup) :
    ((tiebreak hash base p sorted).1.map (·.ip)).Nodup :=
  tiebreakGo_nodup hash base p sorted [] [] (by simp) hids (by simp)

theorem tiebreakGo_length (hash : Nat → Nat → BitVec 32) (base p : BitVec 32) :
    ∀ (rest placed unplaced : List Entry),
      (tiebreakGo hash base p placed unplaced rest).1.length +
        (tiebreakGo hash base p placed unplaced rest).2.length =
        placed.length + unplaced.length + rest.length := by
  intro rest
  induction rest with
  | nil => intro _ _; simp [tiebreakGo]
  | cons m rest ih =>
    intro placed unplaced
    simp only [tiebreakGo]
    split
    · rw [ih]; simp; omega
    · split <;> (rw [ih]; simp; omega)

/-- No member is dropped: placed plus unplaced is the whole roster. -/
theorem tiebreak_keeps_all (hash : Nat → Nat → BitVec 32) (base p : BitVec 32)
    (sorted : List Entry) :
    (tiebreak hash base p sorted).1.length + (tiebreak hash base p sorted).2.length =
      sorted.length := by
  simpa [tiebreak] using tiebreakGo_length hash base p sorted [] []

/-! ## Not stable under admission order

Two identities whose index-0 addresses collide. When the higher identity is
admitted first it gets index 0 and the lower one index 1. The tiebreak
re-seats from scratch in identity order and swaps them, although that roster
was valid and free of duplicates. A node never updates its own address from
the roster, so each of the two keeps the address it was admitted with. -/

/-- Hashes for identities 1 (lower) and 2 (higher): both land on host 60 at
index 0, on host 119 at index 1. -/
def collidingHash (_id idx : Nat) : BitVec 32 := if idx = 0 then 60#32 else 119#32

def net24 : BitVec 32 := 0x0a580000#32

/-- Admission in order "higher identity first", with the real `assignIp`. -/
def admittedHigherFirst : List Entry :=
  let hi := assignIp (collidingHash 2) net24 24#32 [] 2
  let lo := assignIp (collidingHash 1) net24 24#32 [{ id := 2, ip := 0x0a58003c#32 }] 1
  match hi, lo with
  | some (ipHi, idxHi), some (ipLo, idxLo) =>
    [{ id := 1, ip := ipLo, idx := idxLo }, { id := 2, ip := ipHi, idx := idxHi }]
  | _, _ => []

theorem admittedHigherFirst_eq :
    admittedHigherFirst =
      [{ id := 1, ip := 0x0a580077#32, idx := 1 }, { id := 2, ip := 0x0a58003c#32, idx := 0 }] := by
  decide

theorem tiebreak_swaps_admitted_roster :
    tiebreak collidingHash net24 24#32 admittedHigherFirst =
      ([{ id := 1, ip := 0x0a58003c#32, idx := 0 }, { id := 2, ip := 0x0a580077#32, idx := 1 }], []) := by
  decide

end Tetron.Addressing
