import TetronFormal.Addressing

/-!
# Model of `resolve_ip_tiebreak` (`src/membership.rs`)

`resolve_ip_tiebreak` sorts the roster by identity, then works in two passes
(IP-TIEBREAK-001). The keep pass keeps a member as stored when its address is
the one its collision index derives, a usable host address of the subnet, and
not already kept by a lower identity. The re-seat pass places the remaining
members through `assign_ip`, lowest identity first; a member `assign_ip` can
not place keeps its stored address: it joins the list if that address is free,
otherwise it is returned separately (`unplaced`, SUBNET-019).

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

/-- The stored assignment is valid: the address its collision index derives,
and a usable host address of the subnet. -/
def validStored (hash : Nat → Nat → BitVec 32) (base p : BitVec 32) (e : Entry) : Bool :=
  e.ip == deriveIp (hash e.id e.idx) base p && isUsableHost base p e.ip

/-- The keep pass: `(kept, reseat)`. -/
def keepGo (hash : Nat → Nat → BitVec 32) (base p : BitVec 32) :
    List Entry → List Entry → List Entry → List Entry × List Entry
  | kept, reseat, [] => (kept, reseat)
  | kept, reseat, m :: rest =>
    if validStored hash base p m && !kept.any (·.ip == m.ip) then
      keepGo hash base p (kept ++ [m]) reseat rest
    else
      keepGo hash base p kept (reseat ++ [m]) rest

/-- The re-seat pass of `resolve_ip_tiebreak`, starting from the kept members.
Returns `(placed, unplaced)`; Rust returns `placed ++ unplaced`. -/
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
  let (kept, reseat) := keepGo hash base p [] [] sorted
  tiebreakGo hash base p kept [] reseat

/-! ## The keep pass -/

theorem keepGo_perm (hash : Nat → Nat → BitVec 32) (base p : BitVec 32) :
    ∀ (rest kept reseat : List Entry),
      ((keepGo hash base p kept reseat rest).1 ++ (keepGo hash base p kept reseat rest).2).Perm
        (kept ++ reseat ++ rest) := by
  intro rest
  induction rest with
  | nil => intro kept reseat; simp [keepGo]
  | cons m rest ih =>
    intro kept reseat
    simp only [keepGo]
    split
    · refine (ih _ _).trans ?_
      simp only [List.append_assoc, List.singleton_append]
      exact List.Perm.append_left kept (List.perm_middle.symm)
    · refine (ih _ _).trans ?_
      simp [List.append_assoc]

theorem keepGo_kept_nodup (hash : Nat → Nat → BitVec 32) (base p : BitVec 32) :
    ∀ (rest kept reseat : List Entry), (kept.map (·.ip)).Nodup →
      ((keepGo hash base p kept reseat rest).1.map (·.ip)).Nodup := by
  intro rest
  induction rest with
  | nil => intro kept reseat h; simpa [keepGo] using h
  | cons m rest ih =>
    intro kept reseat h
    simp only [keepGo]
    split
    · rename_i hc
      apply ih
      rw [List.map_append, List.nodup_append]
      refine ⟨h, by simp, ?_⟩
      intro a ha b hb
      simp at hb
      subst hb
      intro hab
      obtain ⟨q, hq, hqip⟩ := List.mem_map.mp ha
      simp only [Bool.and_eq_true, Bool.not_eq_true'] at hc
      have := List.any_eq_false.mp hc.2 q hq
      simp_all
    · exact ih _ _ h

/-- A roster whose members are all valid and on distinct addresses is kept
whole by the keep pass. -/
theorem keepGo_keeps_valid (hash : Nat → Nat → BitVec 32) (base p : BitVec 32) :
    ∀ (rest kept : List Entry),
      (∀ m ∈ rest, validStored hash base p m = true) →
      ((kept ++ rest).map (·.ip)).Nodup →
      keepGo hash base p kept [] rest = (kept ++ rest, []) := by
  intro rest
  induction rest with
  | nil => intro kept _ _; simp [keepGo]
  | cons m rest ih =>
    intro kept hv hn
    simp only [keepGo]
    have hm : validStored hash base p m = true := hv m (List.mem_cons_self)
    have hfree : kept.any (·.ip == m.ip) = false := by
      apply List.any_eq_false.mpr
      intro q hq hqm
      rw [List.map_append, List.nodup_append] at hn
      have := hn.2.2 q.ip (List.mem_map_of_mem hq) m.ip (by simp)
      simp_all
    simp only [hm, hfree, Bool.not_false, Bool.and_self, ite_true]
    have := ih (kept ++ [m]) (fun x hx => hv x (List.mem_cons_of_mem _ hx))
      (by simpa [List.append_assoc] using hn)
    simpa [List.append_assoc] using this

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
    ((tiebreak hash base p sorted).1.map (·.ip)).Nodup := by
  unfold tiebreak
  have hperm := keepGo_perm hash base p sorted [] []
  simp only [List.nil_append, List.append_nil] at hperm
  have hids' : (((keepGo hash base p [] [] sorted).1 ++ (keepGo hash base p [] [] sorted).2).map
      (·.id)).Nodup := (hperm.map _).nodup_iff.mpr hids
  rw [List.map_append, List.nodup_append] at hids'
  apply tiebreakGo_nodup
  · exact keepGo_kept_nodup hash base p sorted [] [] (by simp)
  · exact hids'.2.1
  · intro m hm q hq hqm
    exact hids'.2.2 q.id (List.mem_map_of_mem hq) m.id (List.mem_map_of_mem hm) hqm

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
  have hp := (keepGo_perm hash base p sorted [] []).length_eq
  unfold tiebreak
  rcases h : keepGo hash base p [] [] sorted with ⟨kept, reseat⟩
  rw [h] at hp
  simp only
  rw [tiebreakGo_length]
  simp at hp ⊢
  omega

/-- IP-TIEBREAK-001: a roster whose members all hold valid stored assignments
on distinct addresses comes back exactly as it was, whatever order the
members were admitted in. -/
theorem tiebreak_stable (hash : Nat → Nat → BitVec 32) (base p : BitVec 32) (sorted : List Entry)
    (hv : ∀ m ∈ sorted, validStored hash base p m = true) (hn : (sorted.map (·.ip)).Nodup) :
    tiebreak hash base p sorted = (sorted, []) := by
  unfold tiebreak
  rw [show keepGo hash base p [] [] sorted = (sorted, []) by
    simpa using keepGo_keeps_valid hash base p sorted [] hv (by simpa using hn)]
  simp [tiebreakGo]

/-! ## Worked example: admission order no longer matters

Two identities whose index-0 addresses collide. When the higher identity is
admitted first it gets index 0 and the lower one index 1. The tiebreak keeps
that valid roster as it is (before IP-TIEBREAK-001 it swapped the two). -/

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

theorem tiebreak_keeps_admitted_roster :
    tiebreak collidingHash net24 24#32 admittedHigherFirst = (admittedHigherFirst, []) := by
  decide

/-- Two members on one valid address: the lower identity keeps it, the higher
one is re-seated to index 1. -/
theorem tiebreak_duplicate_lower_keeps :
    tiebreak collidingHash net24 24#32
        [{ id := 1, ip := 0x0a58003c#32, idx := 0 }, { id := 2, ip := 0x0a58003c#32, idx := 0 }] =
      ([{ id := 1, ip := 0x0a58003c#32, idx := 0 }, { id := 2, ip := 0x0a580077#32, idx := 1 }], []) := by
  decide

end Tetron.Addressing
