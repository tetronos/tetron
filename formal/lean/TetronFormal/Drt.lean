import TetronFormal.Tiebreak

/-!
# Differential-testing driver

Runs the Lean model on cases written by `tests/formal_drt_addressing.rs` and
prints one result line per case, for the Rust side to compare against the real
functions. Unlike the proofs, the identity hash is concrete here: FNV-1a over
the identity string, exactly as `derive_ip_with_index` computes it, so the
comparison covers the hash too.

Input lines (space separated, numbers in decimal):

- `D <identity> <index> <base> <prefix>` prints the derived address.
- `A <identity> <base> <prefix> <me> <n> <id_1> <ip_1> ... <id_n> <ip_n>`
  prints `<ip> <index>` or `ERR`. Member ids are numbers; `me` is the id of
  the identity being placed (0 when it is not a member).
- `T <base> <prefix> <n> <rank_1> <identity_1> <ip_1> <idx_1> ...` runs the
  tiebreak model on the roster (in any order; it sorts by rank, the identity's
  position in byte order) and prints `<rank>:<ip>:<idx>` for every member it
  returns, placed and unplaced, sorted.
-/

namespace Tetron.Addressing.Drt

/-- FNV-1a over UTF-8 bytes, as in `derive_ip_with_index`. -/
def fnv1a (s : String) : BitVec 32 :=
  s.toUTF8.foldl (fun h b => (h ^^^ BitVec.ofNat 32 b.toNat) * 16777619#32) 2166136261#32

/-- `format!("{identity}{index}")` for index > 0, the identity alone for 0. -/
def hashAt (identity : String) (index : Nat) : BitVec 32 :=
  fnv1a (if index = 0 then identity else identity ++ toString index)

def bv (n : Nat) : BitVec 32 := BitVec.ofNat 32 n

partial def readMembers : Nat → List String → Option (List Member)
  | 0, _ => some []
  | n + 1, i :: ip :: rest => do
    let m : Member := { id := ← i.toNat?, ip := bv (← ip.toNat?) }
    let ms ← readMembers n rest
    pure (m :: ms)
  | _, _ => none

partial def readEntries : Nat → List String → Option (List (Entry × String))
  | 0, _ => some []
  | n + 1, r :: ident :: ip :: idx :: rest => do
    let e : Entry := { id := ← r.toNat?, ip := bv (← ip.toNat?), idx := ← idx.toNat? }
    let es ← readEntries n rest
    pure ((e, ident) :: es)
  | _, _ => none

def entryLe (a b : Entry) : Bool :=
  a.id < b.id || (a.id == b.id &&
    (a.ip.toNat < b.ip.toNat || (a.ip.toNat == b.ip.toNat && a.idx ≤ b.idx)))

def runTiebreak (base p : Nat) (es : List (Entry × String)) : String :=
  let ident (id : Nat) : String := match es.find? (·.1.id == id) with
    | some (_, s) => s
    | none => ""
  let sorted := (es.map (·.1)).mergeSort (fun a b => a.id ≤ b.id)
  let (placed, unplaced) := tiebreak (fun id idx => hashAt (ident id) idx) (bv base) (bv p) sorted
  let out := (placed ++ unplaced).mergeSort entryLe
  " ".intercalate (out.map fun e => s!"{e.id}:{e.ip.toNat}:{e.idx}")

def runLine (line : String) : String :=
  match line.splitOn " " with
  | ["D", identity, index, base, p] =>
    match index.toNat?, base.toNat?, p.toNat? with
    | some i, some b, some p => toString (deriveIp (hashAt identity i) (bv b) (bv p)).toNat
    | _, _, _ => "BADLINE"
  | "A" :: identity :: base :: p :: me :: n :: rest =>
    match base.toNat?, p.toNat?, me.toNat?, n.toNat? with
    | some b, some p, some me, some n =>
      match readMembers n rest with
      | some ms =>
        match assignIp (hashAt identity) (bv b) (bv p) ms me with
        | some (ip, idx) => s!"{ip.toNat} {idx}"
        | none => "ERR"
      | none => "BADLINE"
    | _, _, _, _ => "BADLINE"
  | "T" :: base :: p :: n :: rest =>
    match base.toNat?, p.toNat?, n.toNat? with
    | some b, some p, some n =>
      match readEntries n rest with
      | some es => runTiebreak b p es
      | none => "BADLINE"
    | _, _, _ => "BADLINE"
  | _ => "BADLINE"

partial def loop (stdin : IO.FS.Stream) (stdout : IO.FS.Stream) : IO Unit := do
  let line ← stdin.getLine
  if line.isEmpty then return
  stdout.putStrLn (runLine (line.replace "\n" ""))
  loop stdin stdout

end Tetron.Addressing.Drt

def main : IO Unit := do
  Tetron.Addressing.Drt.loop (← IO.getStdin) (← IO.getStdout)
