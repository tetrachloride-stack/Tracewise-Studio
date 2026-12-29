/- Copyright 2026 Tracewise contributors.
   Dense-key reconciliation for one closed, version-aligned snapshot.
   The adapter maps each unique expected ID to [0, expected) and maps
   any additional ID injectively to [expected, width). No ID leaves it.
   There is no requirement that the observed list be ordered or unique. -/
import Init

namespace Tracewise

abbrev Slot := Bool × Nat

structure Report where
  verdict : Option Bool  -- true means match, false means mismatch
  missing : Nat
  unexpected : Nat
  duplicates : Nat
  deriving DecidableEq

def bump (a : Array Nat) (key : Nat) : Array Nat := a.modify key Nat.succ

theorem tally_aux (keys : List Nat) (a : Array Nat) (k v : Nat)
    (h : a[k]? = some v) :
    (keys.foldl bump a)[k]? = some (v + keys.count k) := by
  induction keys generalizing a v with
  | nil => simp [h]
  | cons i xs ih =>
    rw [List.foldl_cons, List.count_cons]
    by_cases he : i = k
    · subst i
      have hb : (bump a k)[k]? = some (v + 1) := by
        simp [bump, Array.getElem?_modify, h]
      rw [ih _ _ hb]
      simp
      omega
    · have hb : (bump a i)[k]? = some v := by
        simp [bump, Array.getElem?_modify, he, h]
      rw [ih _ _ hb]
      simp [he]

def ledger (expected width : Nat) (observed : List Nat) : List Slot :=
  let freq := observed.foldl bump (Array.replicate width 0)
  (List.range width).map (fun i => (decide (i < expected), freq[i]?.getD 0))

theorem ledger_exact (expected width : Nat) (observed : List Nat) :
    ledger expected width observed =
      (List.range width).map (fun i => (decide (i < expected), observed.count i)) := by
  apply List.map_congr_left
  intro i hi
  have hz : (Array.replicate width 0 : Array Nat)[i]? = some 0 := by
    simp [List.mem_range.mp hi]
  simp [tally_aux observed _ _ _ hz]

def checked (xs : List Slot) : Report where
  verdict := some (xs.all fun s => s.2 == if s.1 then 1 else 0)
  missing := xs.countP (fun s => s.1 && s.2 == 0)
  unexpected := xs.countP (fun s => !s.1 && s.2 != 0)
  duplicates := (xs.map (fun s => s.2 - 1)).sum

def inspect (batch : Option (Nat × Nat × List Nat)) : Report :=
  match batch with
  | none => ⟨none, 0, 0, 0⟩
  | some (e, w, ids) => checked (ledger e w ids)

theorem counts_exact (e w : Nat) (ids : List Nat) :
    let r := inspect (some (e, w, ids))
    r.missing = (List.range w).countP (fun k => decide (k < e) && ids.count k == 0) ∧
    r.unexpected = (List.range w).countP (fun k => !(decide (k < e)) && ids.count k != 0) ∧
    r.duplicates = ((List.range w).map fun k => ids.count k - 1).sum := by
  simp [inspect, checked, ledger_exact, List.countP_map, List.map_map, Function.comp_def]

/-- No duplicate or unrelated ID can hide an omission, even if totals agree. -/
theorem match_iff_exact (e w : Nat) (ids : List Nat)
    (he : e ≤ w) (hw : ∀ k ∈ ids, k < w) :
    (inspect (some (e, w, ids))).verdict = some true ↔
      ∀ k, ids.count k = if k < e then 1 else 0 := by
  simp only [inspect, checked, ledger_exact, Option.some.injEq, List.all_map,
    List.all_eq_true, Function.comp_apply, List.mem_range, beq_iff_eq, decide_eq_true_eq]
  constructor
  · intro h k
    by_cases hk : k < w
    · exact h k hk
    · have absent : k ∉ ids := fun hm => hk (hw k hm)
      have outside : ¬k < e := by omega
      simp [outside, List.count_eq_zero.mpr absent]
  · intro h k _
    exact h k

theorem incomplete_abstains : (inspect none).verdict = none := rfl

/-- Any classifier sound whenever it commits must return unknown if two
    possible worlds yield the same evidence and opposite labels. -/
theorem ambiguity_forces_abstention {World Evidence : Type}
    (observe : World → Evidence) (label : World → Bool)
    (classify : Evidence → Option Bool)
    (sound : ∀ w b, classify (observe w) = some b → label w = b)
    (a b : World) (same : observe a = observe b) (diff : label a ≠ label b) :
    classify (observe a) = none := by
  cases h : classify (observe a) with
  | none => rfl
  | some v =>
    have hb : classify (observe b) = some v := same ▸ h
    exact False.elim (diff ((sound a v h).trans (sound b v hb).symm))

example : inspect (some (3, 3, [0, 0, 2])) = ⟨some false, 1, 0, 1⟩ := by decide
example : inspect (some (1, 3, [1, 2, 1, 2])) = ⟨some false, 1, 2, 2⟩ := by decide
example : inspect (some (3, 3, [2, 1, 0])) = ⟨some true, 0, 0, 0⟩ := by decide
example : inspect (some (0, 0, [])) = ⟨some true, 0, 0, 0⟩ := by decide

def printReport (r : Report) : IO Unit := do
  let decision := match r.verdict with
    | some true => "match"
    | some false => "mismatch"
    | none => "unknown"
  IO.println s!"TW1 {Lean.versionString} {decision} {r.missing} {r.unexpected} {r.duplicates}"

end Tracewise

/-- Input is one ASCII line, either "?" or "expected width observedID ...".
    Untrusted data never becomes Lean source. Fail closed on out-of-range keys. -/
def main : IO UInt32 := do
  let line := (← (← IO.getStdin).getLine).trimAscii.toString
  if line == "?" then
    Tracewise.printReport (Tracewise.inspect none)
    return 0
  let some (e :: w :: ids) := (line.splitOn " ").mapM String.toNat?
    | return 2
  if e > w || w > 500000 || ids.length > 500000 || !ids.all (fun i => i < w) then
    return 2
  Tracewise.printReport (Tracewise.inspect (some (e, w, ids)))
  return 0
