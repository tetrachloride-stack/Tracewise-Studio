import Init

namespace Tracewise.StudioGate25

/-- Host assigns positive indices to source rows and model choices.
    Zero means an unknown row. No logs or model text enter this program. -/
structure Review where
  incident : Bool
  nativeProofs : Bool
  typedPlan : Bool
  readOnly : Bool
  hasClaim : Bool
  claimBound : Bool
  selectedIndex : Nat
  permittedIndices : List Nat
  citations : List Nat
  retrieved : List Nat

def known (available : List Nat) (index : Nat) : Bool :=
  index != 0 && available.contains index

def supported (r : Review) : Bool :=
  r.hasClaim && r.claimBound && known r.permittedIndices r.selectedIndex

def cited (r : Review) : Bool :=
  !r.citations.isEmpty && r.citations.all (known r.retrieved)

def eligible (r : Review) : Bool :=
  r.incident && r.nativeProofs && r.typedPlan && r.readOnly &&
    cited r && r.claimBound && (!r.hasClaim || supported r)

def authorize (r : Review) (current human : Bool) : Bool :=
  eligible r && current && human

theorem unsupportedClaimBlocks {r : Review} (claim : r.hasClaim = true)
    (unsupported : supported r = false) : eligible r = false := by
  simp [eligible, claim, unsupported]

theorem forgedSelectionBlocks {r : Review} (claim : r.hasClaim = true)
    (unknown : known r.permittedIndices r.selectedIndex = false) : eligible r = false := by
  simp [eligible, supported, claim, unknown]

theorem missingProofBlocks {r : Review} (missing : r.nativeProofs = false)
    (current human : Bool) : authorize r current human = false := by
  simp [authorize, eligible, missing]

theorem noModelOnlyApproval {r : Review} (untyped : r.typedPlan = false)
    (current human : Bool) : authorize r current human = false := by
  simp [authorize, eligible, untyped]

theorem everyCitationIsRetrieved {r : Review} (ok : eligible r = true)
    {id : Nat} (member : id ∈ r.citations) : known r.retrieved id = true := by
  simp only [eligible, cited, Bool.and_eq_true] at ok
  exact List.all_eq_true.mp ok.1.1.2.2 id member

theorem approvalIsCurrentAndHuman {r : Review} {current human : Bool}
    (ok : authorize r current human = true) :
    eligible r = true ∧ current = true ∧ human = true := by
  simp only [authorize, Bool.and_eq_true] at ok
  exact ⟨ok.1.1, ok.1.2, ok.2⟩

private def bit : Char → Option Bool
  | '1' => some true
  | '0' => some false
  | _ => none

private def indices (text : String) : Option (List Nat) :=
  if text == "-" then some [] else (text.splitOn ",").mapM String.toNat?

private def digit (b : Bool) : String := if b then "1" else "0"

def evaluate (line : String) : Option String := do
  let [flags, choice, allowed, refs, sources] := line.splitOn " " | none
  let [i, p, t, ro, a, b, current, human] := ← flags.toList.mapM bit | none
  let r : Review := ⟨i, p, t, ro, a, b, ← choice.toNat?, ← indices allowed,
    ← indices refs, ← indices sources⟩
  pure (digit (supported r) ++ digit (cited r) ++ digit (eligible r) ++
        digit (authorize r current human))

end Tracewise.StudioGate25

def main : IO Unit := do
  let stdin ← IO.getStdin
  IO.println s!"TW25-STUDIO {Lean.versionString}"
  repeat
    let line ← stdin.getLine
    if line.isEmpty then break
    let row := line.trimAscii.toString
    IO.println ((Tracewise.StudioGate25.evaluate row).getD "invalid")
