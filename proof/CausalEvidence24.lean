import Init

namespace Tracewise.CausalEvidence24

/-- The host witnesses exact run/attempt binding and the observation clock. -/
def admits (clock inTime inScope failedTerminal linkedDiagnostic : Bool) : Bool :=
  clock && inTime && inScope && (failedTerminal || linkedDiagnostic)

theorem admitsRequiresObservation
    {clock inTime inScope terminal linked : Bool}
    (h : admits clock inTime inScope terminal linked = true) :
    clock = true ∧ inTime = true ∧ inScope = true := by
  simp_all [admits, Bool.and_eq_true]

theorem admitsRequiresBinding
    {clock inTime inScope terminal linked : Bool}
    (h : admits clock inTime inScope terminal linked = true) :
    terminal = true ∨ linked = true := by
  simp_all [admits, Bool.and_eq_true, Bool.or_eq_true]

inductive Role where
  | immediateMechanism
  | reportedCause
  | lead
  | symptom
  | hypothesis
  | mitigation
  | outcome

/-- Only source-owned candidate spans enter model selection. -/
def candidate : Role → Bool
  | .immediateMechanism | .reportedCause => true
  | _ => false

theorem candidateRole {r : Role} (h : candidate r = true) :
    r = .immediateMechanism ∨ r = .reportedCause := by
  cases r <;> simp_all [candidate]

def parseBool : Char → Option Bool
  | '0' => some false
  | '1' => some true
  | _ => none

def checkRow (row : String) : Option Bool :=
  match row.toList.mapM parseBool with
  | some [clock, inTime, inScope, terminal, linked] =>
      some (admits clock inTime inScope terminal linked)
  | _ => none

def bits (rows : List Bool) : String :=
  String.ofList (rows.map fun allowed => if allowed then '1' else '0')

end Tracewise.CausalEvidence24

open Tracewise.CausalEvidence24

def main : IO Unit := do
  let stdin ← IO.getStdin
  let input := (← stdin.getLine).trimAscii.toString
  let rows := if input.isEmpty then [] else input.splitOn " "
  match rows.mapM checkRow with
  | none => IO.println "invalid"
  | some results =>
      IO.println (bits results)
      IO.println (bits ([Role.immediateMechanism, .reportedCause, .lead,
                          .symptom, .hypothesis, .mitigation, .outcome].map candidate))
