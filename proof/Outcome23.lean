import Init

namespace Tracewise.Outcome23

inductive Outcome where
  | unresolved
  | incident
  | clear
  deriving BEq, DecidableEq

/-- Alert measurements and a scoped execution are independent witnesses. -/
def assess (scopeBound conflict failed success breached : Bool) : Outcome :=
  if !scopeBound || conflict || (failed && success) then .unresolved
  else if failed then .incident
  else if success then (if breached then .incident else .clear)
  else .unresolved

theorem unresolvedScope (conflict failed success breached : Bool) :
    assess false conflict failed success breached = .unresolved := by rfl

theorem signalAloneCannotConfirm (scopeBound : Bool) :
    assess scopeBound false false false true = .unresolved := by cases scopeBound <;> rfl

theorem knownFailure : assess true false true false false = .incident := by rfl

theorem knownSuccessWithBreach : assess true false false true true = .incident := by rfl

theorem conflictCannotConfirm (scopeBound failed success breached : Bool) :
    assess scopeBound true failed success breached = .unresolved := by cases scopeBound <;> rfl

theorem clearRequiresBoundSuccess {scopeBound conflict failed success breached : Bool}
    (h : assess scopeBound conflict failed success breached = .clear) :
    scopeBound = true ∧ conflict = false ∧ failed = false ∧ success = true ∧ breached = false := by
  cases scopeBound <;> cases conflict <;> cases failed <;> cases success <;> cases breached <;>
    simp_all [assess]

def parseBool (value : Char) : Option Bool :=
  match value with
  | '0' => some false
  | '1' => some true
  | _ => none

def showOutcome (value : Outcome) : String :=
  match value with
  | .clear => "false_alarm"
  | .incident => "incident"
  | .unresolved => "insufficient_evidence"

end Tracewise.Outcome23

def main : IO Unit := do
  let stdin ← IO.getStdin
  let original ← stdin.getLine
  let chars := original.trimAscii.toString.toList
  match chars.mapM Tracewise.Outcome23.parseBool with
  | some [k, c, f, s, b] =>
    IO.println (Tracewise.Outcome23.showOutcome (Tracewise.Outcome23.assess k c f s b))
  | _ => IO.println "invalid"

