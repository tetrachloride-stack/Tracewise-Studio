import Init

namespace Tracewise.RepairComparison24

/-- Review compares a hold, an exact restoration, and a broader grant. -/
inductive Candidate where
  | hold
  | restoreExact
  | broaden

/-- Facts supplied by the host after inspecting scoped evidence. -/
structure Witnesses where
  scopeMatched : Bool
  priorPolicy : Bool
  priorSuccess : Bool
  auditRemoval : Bool
  currentDenied : Bool
  leastPrivilege : Bool
  readOnly : Bool
  unapplied : Bool

def supported (w : Witnesses) : Bool :=
  w.scopeMatched && w.priorPolicy && w.priorSuccess && w.auditRemoval &&
    w.currentDenied && w.leastPrivilege && w.readOnly && w.unapplied

/-- A reviewable proposal is limited to restoring an independently evidenced grant. -/
def eligible (candidate : Candidate) (w : Witnesses) : Bool :=
  match candidate with
  | .restoreExact => supported w
  | .hold | .broaden => false

/-- Authorization records a human's decision about the current, unapplied proposal. -/
def authorized (candidate : Candidate) (w : Witnesses)
    (currentRevision humanApproved : Bool) : Bool :=
  eligible candidate w && currentRevision && humanApproved

theorem restoreRequiresWitnesses {w : Witnesses}
    (h : eligible .restoreExact w = true) :
    w.scopeMatched = true ∧ w.priorPolicy = true ∧ w.priorSuccess = true ∧
      w.auditRemoval = true ∧ w.currentDenied = true ∧ w.leastPrivilege = true ∧
      w.readOnly = true ∧ w.unapplied = true := by
  simpa [eligible, supported, Bool.and_eq_true, and_assoc] using h

theorem holdIsNotARepairApproval (w : Witnesses) : eligible .hold w = false := rfl

theorem broadenCannotApprove (w : Witnesses) :
    authorized .broaden w true true = false := rfl

theorem priorPolicyWithdrawalBlocks {w : Witnesses} (h : w.priorPolicy = false)
    (currentRevision humanApproved : Bool) :
    authorized .restoreExact w currentRevision humanApproved = false := by
  simp [authorized, eligible, supported, h]

theorem auditRemovalWithdrawalBlocks {w : Witnesses} (h : w.auditRemoval = false)
    (currentRevision humanApproved : Bool) :
    authorized .restoreExact w currentRevision humanApproved = false := by
  simp [authorized, eligible, supported, h]

theorem authorizationRequiresCurrentHumanReview
    {candidate : Candidate} {w : Witnesses} {currentRevision humanApproved : Bool}
    (h : authorized candidate w currentRevision humanApproved = true) :
    eligible candidate w = true ∧ currentRevision = true ∧ humanApproved = true := by
  simpa [authorized, Bool.and_eq_true, and_assoc] using h

private def parseCandidate : String → Option Candidate
  | "h" => some .hold
  | "e" => some .restoreExact
  | "b" => some .broaden
  | _ => none

private def parseBit : String → Option Bool
  | "0" => some false
  | "1" => some true
  | _ => none

def checkRow (row : String) : Option (Bool × Bool) := do
  let [action, scope, policy, success, removal, denied, delta, ro, pending, revision, human] :=
    row.trimAscii.toString.splitOn " " | none
  let candidate ← parseCandidate action
  let witnesses : Witnesses := {
    scopeMatched := ← parseBit scope
    priorPolicy := ← parseBit policy
    priorSuccess := ← parseBit success
    auditRemoval := ← parseBit removal
    currentDenied := ← parseBit denied
    leastPrivilege := ← parseBit delta
    readOnly := ← parseBit ro
    unapplied := ← parseBit pending
  }
  let currentRevision ← parseBit revision
  let humanApproved ← parseBit human
  pure (eligible candidate witnesses, authorized candidate witnesses currentRevision humanApproved)

def bitString (value : Bool) : String :=
  if value then "1" else "0"

end Tracewise.RepairComparison24

open Tracewise.RepairComparison24

def main : IO Unit := do
  let stdin ← IO.getStdin
  IO.println s!"TW24-REPAIR {Lean.versionString}"
  repeat
    let line ← stdin.getLine
    if line.isEmpty then break
    match checkRow line with
    | some (proposal, approval) => IO.println (bitString proposal ++ bitString approval)
    | none => IO.println "invalid"
