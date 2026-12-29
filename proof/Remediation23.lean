import Init

namespace Tracewise.Remediation23

/-- Validate a proposed change against facts checked before the policy call. -/
def allow (proposed incident bound corroborated readOnly unapplied : Bool) : Bool :=
  readOnly && unapplied && (!proposed || (incident && bound && corroborated))

theorem proposalRequiresSupport {incident bound corroborated readOnly unapplied : Bool}
    (accepted : allow true incident bound corroborated readOnly unapplied = true) :
    incident = true ∧ bound = true ∧ corroborated = true := by
  simp [allow] at accepted
  exact ⟨accepted.2.1.1, accepted.2.1.2, accepted.2.2⟩

theorem reportCannotApply {proposed incident bound corroborated readOnly unapplied : Bool}
    (accepted : allow proposed incident bound corroborated readOnly unapplied = true) :
    readOnly = true ∧ unapplied = true := by
  simp [allow] at accepted
  exact accepted.1

private def bit (value : String) : Option Bool :=
  match value with
  | "1" => some true
  | "0" => some false
  | _ => none

def check (input : String) : Option Bool := do
  let [p,i,b,c,r,u] := input.trimAscii.toString.splitOn " " | none
  pure (allow (← bit p) (← bit i) (← bit b) (← bit c) (← bit r) (← bit u))

end Tracewise.Remediation23

def main : IO Unit := do
  let input ← IO.getStdin
  let reply ← input.getLine
  IO.println s!"TW23-REMEDIATION {Lean.versionString}"
  IO.println (match Tracewise.Remediation23.check reply with
    | some true => "pass"
    | some false => "reject"
    | none => "invalid")
