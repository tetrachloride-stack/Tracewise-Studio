import Init

namespace Tracewise.Evidence17

def permit (prior closed grounded shown named qualified readOnly : Bool) : Bool :=
  (prior && closed && grounded && shown && readOnly) && (!named || qualified)

theorem reviewIsReadOnly {p c g s n q r : Bool}
    (accepted : permit p c g s n q r = true) : r = true := by
  simp [permit] at accepted
  exact accepted.1.2

theorem nameRequiresIndependentQualification {p c g s q r : Bool}
    (accepted : permit p c g s true q r = true) : q = true := by
  simp [permit] at accepted
  exact accepted.2

end Tracewise.Evidence17

def main : IO Unit := do
  IO.println s!"TW17 {Lean.versionString}"
  for i in [:128] do
    let b := fun (j : Nat) => i.testBit j
    IO.println s!"E {i} {Tracewise.Evidence17.permit (b 0) (b 1) (b 2) (b 3) (b 4) (b 5) (b 6)}"
