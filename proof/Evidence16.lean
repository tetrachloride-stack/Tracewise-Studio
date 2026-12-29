import Init

namespace Tracewise.Evidence16

def permit (prior closed distinct bounded used corroborated bound readOnly : Bool) : Bool :=
  (prior && closed && distinct && bounded && readOnly) &&
  (!used || (corroborated && bound))

theorem requiresReview {p c d t u k b r : Bool}
    (accepted : permit p c d t u k b r = true) : r = true := by
  simp [permit] at accepted
  exact accepted.1.2

theorem usedRequiresCorroboration {p c d t k b r : Bool}
    (accepted : permit p c d t true k b r = true) : k = true ∧ b = true := by
  simp [permit] at accepted
  exact accepted.2

end Tracewise.Evidence16

def main : IO Unit := do
  IO.println s!"TW16 {Lean.versionString}"
  for i in [:256] do
    let b := fun (j : Nat) => i.testBit j
    let allowed := Tracewise.Evidence16.permit (b 0) (b 1) (b 2) (b 3) (b 4) (b 5) (b 6) (b 7)
    IO.println s!"E {i} {allowed}"
