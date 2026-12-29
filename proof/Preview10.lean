import Init
namespace Tracewise.Preview

/-- This statement is about a review envelope, not the truth of source fields. -/
def permit (shown grounded confirmed unique complete readOnly : Bool) : Bool :=
  readOnly && (!shown || (grounded && confirmed && unique && complete))

theorem noWrite (s g c u f r : Bool) (h : permit s g c u f r = true) :
    r = true := by
  exact (Bool.and_eq_true_iff.mp h).1

theorem guarded (g c u f r : Bool) (h : permit true g c u f r = true) :
    g = true ∧ c = true ∧ u = true ∧ f = true := by
  simp [permit] at h
  exact ⟨h.2.1.1.1, h.2.1.1.2, h.2.1.2, h.2.2⟩

end Tracewise.Preview
def main : IO Unit := do
  IO.println s!"TW10 {Lean.versionString}"
  for i in [:64] do
    let bit := fun (j : Nat) => i.testBit j
    let ok := Tracewise.Preview.permit (bit 0) (bit 1) (bit 2) (bit 3) (bit 4) (bit 5)
    IO.println s!"{i} {ok}"
