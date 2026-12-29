import Init

namespace Tracewise.Recovery

/-- The caller supplies these facts. The proof covers the decision, not the
    integrity of the logs, their parser, or the producer's identity model. -/
structure Facts where
  inScope : Bool
  later : Bool
  positive : Bool
  compatible : Bool
  property : Bool
  retry : Bool
  identity : Bool
  operation : Bool

def retire (f : Facts) : Bool :=
  f.inScope && f.later && f.positive && f.compatible &&
    (f.property || f.retry || f.identity || f.operation)

theorem requirements (f : Facts) (h : retire f = true) :
    f.inScope = true ∧ f.later = true ∧ f.positive = true ∧ f.compatible = true := by
  simp [retire] at h
  exact ⟨h.1.1.1.1, h.1.1.1.2, h.1.1.2, h.1.2⟩

theorem evidence (f : Facts) (h : retire f = true) :
    f.property = true ∨ f.retry = true ∨ f.identity = true ∨ f.operation = true := by
  simp [retire, or_assoc] at h
  exact h.2

theorem conflict (f : Facts) (h : f.compatible = false) : retire f = false := by
  simp [retire, h]

theorem silence (s t c : Bool) :
    retire ⟨s, t, false, c, false, false, false, false⟩ = false := by
  simp [retire]

end Tracewise.Recovery
open Tracewise.Recovery

def main : IO Unit := do
  IO.println s!"TWR8 {Lean.versionString}"
  for i in [:256] do
    let bit := fun (j : Nat) => i.testBit j
    let answer := retire ⟨bit 0, bit 1, bit 2, bit 3, bit 4, bit 5, bit 6, bit 7⟩
    IO.println s!"{i} {answer}"
