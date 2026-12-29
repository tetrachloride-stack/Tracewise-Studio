import Init

namespace Tracewise.Review

/-- Fields are computed from the evidence and proposed package, never from labels. -/
structure Facts where
  linked : Bool
  consistent : Bool
  incident : Bool
  clear : Bool
  attributed : Bool
  witnessed : Bool
  strong : Bool
  reviewOnly : Bool

def permit (f : Facts) : Bool :=
  f.linked && f.reviewOnly &&
    !(f.incident && f.clear) &&
    (!f.attributed || (f.incident && f.consistent)) &&
    (!f.strong || (f.attributed && f.witnessed))

theorem gate (f : Facts) (h : permit f = true) :
    f.linked = true ∧ f.reviewOnly = true ∧ ¬(f.incident = true ∧ f.clear = true) := by
  simp [permit] at h
  refine ⟨h.1.1.1.1, h.1.1.1.2, ?_⟩
  intro v
  have alt := h.1.1.2
  simp [v.1, v.2] at alt

theorem attribution (f : Facts) (h : permit f = true) (a : f.attributed = true) :
    f.consistent = true ∧ f.incident = true := by
  simp [permit, a] at h
  exact ⟨h.1.2.2, h.1.2.1⟩

theorem strong (f : Facts) (h : permit f = true) (s : f.strong = true) :
    f.attributed = true ∧ f.witnessed = true ∧ f.consistent = true := by
  have hw : f.attributed = true ∧ f.witnessed = true := by
    simp [permit, s] at h
    exact h.2
  exact ⟨hw.1, hw.2, (attribution f h hw.1).1⟩

end Tracewise.Review
open Tracewise.Review

def main : IO Unit := do
  IO.println s!"TWR7 {Lean.versionString}"
  for i in [:256] do
    let bit := fun (j : Nat) => i.testBit j
    let ok := permit ⟨bit 0, bit 1, bit 2, bit 3, bit 4, bit 5, bit 6, bit 7⟩
    IO.println s!"{i} {ok}"
