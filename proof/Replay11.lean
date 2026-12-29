import Init

namespace Tracewise.Replay

/- Counts a..h follow the three-bit cube in ascending mask order.
   Each loss share has denominator 6, for the six possible change orders.
   Use integers so protective changes can have negative loss. -/
def shares (a b c d e f g h : Int) : Int × Int × Int :=
  (2*(a-b) + (c-d) + (e-f) + 2*(g-h),
   2*(a-c) + (b-d) + (e-g) + 2*(f-h),
   2*(a-e) + (b-f) + (c-g) + 2*(d-h))

theorem conservation (a b c d e f g h : Int) :
    let s := shares a b c d e f g h
    s.1 + s.2.1 + s.2.2 = 6 * (a-h) := by
  simp only [shares]
  omega

theorem unchangedInput (a c e g : Int) :
    (shares a a c c e e g g).1 = 0 := by
  simp [shares]

theorem unchangedFilter (a b e f : Int) :
    (shares a b a b e f e f).2.1 = 0 := by
  simp [shares]

theorem unchangedCap (a b c d : Int) :
    (shares a b c d a b c d).2.2 = 0 := by
  simp [shares]

/- This policy selects a trial for human review only. The bits are
   prepared by the host after running the pure in-memory evaluator. -/
def pass (liveInput exact pinned improves controls reviewOnly : Bool) : Bool :=
  liveInput && exact && pinned && improves && controls && reviewOnly

theorem guarded (i x p g c r : Bool) (h : pass i x p g c r = true) :
    i = true ∧ x = true ∧ p = true ∧ g = true ∧ c = true ∧ r = true := by
  simp [pass] at h
  exact ⟨h.1.1.1.1.1, h.1.1.1.1.2, h.1.1.1.2, h.1.1.2, h.1.2, h.2⟩

end Tracewise.Replay

open Tracewise.Replay
def main : IO Unit := do
  IO.println s!"TR11 {Lean.versionString}"
  for i in [:8] do
    let u := fun (j : Nat) => if i == j then (1 : Int) else 0
    let s := shares (u 0) (u 1) (u 2) (u 3) (u 4) (u 5) (u 6) (u 7)
    IO.println s!"{i} {s.1} {s.2.1} {s.2.2}"
  for i in [:64] do
    let b := fun (j : Nat) => i.testBit j
    let passed := pass (b 0) (b 1) (b 2) (b 3) (b 4) (b 5)
    IO.println s!"{i} {passed}"
