import Init

namespace Tracewise.Evidence15

/-- Additional release criteria for a 1.5 report that passed Evidence14.
    "modelUsed" includes a claimed Qwen source or an accepted vote. -/
def permit (closed cutoff calibration consistent grounded independent
    modelUsed modelBound attributed winnerBound readOnly : Bool) : Bool :=
  (closed && cutoff && calibration && consistent) &&
    (grounded && independent && readOnly) &&
    (!modelUsed || modelBound) &&
    (!attributed || winnerBound)

variable {r t p s g n m v a w h : Bool}

theorem evidence_and_calibration
    (accepted : permit r t p s g n m v a w h = true) :
    r = true ∧ t = true ∧ p = true ∧ s = true := by
  simp [permit] at accepted
  obtain ⟨⟨⟨⟨⟨⟨hr, ht⟩, hp⟩, hs⟩, _⟩, _⟩, _⟩ := accepted
  exact ⟨hr, ht, hp, hs⟩

theorem independent_review
    (accepted : permit r t p s g n m v a w h = true) :
    g = true ∧ n = true ∧ h = true := by
  simp [permit] at accepted
  obtain ⟨⟨hg, hn⟩, hh⟩ := accepted.1.1.2
  exact ⟨hg, hn, hh⟩

theorem model_requires_binding
    (accepted : permit r t p s g n m v a w h = true)
    (used : m = true) : v = true := by
  simp [permit, used] at accepted
  exact accepted.1.2

theorem attribution_requires_cited_winner
    (accepted : permit r t p s g n m v a w h = true)
    (named : a = true) : w = true := by
  simp [permit, named] at accepted
  exact accepted.2

/-- A model-assisted attribution still requires independent evidence and review. -/
theorem assisted_attribution
    (accepted : permit r t p s g n m v a w h = true)
    (used : m = true) (named : a = true) :
    v = true ∧ w = true ∧ g = true ∧ n = true ∧ h = true :=
  ⟨model_requires_binding accepted used, attribution_requires_cited_winner accepted named,
    independent_review accepted⟩

theorem abstention_allowed :
    permit true true true true true true false false false false true = true := by
  rfl

theorem assisted_review_allowed :
    permit true true true true true true true true true true true = true := by
  rfl

end Tracewise.Evidence15

/-- Exhaust the finite policy. No report data is passed to this program. -/
def main : IO Unit := do
  IO.println s!"TW15 {Lean.versionString}"
  for i in [:2048] do
    let b := fun (j : Nat) => i.testBit j
    let allowed := Tracewise.Evidence15.permit (b 0) (b 1) (b 2) (b 3) (b 4)
      (b 5) (b 6) (b 7) (b 8) (b 9) (b 10)
    IO.println s!"E {i} {allowed}"
