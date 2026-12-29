import Init

namespace Tracewise.Hybrid

/-- These facts come from the final report. Their provenance is checked upstream. -/
def diagnosis (known incident conflict strong witnessed : Bool) : Bool :=
  (!known || (incident && !conflict)) && (!strong || (known && witnessed))

def proposal (shown configConfirmed witnessed complete attached passed readOnly : Bool) : Bool :=
  readOnly && (!shown || (configConfirmed && witnessed && complete && (!attached || passed)))

theorem asserted (i c s w : Bool) (h : diagnosis true i c s w = true) :
    i = true ∧ c = false := by
  simpa using (Bool.and_eq_true_iff.mp h).1

theorem strongWitness (k i c w : Bool) (h : diagnosis k i c true w = true) :
    k = true ∧ w = true := by
  simpa using (Bool.and_eq_true_iff.mp h).2

theorem neverWrite (s c w g a p r : Bool) (h : proposal s c w g a p r = true) :
    r = true := (Bool.and_eq_true_iff.mp h).1

theorem grounded (c w g a p r : Bool) (h : proposal true c w g a p r = true) :
    c = true ∧ w = true ∧ g = true ∧ (a = true → p = true) := by
  simp [proposal] at h
  refine ⟨h.2.1.1.1, h.2.1.1.2, h.2.1.2, ?_⟩
  intro ha
  simpa [ha] using h.2.2

end Tracewise.Hybrid

def main : IO Unit := do
  IO.println s!"TW12 {Lean.versionString}"
  for i in [:32] do
    let b := fun (j : Nat) => i.testBit j
    let ok := Tracewise.Hybrid.diagnosis (b 0) (b 1) (b 2) (b 3) (b 4)
    IO.println s!"D {i} {ok}"
  for i in [:128] do
    let b := fun (j : Nat) => i.testBit j
    let ok := Tracewise.Hybrid.proposal (b 0) (b 1) (b 2) (b 3) (b 4) (b 5) (b 6)
    IO.println s!"P {i} {ok}"
