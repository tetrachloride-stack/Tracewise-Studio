import Init

namespace Tracewise.Evidence20

/-- Policy for an exported source-backed claim. Input facts are computed from
    the report and validated source receipts by the host. -/
def permit (closed asOf readOnly advisory incident named oneOrigin citedRoot scopeBound : Bool) : Bool :=
  closed && asOf && readOnly && advisory &&
    (!named || (incident && oneOrigin && citedRoot && scopeBound))

theorem namedRequiresWitness {c t r a i n o w s : Bool}
    (accepted : permit c t r a i n o w s = true) (named : n = true) :
    i = true ∧ o = true ∧ w = true ∧ s = true := by
  simp [permit, named] at accepted
  exact ⟨accepted.2.1.1.1, accepted.2.1.1.2, accepted.2.1.2, accepted.2.2⟩

theorem humanReview {c t r a i n o w s : Bool}
    (accepted : permit c t r a i n o w s = true) : r = true ∧ a = true := by
  simp [permit] at accepted
  exact ⟨accepted.1.1.2, accepted.1.2⟩

end Tracewise.Evidence20

def main : IO Unit := do
  IO.println s!"TW20 {Lean.versionString}"
  for row in [:512] do
    let b := fun (j : Nat) => row.testBit j
    let valid := Tracewise.Evidence20.permit (b 0) (b 1) (b 2) (b 3) (b 4)
      (b 5) (b 6) (b 7) (b 8)
    IO.println s!"E {row} {valid}"
