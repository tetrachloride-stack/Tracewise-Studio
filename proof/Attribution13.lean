import Init

namespace Tracewise.Attribution

/-- Eligibility to attribute an incident to an earlier failed dependency.
    The host supplies all observations and their scope. -/
def upstream (incident lineage causalLink ordered upstreamFailure conflict : Bool) : Bool :=
  incident && (lineage && (causalLink && (ordered && (upstreamFailure && !conflict))))

/-- Eligibility to attribute an incident to a provider fault.
    An exclusion vetoes this attribution even when other indicators agree. -/
def cloud (incident conflict providerScope providerFault directExclusion : Bool) : Bool :=
  incident && (providerScope && (providerFault && (!conflict && !directExclusion)))

theorem upstream_iff (i l k t f c : Bool) :
    upstream i l k t f c = true ↔
    i = true ∧ l = true ∧ k = true ∧ t = true ∧ f = true ∧ c = false := by
  simp [upstream]

theorem cloud_iff (i c s f x : Bool) :
    cloud i c s f x = true ↔
    i = true ∧ s = true ∧ f = true ∧ c = false ∧ x = false := by
  simp [cloud]

theorem conflict_blocks_both (i l k t u s f x : Bool) :
    upstream i l k t u true = false ∧ cloud i true s f x = false := by
  simp [upstream, cloud]

theorem exclusion_blocks_cloud (i c s f : Bool) :
    cloud i c s f true = false := by
  simp [cloud]

end Tracewise.Attribution

/-- Fixed-size table, no case data or filenames are accepted as input. -/
def main : IO Unit := do
  IO.println s!"TW13 {Lean.versionString}"
  for i in [:512] do
    let b := fun (j : Nat) => i.testBit j
    let u := Tracewise.Attribution.upstream (b 0) (b 1) (b 2) (b 3) (b 4) (b 5)
    let p := Tracewise.Attribution.cloud (b 0) (b 5) (b 6) (b 7) (b 8)
    IO.println s!"A {i} {u} {p}"
