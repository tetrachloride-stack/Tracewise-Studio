import Init

namespace Tracewise.Evidence

/-- The host closes evidence references and checks the numeric proposal.
    This predicate constrains the final disposition of the investigation. -/
def permit (closed attributed incident confirmed witnessed change numericConfig
    readOnly modelOnly located locationGrounded : Bool) : Bool :=
  closed && readOnly && !modelOnly &&
    (!attributed || incident) &&
    (!confirmed || (attributed && witnessed)) &&
    (!change || (confirmed && numericConfig)) &&
    (!located || locationGrounded)

theorem only_review (r a i c w d n h m l g : Bool)
    (accepted : permit r a i c w d n h m l g = true) :
    r = true ∧ h = true ∧ m = false := by
  simp [permit] at accepted
  exact ⟨accepted.1.1.1.1.1.1, accepted.1.1.1.1.1.2, accepted.1.1.1.1.2⟩

theorem attribution_requires_incident (r a i c w d n h m l g : Bool)
    (accepted : permit r a i c w d n h m l g = true)
    (known : a = true) : i = true := by
  simp [permit, known] at accepted
  exact accepted.1.1.1.2

theorem confirmation_requires_witness (r a i c w d n h m l g : Bool)
    (accepted : permit r a i c w d n h m l g = true)
    (confirmed : c = true) : a = true ∧ w = true := by
  simp [permit, confirmed] at accepted
  exact accepted.1.1.2

theorem proposal_requires_confirmation (r a i c w d n h m l g : Bool)
    (accepted : permit r a i c w d n h m l g = true)
    (shown : d = true) : c = true ∧ n = true := by
  simp [permit, shown] at accepted
  exact accepted.1.2

theorem safe_proposal (r a i c w d n h m l g : Bool)
    (accepted : permit r a i c w d n h m l g = true)
    (shown : d = true) :
    i = true ∧ a = true ∧ w = true ∧ n = true ∧ h = true ∧ m = false := by
  obtain ⟨confirmed, numeric⟩ := proposal_requires_confirmation _ _ _ _ _ _ _ _ _ _ _ accepted shown
  obtain ⟨known, witness⟩ := confirmation_requires_witness _ _ _ _ _ _ _ _ _ _ _ accepted confirmed
  exact ⟨attribution_requires_incident _ _ _ _ _ _ _ _ _ _ _ accepted known, known,
    witness, numeric, (only_review _ _ _ _ _ _ _ _ _ _ _ accepted).2⟩

theorem location_requires_refs (r a i c w d n h m l g : Bool)
    (accepted : permit r a i c w d n h m l g = true)
    (localized : l = true) : g = true := by
  simp [permit, localized] at accepted
  exact accepted.2

/-- Location can be supported even if the cause family remains unknown. -/
theorem independent_location :
    permit true false true false false false false true false true true = true := by
  rfl

end Tracewise.Evidence

/-- Enumerate policy outputs only. No incident data crosses the process boundary. -/
def main : IO Unit := do
  IO.println s!"TW14 {Lean.versionString}"
  for i in [:2048] do
    let b := fun (j : Nat) => i.testBit j
    let allowed := Tracewise.Evidence.permit (b 0) (b 1) (b 2) (b 3) (b 4) (b 5)
      (b 6) (b 7) (b 8) (b 9) (b 10)
    IO.println s!"E {i} {allowed}"
