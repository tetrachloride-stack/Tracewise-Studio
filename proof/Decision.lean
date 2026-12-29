/- Policy for read-only triage. The evidence layer supplies the facts.
   These theorems cover the decision rule for every number of candidates.
   They do not certify the truth of an observation or a causal witness. -/
import Init

namespace Tracewise.Policy

inductive Verdict where
  | incident
  | falseAlarm
  | insufficient
  deriving DecidableEq

inductive Cause where
  | absent
  | unresolved
  | likely
  | confirmed
  deriving DecidableEq

def impact (confirmed cleared : Bool) : Verdict :=
  if confirmed then .incident else if cleared then .falseAlarm else .insufficient

def attribution (v : Verdict) (causes : Nat) (witnessed : Bool) : Cause :=
  match v with
  | .falseAlarm => .absent
  | .insufficient => .unresolved
  | .incident =>
    if causes = 1 then
      if witnessed then .confirmed else .likely
    else .unresolved

def assess (confirmed cleared : Bool) (causes : Nat) (witnessed : Bool) :
    Verdict × Cause :=
  let v := impact confirmed cleared
  (v, attribution v causes witnessed)

theorem impact_independent_of_attribution (c h w₁ w₂ : Bool) (n m : Nat) :
    (assess c h n w₁).1 = (assess c h m w₂).1 := rfl

theorem confirmed_persists (cleared witnessed : Bool) (n : Nat) :
    (assess true cleared n witnessed).1 = .incident := rfl

theorem competing_causes_preserve_impact (h w : Bool) (n : Nat) (many : 2 ≤ n) :
    assess true h n w = (.incident, .unresolved) := by
  have hn : n ≠ 1 := by omega
  simp [assess, impact, attribution, hn]

theorem attribution_requires_single_cause (c h w : Bool) (n : Nat)
    (claim : (assess c h n w).2 = .likely ∨ (assess c h n w).2 = .confirmed) :
    c = true ∧ n = 1 := by
  cases c <;> cases h <;> cases w <;> by_cases hn : n = 1 <;>
    simp [assess, impact, attribution, hn] at *

theorem confirmed_cause_iff (c h w : Bool) (n : Nat) :
    (assess c h n w).2 = .confirmed ↔ c = true ∧ n = 1 ∧ w = true := by
  cases c <;> cases h <;> cases w <;> by_cases hn : n = 1 <;>
    simp [assess, impact, attribution, hn]

/-- The finite executable table covers all natural candidate counts. -/
theorem normalization_exact (c h w : Bool) (n : Nat) :
    assess c h n w = assess c h (min n 2) w := by
  have same : (min n 2 = 1) ↔ n = 1 := by omega
  unfold assess
  cases impact c h <;> simp [attribution, same]

def verdictText : Verdict → String
  | .incident => "incident"
  | .falseAlarm => "false_alarm"
  | .insufficient => "insufficient_evidence"

def causeText : Cause → String
  | .absent => "none"
  | .unresolved => "unresolved"
  | .likely => "likely"
  | .confirmed => "confirmed"

end Tracewise.Policy

open Tracewise.Policy

def main : IO Unit := do
  IO.println s!"TWD1 {Lean.versionString}"
  for c in [false, true] do
    for h in [false, true] do
      for n in [0, 1, 2] do
        for w in [false, true] do
          let (v, a) := assess c h n w
          IO.println s!"{c} {h} {n} {w} {verdictText v} {causeText a}"
