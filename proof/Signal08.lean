import Init

namespace Tracewise.Signal08
def start (observed active ready : Bool) := observed && active && ready
theorem silence (a b : Bool) : start false a b = false := by simp [start]
theorem quiet (a b : Bool) : start a b false = false := by simp [start]
theorem immediate : start true true true = true := by decide
theorem justification (a b c : Bool) (h : start a b c = true) :
    a = true ∧ b = true ∧ c = true := by
  simpa [start, and_assoc] using h
end Tracewise.Signal08

def main : IO Unit := do
  for i in [:8] do
    let b := fun (j : Nat) => i.testBit j
    IO.println (Tracewise.Signal08.start (b 0) (b 1) (b 2))

