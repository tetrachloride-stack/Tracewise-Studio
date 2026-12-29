import Init

namespace Tracewise.Signal09

def eligible (mode : Nat) (a b recentA recentB : Bool) : Bool :=
  match mode with
  | 0 => a
  | 1 => a || b
  | 2 => a && recentB
  | _ => (a && recentB) || (b && recentA)

def notify (mode : Nat) (a b recentA recentB ready : Bool) : Bool :=
  ready && eligible mode a b recentA recentB

theorem quiet (m : Nat) (a b c d : Bool) :
    notify m a b c d false = false := by simp [notify]

theorem confirm_requires_both (a b c d r : Bool)
    (h : notify 2 a b c d r = true) : a = true ∧ d = true ∧ r = true := by
  simp [notify, eligible] at h
  exact ⟨h.2.1, h.2.2, h.1⟩

theorem no_evidence (m : Nat) (c d r : Bool) :
    notify m false false c d r = false := by
  match m with
  | 0 | 1 | 2 | _ + 3 => simp [notify, eligible]

def votes (n : Nat) (xs : List Bool) : Bool :=
  if n == 1 then xs.headD false else decide (n ≤ (xs.filter id).length)

def step (bits : List Bool) (x : Bool) (n : Nat) :=
  (x :: bits).take (if n == 1 then 1 else n + 1)

def run (s : String) (mode k j quiet : Nat) : Option String := do
  let mut a := []
  let mut b := []
  let mut ageA := 8
  let mut ageB := 8
  let mut silent := quiet
  let mut i := 0
  let mut output := "S"
  for c in s.toList do
    guard (c == '0' || c == '1' || c == '2' || c == '3')
    a := step a (c == '1' || c == '3') k
    b := step b (c == '2' || c == '3') j
    let x := votes k a
    let y := votes j b
    ageA := if x then 0 else ageA + 1
    ageB := if y then 0 else ageB + 1
    let ra := decide (ageA < 8)
    let rb := decide (ageB < 8)
    if notify mode x y ra rb (decide (silent ≥ quiet)) then
      output := output ++ " " ++ toString i
    silent := if eligible mode x y ra rb then 0 else silent + 1
    i := i+1
  return output ++ " N" ++ toString i
end Tracewise.Signal09

def main : IO UInt32 := do
  let stdin ← IO.getStdin
  let line := do return (← stdin.getLine).trimAscii.toString
  let some n := (← line).toNat? | return 2
  if n > 1024 then return 2
  IO.println s!"TW09 {Lean.versionString}"
  for _ in [:n] do
    let some [m,k,j,q] := (← line).splitOn " " |>.mapM String.toNat? | return 2
    if m > 3 || k < 1 || j < 1 || k > 4 || j > 4 || q > 1024 then return 2
    let s ← line
    if s.length > 250000 then return 2
    let some result := Tracewise.Signal09.run s m k j q | return 2
    IO.println result
  return 0

