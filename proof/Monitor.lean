/-
  Tracewise monitoring semantics. A leaf is an observed comparison with a
  supplied truth value. Neither the observations nor the source of their
  thresholds are assumed to be verified here. Only the fixed compiler,
  Boolean machine and temporal semantics below are covered.
-/
import Init

namespace Tracewise.Monitor

inductive Tri where
  | no | yes | unknown
  deriving DecidableEq

def Tri.both : Tri → Tri → Tri
  | .no, _ | _, .no => .no
  | .yes, .yes => .yes
  | _, _ => .unknown

def Tri.either : Tri → Tri → Tri
  | .yes, _ | _, .yes => .yes
  | .no, .no => .no
  | _, _ => .unknown

def Tri.flip : Tri → Tri
  | .no => .yes
  | .yes => .no
  | .unknown => .unknown

inductive Expr where
  | leaf (slot : Nat)
  | both (left right : Expr)
  | either (left right : Expr)
  | flip (arg : Expr)

inductive Op where
  | read (slot : Nat)
  | conj | disj | inv
  deriving DecidableEq

def eval (env : Nat → Tri) : Expr → Tri
  | .leaf i => env i
  | .both x y => (eval env x).both (eval env y)
  | .either x y => (eval env x).either (eval env y)
  | .flip x => (eval env x).flip

def compile : Expr → List Op
  | .leaf i => [.read i]
  | .both x y => compile x ++ (compile y ++ [.conj])
  | .either x y => compile x ++ (compile y ++ [.disj])
  | .flip x => compile x ++ [.inv]

/-- Malformed programs underflow the stack and fail. -/
def run (env : Nat → Tri) : List Op → List Tri → Option (List Tri)
  | [], stack => some stack
  | .read i :: tail, stack => run env tail (env i :: stack)
  | .conj :: tail, y :: x :: stack => run env tail (x.both y :: stack)
  | .disj :: tail, y :: x :: stack => run env tail (x.either y :: stack)
  | .inv :: tail, x :: stack => run env tail (x.flip :: stack)
  | _, _ => none

/-- A compiled expression replaces exactly one tree evaluation even in
    larger programs and on arbitrary underlying stacks. -/
theorem compile_cont (env : Nat → Tri) (e : Expr) (tail : List Op) (stack : List Tri) :
    run env (compile e ++ tail) stack = run env tail (eval env e :: stack) := by
  induction e generalizing tail stack with
  | leaf => rfl
  | both a b ha hb => simp only [compile, List.append_assoc, ha, hb, List.cons_append,
      List.nil_append, run, eval]
  | either a b ha hb => simp only [compile, List.append_assoc, ha, hb, List.cons_append,
      List.nil_append, run, eval]
  | flip a ha => simp only [compile, List.append_assoc, ha, List.cons_append,
      List.nil_append, run, eval]

theorem compile_correct (env : Nat → Tri) (e : Expr) :
    run env (compile e) [] = some [eval env e] := by
  simpa [run] using compile_cont env e [] []

/-- Least and greatest possible number of true observations. -/
def lower : List Tri → Nat
  | [] => 0
  | .yes :: tail => lower tail + 1
  | _ :: tail => lower tail

def upper : List Tri → Nat
  | [] => 0
  | .no :: tail => upper tail
  | _ :: tail => upper tail + 1

/-- Independent resolution of each missing observation in a window. -/
inductive Possible : List Tri → Nat → Prop where
  | empty : Possible [] 0
  | no {xs n} : Possible xs n → Possible (.no :: xs) n
  | yes {xs n} : Possible xs n → Possible (.yes :: xs) (n+1)
  | low {xs n} : Possible xs n → Possible (.unknown :: xs) n
  | high {xs n} : Possible xs n → Possible (.unknown :: xs) (n+1)

theorem extremes (xs : List Tri) : Possible xs (lower xs) ∧ Possible xs (upper xs) := by
  induction xs with
  | nil => exact ⟨.empty, .empty⟩
  | cons x xs ih =>
    cases x with
    | no => exact ⟨.no ih.1, .no ih.2⟩
    | yes => exact ⟨.yes ih.1, .yes ih.2⟩
    | unknown => exact ⟨.low ih.1, .high ih.2⟩

theorem bounded {xs : List Tri} {n : Nat} (h : Possible xs n) :
    lower xs ≤ n ∧ n ≤ upper xs := by
  induction h <;> simp only [lower, upper] <;> omega

def decideWindow (need : Nat) (xs : List Tri) : Tri :=
  if need ≤ lower xs then .yes else if upper xs < need then .no else .unknown

theorem confirmed_iff (k : Nat) (xs : List Tri) :
    decideWindow k xs = .yes ↔ ∀ n, Possible xs n → k ≤ n := by
  constructor
  · intro h n hn
    have := bounded hn
    unfold decideWindow at h
    split at h
    · omega
    · split at h <;> contradiction
  · intro h
    simp [decideWindow, h _ (extremes xs).1]

theorem excluded_iff (k : Nat) (xs : List Tri) :
    decideWindow k xs = .no ↔ ∀ n, Possible xs n → n < k := by
  constructor
  · intro h n hn
    have := bounded hn
    unfold decideWindow at h
    split at h
    · contradiction
    · split at h
      · omega
      · contradiction
  · intro h
    have hlo := h _ (extremes xs).1
    have hhi := h _ (extremes xs).2
    simp [decideWindow, hhi, Nat.not_le.mpr hlo]

theorem unknown_has_both (k : Nat) (xs : List Tri) (h : decideWindow k xs = .unknown) :
    (∃ n, Possible xs n ∧ n < k) ∧ (∃ m, Possible xs m ∧ k ≤ m) := by
  refine ⟨⟨_, (extremes xs).1, ?_⟩, ⟨_, (extremes xs).2, ?_⟩⟩ <;>
    unfold decideWindow at h <;> split at h
  all_goals first | contradiction | omega | split at h <;> first | contradiction | omega

def push (width : Nat) (value : Tri) (history : List Tri) :=
  (value :: history).take width

def window (width : Nat) (past : List Tri) :=
  (past ++ List.replicate width Tri.unknown).take width

theorem history_step (width : Nat) (past : List Tri) (value : Tri) :
    push width value (window width past) = window width (value :: past) := by
  cases width with
  | zero => rfl
  | succ w =>
    simp [push, window, List.take_take]

/-- One step of the actual replay checker for a single rule. -/
def step (env : Nat → Tri) (ops : List Op) (k width : Nat) (hist : List Tri) :
    Option (List Tri × Tri) := do
  let [v] ← run env ops [] | none
  let h := push width v hist
  return (h, decideWindow k h)

/-- Executing one compiled tick on a rolling window is extensionally equal
    to evaluating the source tree and rebuilding the window from all history. -/
theorem step_correct (env : Nat → Tri) (e : Expr) (k width : Nat) (past : List Tri) :
    step env (compile e) k width (window width past) =
      some (window width (eval env e :: past),
            decideWindow k (window width (eval env e :: past))) := by
  unfold step
  rw [compile_correct]
  simp [history_step]

def decodeOp (slots : Nat) (s : String) : Option Op := do
  match s with
  | "-1" => return .conj
  | "-2" => return .disj
  | "-3" => return .inv
  | _ =>
    let i ← s.toNat?
    guard (i < slots)
    return .read i

def rebuild : List Expr → Op → Option (List Expr)
  | stack, .read i => some (.leaf i :: stack)
  | b :: a :: stack, .conj => some (.both a b :: stack)
  | b :: a :: stack, .disj => some (.either a b :: stack)
  | a :: stack, .inv => some (.flip a :: stack)
  | _, _ => none

structure Rule where
  code : List Op
  need : Nat
  width : Nat

/-- Recover an expression and insist on its exact re-compilation. -/
def parseRule (slots : Nat) (line : String) : Option Rule := do
  let k :: w :: rest := line.splitOn " " | none
  let need ← k.toNat?
  let width ← w.toNat?
  guard (0 < need ∧ need ≤ width ∧ width ≤ 256 ∧ rest.length ≤ 512)
  let ops ← rest.mapM (decodeOp slots)
  let [e] ← ops.foldlM rebuild [] | none
  let code := compile e
  guard (code == ops)
  return ⟨code, need, width⟩

def decode : Char → Option Tri
  | '0' => some .no
  | '1' => some .yes
  | '2' => some .unknown
  | _ => none

def encode : Tri → Char
  | .no => '0'
  | .yes => '1'
  | .unknown => '2'

def replay (rules : Array Rule) (histories : Array (List Tri)) (facts : Array Tri) :
    Option (Array (List Tri) × String) := do
  let mut out := ""
  let mut updated := #[]
  for rule in rules, hist in histories do
    let (h, answer) ← step (fun i => facts[i]?.getD .unknown) rule.code rule.need rule.width hist
    updated := updated.push h
    out := out.push (encode answer)
  return (updated, out)

end Tracewise.Monitor

open Tracewise.Monitor

/-- The wire format contains only integer instructions and observed trits.
    The Python answers are never exposed to the checker. -/
def main : IO UInt32 := do
  let stdin ← IO.getStdin
  let line := do return (← stdin.getLine).trimAscii.toString
  let some [n, slots, streams] := (← line).splitOn " " |>.mapM String.toNat? | return 2
  if n == 0 || n > 128 || slots == 0 || slots > 256 || streams == 0 || streams > 4096 then
    return 2
  let mut rules := #[]
  for _ in [:n] do
    let some r := parseRule slots (← line) | return 2
    rules := rules.push r
  IO.println s!"TWM1 {Lean.versionString}"
  let mut frames := 0
  for _ in [:streams] do
    let some count := (← line).toNat? | return 2
    frames := frames + count
    if count == 0 || frames > 250000 then return 2
    let mut histories := rules.map (fun r => window r.width [])
    IO.println "S"
    for _ in [:count] do
      let some facts := (← line).toList.mapM decode | return 2
      if facts.length != slots then return 2
      let some (updated, out) := replay rules histories facts.toArray | return 2
      histories := updated
      IO.println out
  if (← stdin.getLine) != "" then return 2
  IO.println s!"END {frames}"
  return 0
