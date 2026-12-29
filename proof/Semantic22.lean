import Init

namespace Tracewise.Semantic22

structure Candidate where
  id : Nat
  score : Int
  admissible : Bool

def minScore : Int := 6
def margin : Int := 2

def beats (a b : Candidate) : Bool :=
  a.id == b.id || !b.admissible || decide (b.score + margin ≤ a.score)

def qualifies (rows : List Candidate) (a : Candidate) : Bool :=
  a.admissible && decide (minScore ≤ a.score) && rows.all (beats a)

def winner (rows : List Candidate) (incident : Bool) : Option Candidate :=
  if incident then rows.find? (qualifies rows) else none

def permit (rows : List Candidate) (incident readOnly : Bool) (selected : Option Nat) : Bool :=
  readOnly && (selected == (winner rows incident).map Candidate.id)

/-- Named winners are always selected from supported hypotheses above the threshold. -/
theorem winnerRequiresSupport {rows : List Candidate} {incident : Bool} {a : Candidate}
    (selected : winner rows incident = some a) :
    incident = true ∧ a.admissible = true ∧ minScore ≤ a.score := by
  cases incident with
  | false => simp [winner] at selected
  | true =>
    have qualifiesA : qualifies rows a = true := List.find?_some (by simpa [winner] using selected)
    simp only [qualifies, Bool.and_eq_true, decide_eq_true_eq] at qualifiesA
    exact ⟨rfl, qualifiesA.1.1, qualifiesA.1.2⟩

/-- Any two qualified rows must identify the same hypothesis. -/
theorem qualifiedIdsAgree {rows : List Candidate} {a b : Candidate}
    (memberA : a ∈ rows) (memberB : b ∈ rows)
    (qualifiesA : qualifies rows a = true) (qualifiesB : qualifies rows b = true) :
    a.id = b.id := by
  by_cases sameId : a.id = b.id
  · exact sameId
  simp only [qualifies, Bool.and_eq_true, decide_eq_true_eq] at qualifiesA qualifiesB
  have aBeatsB := List.all_eq_true.mp qualifiesA.2 b memberB
  have bBeatsA := List.all_eq_true.mp qualifiesB.2 a memberA
  have gapAB : b.score + margin ≤ a.score := by
    simpa [beats, sameId, qualifiesB.1.1] using aBeatsB
  have gapBA : a.score + margin ≤ b.score := by
    simpa [beats, Ne.symm sameId, qualifiesA.1.1] using bBeatsA
  unfold margin at gapAB gapBA
  omega

/-- Verification checks reporting permission as part of the same policy. -/
theorem permittedReadOnly {rows : List Candidate} {incident readOnly : Bool} {selected : Option Nat}
    (accepted : permit rows incident readOnly selected = true) : readOnly = true := by
  simp only [permit, Bool.and_eq_true] at accepted
  exact accepted.1

/-- A report naming a hypothesis must agree with the computed winner. -/
theorem permittedWinner {rows : List Candidate} {incident readOnly : Bool} {selected : Option Nat}
    (accepted : permit rows incident readOnly selected = true) :
    selected = (winner rows incident).map Candidate.id := by
  simp only [permit, Bool.and_eq_true] at accepted
  exact eq_of_beq accepted.2

/-- A reported identifier has a qualifying source row in the supplied list. -/
theorem permittedNamed {rows : List Candidate} {incident readOnly : Bool} {id : Nat}
    (accepted : permit rows incident readOnly (some id) = true) :
    ∃ a ∈ rows, a.id = id ∧ incident = true ∧ a.admissible = true ∧ minScore ≤ a.score := by
  have selected := permittedWinner accepted
  cases result : winner rows incident with
  | none => simp [result] at selected
  | some a =>
    have sameId : a.id = id := by
      simpa [result, eq_comm] using selected
    have supporting := winnerRequiresSupport result
    have fromRows : a ∈ rows := by
      apply List.mem_of_find?_eq_some (p := qualifies rows)
      simpa [winner, supporting.1] using result
    exact ⟨a, fromRows, sameId, supporting⟩

private def parseBool (value : String) : Option Bool :=
  match value with
  | "0" => some false
  | "1" => some true
  | _ => none

private def parseRows : List String → Nat → Option (List Candidate)
  | [], _ => some []
  | score :: flag :: rest, index => do
    let score ← score.toInt?
    let supported ← parseBool flag
    let remaining ← parseRows rest (index + 1)
    pure (⟨index, score, supported⟩ :: remaining)
  | _, _ => none

private def checkLine (line : String) : Option Bool := do
  let rawIncident :: rawReadOnly :: rawSelected :: rawRows := line.trimAscii.toString.splitOn
    | none
  let incident ← parseBool rawIncident
  let readOnly ← parseBool rawReadOnly
  let selected ← if rawSelected == "-" then some none else (some <$> rawSelected.toNat?)
  let rows ← parseRows rawRows 0
  pure (permit rows incident readOnly selected)

def run : IO Unit := do
  let input ← IO.getStdin
  let output ← IO.getStdout
  output.putStrLn s!"TW22 {Lean.versionString}"
  output.flush
  repeat
    let line ← input.getLine
    if line.isEmpty then break
    output.putStrLn (match checkLine line with
      | some true => "pass"
      | some false => "reject"
      | none => "invalid")
    output.flush

end Tracewise.Semantic22

def main : IO Unit := Tracewise.Semantic22.run
