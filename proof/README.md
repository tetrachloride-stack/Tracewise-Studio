# Studio 2.6.0 approval policy

Studio 2.6 retains the 2.5 policy module. `StudioGate25.lean` checks the review policy over indices and facts supplied by the host. Lean proves that an unsupported claim, an unknown choice, a missing prerequisite proof or an untyped proposal blocks approval. It also checks citation membership and requires a current human decision. The Python host verifies record identity, timing, prompt fingerprint, selected IDs, hashes and the proposed plan before constructing the finite input. A server-owned revision digest binds the report to approval. Neither the truth of the source telemetry nor the semantic correctness of Dory is a theorem. The gate checks explicit conditions on supplied evidence.

# Batch reconciliation with Lean 4

The checker is a local subprocess with a single line of numeric input or a question mark for unavailable evidence. It makes no database or network calls. It requires Lean 4 with its standard distribution only. Tested with Lean 4.37.1. Use a trusted installation on the command search path, or set `TRACEWISE_LEAN` to its executable.

Run these commands from the project root.

```sh
lean proof/Reconcile.lean
python proof/test_verify.py --require-lean
```

The Python tests run without Lean if you omit `--require-lean`. The four tests that actually invoke Lean will then be skipped when the executable is missing.

## Scope

For a complete batch, the contract lists each permitted and required key once. Pre-apply approved exclusions and compare the same time window, contract version and component. The Python adapter assigns distinct dense codes to the union of the expected and observed keys. Expected keys come first. The adapter preserves every observed occurrence. The subprocess receives the expected key count, the union size and each observed code. It sees no original identifiers.

For example, the input `3 3 0 0 2` encodes three expected keys and three observed rows. Key 1 is missing and key 0 appears twice. The correct result is a mismatch with one missing key, zero unexpected keys and one extra row.

| Declaration | What Lean proves |
| --- | --- |
| `ledger_exact` | Each computed frequency equals the multiplicity of its key in the observed list. |
| `counts_exact` | The three counts equal their mathematical definitions over the finite key range. Missing and unexpected count distinct keys. Duplicates count every occurrence beyond the first, including repeats of unexpected keys. |
| `match_iff_exact` | A well-formed encoded batch matches exactly when every expected key occurs once and all other keys occur zero times. |
| `incomplete_abstains` | The absent-input branch returns unknown. |
| `ambiguity_forces_abstention` | If a classifier is sound whenever it commits, it must abstain on two possible worlds sharing observations but having opposite labels. This is a general limitation, not a proof that the incident classifier is sound. |

A missing expected set or observation is represented by `None`. An incomplete snapshot should be passed as unavailable. Unknown results use `computed=False` and zero placeholders. Never interpret these placeholders as measured counts. An empty list represents a known, complete set of zero keys.

## Trust boundary

With `mode="required"`, the bridge rejects missing Lean, malformed replies, timeouts and disagreements with a separate Python implementation. With `mode="auto"`, an absent executable selects Python. In either mode a failed Lean execution raises `VerificationError`. With `mode="off"`, only Python runs.

The formal flag indicates agreement with the executable checker whose general theorems Lean checked. Tracewise caches successful short evaluations by anonymous input and source and executable timestamps. Lean does not generate a separate proof object for each batch. Parsing, the Python encoding, runtime execution, snapshot completeness, business semantics and the authenticity of the supplied evidence remain assumptions. A mismatch can establish a violation of a specific contract without identifying the incident's cause.

## Decision verification

Decision.lean proves that a confirmed failure survives competition between causes. It also proves that a specific cause requires exactly one surviving candidate and that a confirmed attribution requires a witness. Normalization reduces candidate counts to zero, one and at least two. The executable enumerates all 24 combinations. Python checks every entry before using the table. It invalidates its cache when the source or executable changes. The formal result is recorded separately for the decision and key reconciliation.

The evidence layer decides what a valid witness means. That interpretation remains outside the Lean proofs.
