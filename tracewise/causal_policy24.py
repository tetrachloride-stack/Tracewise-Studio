"""Cross-check the scoped causal receipt and role policy with Lean."""
from hashlib import sha256
import os
from pathlib import Path
import shutil
import subprocess


PROOF = Path(__file__).resolve().parents[1] / 'proof' / 'CausalEvidence24.lean'
FLAGS = ('clock_known', 'in_time', 'scoped', 'terminal_failure', 'linked')
CAUSE_ROLES = ('immediate_mechanism', 'reported_cause')
CONTEXT_ROLES = ('diagnostic_lead', 'symptom', 'hypothesis', 'mitigation', 'outcome')


def check(rows, *, lean):
    """Return receipt IDs eligible for provisional source-span selection."""
    arguments = [tuple(row[key] for key in FLAGS) for row in rows]
    if any(type(flag) is not bool for values in arguments for flag in values):
        raise ValueError('Causal admission requires Boolean binding and clock checks')
    allowed = [clock and intime and scoped and (terminal or linked)
               for clock, intime, scoped, terminal, linked in arguments]
    result = {
        'formal': False, 'policy': 'observed-scoped-causal-receipts-2.4.7',
        'admitted': [row['id'] for row, ok in zip(rows, allowed) if ok],
        'cause_roles': list(CAUSE_ROLES),
        'context_roles': list(CONTEXT_ROLES),
    }
    if not rows:
        return result
    executable = shutil.which(os.environ.get('TRACEWISE_LEAN') or 'lean') if lean != 'off' else None
    if lean == 'required' and not executable:
        raise ValueError('Lean 4.37.1 is required for causal evidence verification')
    if executable:
        proof_hash = sha256(PROOF.read_bytes()).hexdigest()
        payload = ' '.join(''.join(str(int(bit)) for bit in row) for row in arguments) + '\n'
        expected = [''.join(str(int(bit)) for bit in allowed),
                    '1' * len(CAUSE_ROLES) + '0' * len(CONTEXT_ROLES)]
        run = subprocess.run([executable, '-j1', '--run', str(PROOF)], input=payload,
                             text=True, capture_output=True, timeout=22)
        if (run.returncode or run.stderr.strip() or run.stdout.splitlines() != expected
                or sha256(PROOF.read_bytes()).hexdigest() != proof_hash):
            raise ValueError('Lean causal evidence policy check failed')
        result.update(formal=True, proof_sha256=proof_hash)
    return result
