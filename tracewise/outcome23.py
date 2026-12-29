"""Verify native execution and business impact as a separate decision."""
from hashlib import sha256
import os
from pathlib import Path
import shutil
import subprocess

PROOF=Path(__file__).resolve().parents[1]/'proof'/'Outcome23.lean'


def check(*,scope_resolved,conflict,failed,success,breached,lean):
    flags=(scope_resolved,conflict,failed,success,breached)
    if any(type(flag) is not bool for flag in flags):
        raise ValueError('Outcome policy requires Boolean inputs')
    if not scope_resolved or conflict or failed and success:
        verdict='insufficient_evidence'
    elif failed or success and breached:
        verdict='incident'
    else:
        verdict='false_alarm' if success else 'insufficient_evidence'
    exe=shutil.which(os.environ.get('TRACEWISE_LEAN') or 'lean') if lean!='off' else None
    if lean=='required' and not exe:
        raise ValueError('Lean 4.37.1 is required for outcome verification')
    result=dict(formal=False,policy='native-outcome-2.4.2',verdict=verdict,scope_resolved=scope_resolved,
                terminal_conflict=conflict or (failed and success),terminal_failure=failed,
                terminal_success=success,business_breach=breached)
    if exe:
        before=sha256(PROOF.read_bytes()).hexdigest()
        r=subprocess.run([exe,'-j1','--run',str(PROOF)],
                         input=''.join(str(int(flag)) for flag in flags)+'\n',
                         text=True,capture_output=True,timeout=22)
        if r.returncode or r.stderr.strip() or r.stdout.strip()!=verdict or before!=sha256(PROOF.read_bytes()).hexdigest():
            raise ValueError('Lean outcome check failed')
        result.update(formal=True,proof_sha256=before)
    return result
