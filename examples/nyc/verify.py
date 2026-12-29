"""Run from the extracted case directory. Optionally pass a trusted Studio root with Lean configured."""
import sys,hashlib,json,copy
from pathlib import Path
root=Path(__file__).resolve().parent
def sha(p):return hashlib.sha256((root/p).read_bytes()).hexdigest()
def read(p):return json.loads((root/p).read_text(encoding='utf-8'))
if not __debug__:raise RuntimeError('Run with assertions enabled')
files=read('CHECKSUMS.json')
for f,h in files.items():assert sha(f)==h, f
x=read('review-ready.json')
d=x['report']
dec=read('review-receipt.json')
receipt=read('browser.json')
tr=read('Trace.json')
a=read('Approval.json')
h=sha('NYC_Taxi_Incident.json')
assert h==receipt['source_sha256']==tr['upload26']['sha256']==a['upload26']['sha256']==x['receipt']['source_sha256']
assert h in (root/'Approval.html').read_text(encoding='utf-8')
assert a['review']==tr['review'] and dec==a['review']['decisions'][0] and dec['revision']==x['id']==receipt['revision']
assert not dec['applied'] and not a['remediation']['applied'] and not a['remediation']['executable']
u=a['usage']
assert u['model']=='Dory 2.0 4B' and u['gpu_layers']==u['changes_applied']==0 and u['inference_calls']==1
assert not receipt['errors'] and not receipt['external_requests'] and not u['external_services']
assert u['prompt_tokens']+u['completion_tokens']==u['tokens']==445
assert dec['studio_authorization']==dict(d['studio_gate'],authorized=True)
assert d['studio_gate']['eligible'] and not d['studio_gate']['authorized']
assert d['dory_review']['record_id']=='spark-failure' and d['dory_review']['status']=='selected'
cap=read('capture.json')
assert sha('contract.json')==cap['contract_sha256'] and sha('local/tlc-reader/reader.py')==cap['reader_sha256']
assert a['remediation']['target']['revision']=='rev-'+cap['contract_sha256'][:10]
v=read('validation.json')
assert v['baseline']==v['dry_run'] and v['output_rows']==v['input_rows']==5980721
assert sum(t['total'] for t in v['dry_run'].values())==7919029
assert v['new_nulls']==v['rows_lost']==0 and v['unchanged_round_trip']
n=read('countercheck.json')
assert not n['gate']['eligible'] and not n['gate']['authorized'] and n['stale_decision_denied']
if len(sys.argv)>1:
 sys.path.insert(0,str(Path(sys.argv[1]).resolve()))
 from tracewise.studio_gate25 import check,authorize
 assert check(d)==d['studio_gate']
 assert authorize(d,d['studio_gate'])==dec['studio_authorization']
 p=copy.deepcopy(d)
 p['sources23']=[e for e in d['sources23'] if e['id']!=n['removed']]
 assert check(p)==n['gate']
 try:authorize(p,d['studio_gate'])
 except ValueError:pass
 else:raise AssertionError('A stale decision was accepted')
 print('Native Lean gate and negative control verified.')
print('Checksums, upload, model receipt, review, exports and validation agree.')
