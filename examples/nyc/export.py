"""Project native Spark evidence into the frozen Studio v1 upload format. No answer, repair or decision text."""
import hashlib, re, json
from datetime import datetime, timezone
from pathlib import Path
def stamp():return datetime.now(timezone.utc).isoformat(timespec='milliseconds').replace('+00:00','Z')
def sha(p):return hashlib.sha256(Path(p).read_bytes()).hexdigest()

def export(capture):
    files=capture['files']
    reader=capture['reader']
    assert capture['state']=='FAILED' and sha('contract.json')==capture['contract_sha256']
    assert reader==json.loads(Path('contract.json').read_text())
    assert sha('local/tlc-reader/reader.py')==capture['reader_sha256']
    match=re.fullmatch(r'\[([a-zA-Z_][a-zA-Z0-9_]*)\], Expected: (\w+), Found: (\w+)',capture['error'])
    if not match:raise ValueError('Unsupported exception')
    _,expected,actual=map(str.upper,match.groups())
    column=match[1]
    offender,=[f for f in files if f['name']==capture['bad_file']]
    if not (expected==reader['reader_type']==files[0]['type'] and expected!=actual and
            column==reader['column']==offender['field'] and actual==offender['type']):
        raise ValueError('Do not assign a type code without matching catalog and failure evidence.')
    run=capture['application_id']
    common=dict(component='taxi-passenger-totals',run_id=run)
    scope=dict(attempt_id='attempt-one',operation_id='monthly-sum')
    target=dict(provider='export',run_id=run,started_at=capture['started_at'],**scope)
    alert=dict(id='TLC-'+sha('capture.json')[:8],component=common['component'],at=stamp(),
        title='Monthly passenger totals failed',target=target)
    records=[]
    for n,f in enumerate(files):
        rec=dict(**common,id='footer-'+f['name'][-15:-8],at=f['read_at'],observed_at=f['read_at'],
            source='Parquet footer '+f['name'][-15:-8],purpose='trace',
            event=dict(**scope,operation='Read Parquet metadata',
                detail=f"{f['name']} declares {f['field']} as {f['type']}."))
        records.append(rec)
    # Standardized adapter codes are assigned from the exception plus two independent schema checks.
    code='schema_mismatch'
    fields=dict(dataset=reader['dataset'],column=column,expected_type=expected,actual_type=actual,
                repo='local/tlc-reader',path='reader.py',contract_revision='rev-'+capture['contract_sha256'][:10])
    records.append(dict(**common,id='spark-failure',at=capture['ended_at'],observed_at=capture['observed_at'],
        source='Spark '+capture['spark']+' executor',purpose='failure',
        event=dict(**scope,operation='Aggregate monthly totals',status=capture['state'],error_code=code.upper(),
            field=column,expected_type=expected,actual_type=actual,
            detail='Parquet column cannot be converted. Column: '+capture['error']+'.'),
        review=dict(kind=code,fields=fields)))
    return dict(schema='tracewise.intake.v1',alert=alert,sources=[dict(kind='records',records=records)])
if __name__=='__main__':
    Path('NYC_Taxi_Incident.json').write_text(json.dumps(export(json.loads(Path('capture.json').read_text())),indent=2)+'\n')
