"""Read two actual TLC months in one Spark job. Run in a new directory with two Parquet files."""
import json, re, os, sys, hashlib, uuid
from datetime import datetime,timezone
from pathlib import Path
import pyarrow.parquet as pq
from pyspark.sql import SparkSession
from pyspark.sql import functions as F

def now():
    return datetime.now(timezone.utc).isoformat(timespec='milliseconds').replace('+00:00','Z')

def digest(p):
    with p.open('rb') as f: return hashlib.file_digest(f,'sha256').hexdigest()

def save(fn,d):
    Path(fn).write_text(json.dumps(d,indent=2)+'\n')

def run(paths, field):
    assert len(paths)==2
    os.environ['SPARK_LOCAL_IP']='127.0.0.1'
    sp=(SparkSession.builder.master('local[1]').appName('TLC monthly passenger totals')
        .config('spark.ui.enabled','false').config('spark.driver.host','127.0.0.1')
        .config('spark.driver.bindAddress','127.0.0.1').config('spark.sql.shuffle.partitions','1')
        .config('spark.sql.parquet.enableVectorizedReader','true')
        .config('spark.sql.parquet.mergeSchema','false')
        .config('spark.ui.showConsoleProgress','false').getOrCreate())
    sp.sparkContext.setLogLevel('ERROR')
    try:
        start=now()
        files=[]
        for path in paths:
            parquet=pq.ParquetFile(path)
            files.append(dict(name=path.name,sha256=digest(path),row_count=parquet.metadata.num_rows,
                field=field,type=str(parquet.schema_arrow.field(field).type).upper(),read_at=now()))
        monthly=sp.read.parquet(*[str(p.resolve()) for p in paths]).select(field)
        contract=dict(dataset='yellow_taxi',column=field,reader_type=monthly.schema[field].dataType.simpleString().upper(),
                      baseline=files[0]['name'])
        save('contract.json',contract)
        capture=dict(spark=sp.version,application_id=sp.sparkContext.applicationId,started_at=start,
                     files=files,reader=contract,contract_sha256=digest(Path('contract.json')),
                     reader_sha256=digest(Path(__file__)))
        try:
            print(monthly.agg(F.sum(field)).collect())
        except Exception as err:
            failure=now()
            msg=str(err)
            # Capture the native message and input basename. Exclude host paths and JVM stack dump.
            m=re.search(r'Parquet column cannot be converted in file .*?/([^/\s]+\.parquet)\. Column: \[([^\]]+)\], Expected: (\w+), Found: (\w+)',msg)
            if not m: raise
            filename,col,expected,actual=m.groups()
            capture.update(ended_at=failure,observed_at=now(),state='FAILED',
                error=m.group(0).split('Column: ')[-1],bad_file=filename,raw_type=type(err).__name__)
            save('capture.json',capture)
            print(json.dumps(capture,indent=2))
            return
        raise RuntimeError('The reader did not fail. No incident exported.')
    finally:
        sp.stop()

if __name__=='__main__':
    run([Path(p) for p in sys.argv[1:]],'passenger_count')
