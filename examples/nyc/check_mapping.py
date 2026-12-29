"""Independent dry run in a second Spark process. Does not change reader.py or the datasets."""
import json, os, sys, hashlib
from pathlib import Path
from datetime import datetime, timezone
import pyarrow.parquet as pq
import pyarrow.compute as pc
import pyarrow as pa
from pyspark.sql import SparkSession, functions as F

def run(folder):
    os.environ['SPARK_LOCAL_IP']='127.0.0.1'
    capture=json.loads(Path('capture.json').read_text())
    contract=capture['reader']
    field=contract['column']
    target=contract['reader_type'].lower()
    assert target=='double'
    sp=(SparkSession.builder.master('local[1]').appName('Passenger projection dry run')
        .config('spark.ui.enabled','false').config('spark.driver.host','127.0.0.1')
        .config('spark.driver.bindAddress','127.0.0.1').config('spark.sql.shuffle.partitions','1')
        .config('spark.ui.showConsoleProgress','false').getOrCreate())
    sp.sparkContext.setLogLevel('ERROR')
    try:
        frames=[]
        baseline={}
        for f in capture['files']:
            path=folder/f['name']
            with path.open('rb') as fh:assert hashlib.file_digest(fh,'sha256').hexdigest()==f['sha256']
            raw=pq.read_table(path,columns=[field],use_threads=False)[field]
            # Every value must survive conversion, including the original null mask.
            assert raw.equals(pc.cast(pc.cast(raw,pa.float64(),safe=True),raw.type,safe=True))
            assert len(raw)==f['row_count']
            baseline[path.name]=dict(rows=len(raw),nulls=raw.null_count,total=pc.sum(raw).as_py())
            frames.append(sp.read.parquet(str(path.resolve())).select(F.lit(path.name).alias('batch'),F.col(field).cast(target).alias(field)))
        union=frames[0].unionByName(frames[1])
        result={r.batch:dict(rows=r.rows,nulls=r.nulls,total=r.total) for r in union.groupBy('batch').agg(
            F.count('*').alias('rows'), (F.count('*')-F.count(field)).alias('nulls'),F.sum(field).alias('total')).collect()}
        assert result==baseline
        report=dict(verified_at=datetime.now(timezone.utc).isoformat(),scope=field,spark=sp.version,app=sp.sparkContext.applicationId,
            baseline=baseline,dry_run=result,unchanged_round_trip=True,counts_match=True,totals_match=True,
            input_rows=sum(r['rows'] for r in baseline.values()),new_nulls=0,rows_lost=0,
            output_rows=sum(r['rows'] for r in result.values()),source_writes=0,production_changes=0)
        Path('validation.json').write_text(json.dumps(report,indent=2)+'\n')
        print(json.dumps(report,indent=2))
    finally:
        sp.stop()

if __name__=='__main__':run(Path(sys.argv[1]))
