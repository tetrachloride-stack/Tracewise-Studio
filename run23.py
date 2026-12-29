"""Tracewise 2.4.7 read-only investigation and human approval."""
import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import signal
import sys

os.environ.update(CUDA_VISIBLE_DEVICES='-1',NVIDIA_VISIBLE_DEVICES='void',
                  HIP_VISIBLE_DEVICES='-1',ROCR_VISIBLE_DEVICES='-1',
                  GGML_VK_VISIBLE_DEVICES='-1',GGML_METAL_DISABLE='1',
                  OPENBLAS_NUM_THREADS='1',OMP_NUM_THREADS='1',MKL_NUM_THREADS='1')

from tracewise.model22 import Reviewer
from tracewise.deliver24 import decision_trace, render_approval
from tracewise.sources23 import BundleSource,bounded_json
from tracewise.usage24 import capture
from tracewise.workflow23 import investigate

ROOT=Path(__file__).resolve().parent


def prepare(document, *, raw_only=False, live_bigquery=False):
    from tracewise.intake24 import INTAKE_SCHEMA, fetch_intake_bigquery, prepare_intake

    if isinstance(document, dict) and document.get('schema') == INTAKE_SCHEMA:
        target = document.get('alert', {}).get('target', {}) if isinstance(document.get('alert'), dict) else {}
        sources = document.get('sources', [])
        if (live_bigquery and isinstance(target, dict) and target.get('provider') == 'bigquery'
                and isinstance(sources, list)
                and all(isinstance(source, dict) and source.get('kind') == 'records' for source in sources)):
            result = fetch_intake_bigquery(document)
            result['meta']['intake']['provider_reads'] = 1
            return result
        return prepare_intake(document)
    if raw_only or not isinstance(document, dict) or 'schema' in document:
        raise ValueError('Expected an intake envelope using tracewise.intake.v1')
    meta = document.get('meta')
    if isinstance(meta, dict) and 'intake' in meta:
        return {**document, 'meta': {key: value for key, value in meta.items() if key != 'intake'}}
    return document


def catalog(directory=None):
    directories = [directory] if directory is not None else [ROOT / 'demo23', ROOT / 'demo_intake24']
    files = []
    for folder in directories:
        if not folder.is_dir():
            raise ValueError('Choose a directory containing incident bundles')
        for name in ('bundle.json', 'intake.json'):
            files.extend(sorted(folder.glob(f'*/{name}')))
            if (folder / name).is_file():
                files.append(folder / name)
    if not 1 <= len(files) <= 30:
        raise ValueError('Choose a directory containing one to thirty incident inputs')
    cases={}
    summaries={}
    for path in files:
        source_document = prepare(bounded_json(path))
        source=BundleSource(source_document)
        status=source.summary()
        key=status['id']
        if key in cases:
            raise ValueError('Duplicate alert IDs in incident directory')
        cases[key]=source_document
        summaries[key]=status
    return cases,summaries


def investigate_package(bundle, *, reviewer=None, advisory=None, lean='required', focus=None):
    with capture() as usage:
        report = investigate(bundle, reviewer=reviewer, advisory=advisory, lean=lean, focus=focus)
    usage.attach(report, advisory)
    intake = bundle.get('meta', {}).get('intake')
    if isinstance(intake, dict):
        report['intake24'] = intake
        reads = intake.get('provider_reads', 0)
        if type(reads) is int and reads > 0:
            report['usage']['provider_reads'] = reads
            external = report['usage'].setdefault('external_services', [])
            if 'Google BigQuery Job API (read-only)' not in external:
                external.append('Google BigQuery Job API (read-only)')
        requests = intake.get('evidence_requests', [])
        if isinstance(requests, list) and requests:
            missing = report.setdefault('missing', [])
            for item in requests:
                if isinstance(item, str) and item not in missing:
                    missing.append(item)
    return report


def run(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode',choices=('serve','case','demo'),default='serve',nargs='?')
    parser.add_argument('bundle',nargs='?',type=Path)
    parser.add_argument('--fixtures',type=Path)
    parser.add_argument('--lean',choices=('required','auto','off'),default='required')
    parser.add_argument('--qwen',type=Path,help='Use the legacy Qwen shortlist reviewer')
    parser.add_argument('--dory-model',type=Path,help='Pinned Dory Q4_K_M GGUF or TRACEWISE_DORY_MODEL')
    parser.add_argument('--dory-server',type=Path,help='Local CPU llama-server or TRACEWISE_DORY_SERVER')
    parser.add_argument('--evidence-only', action='store_true', help='Use verified deterministic evidence without an LLM')
    parser.add_argument('--bigquery-read', action='store_true',
                        help='For raw BigQuery alerts with no export, allow a read-only job lookup using local credentials')
    parser.add_argument('--out',type=Path)
    parser.add_argument('--html-out', type=Path, help='Write a portable human-readable approval package')
    parser.add_argument('--trace-out', type=Path, help='Write the evidence and decision trace as JSON')
    parser.add_argument('--port',type=int,default=8766)
    args=parser.parse_args(argv)
    if args.mode=='case' and args.bundle is None:
        parser.error('Supply a bundle JSON for case mode')
    if args.mode!='case' and args.bundle is not None:
        parser.error('Use --fixtures for demo or serve')
    outputs = [path for path in (args.out, args.html_out, args.trace_out) if path is not None]
    if args.mode=='serve' and outputs:
        parser.error('Download the approval package from the review desk')
    if len({path.resolve() for path in outputs}) != len(outputs):
        parser.error('Use distinct paths for each artifact')
    if any(path.exists() for path in outputs):
        parser.error('Choose fresh output paths')
    if args.qwen and (args.dory_model or args.dory_server):
        parser.error('Choose either Dory or the Qwen shortlist reviewer')
    if args.evidence_only and (args.qwen or args.dory_model or args.dory_server):
        parser.error('Choose a model or evidence-only mode')
    ambient_model = not (args.qwen or args.evidence_only)
    dory_model=args.dory_model or (os.environ.get('TRACEWISE_DORY_MODEL') if ambient_model else None)
    dory_server=args.dory_server or (os.environ.get('TRACEWISE_DORY_SERVER') if ambient_model else None)
    if bool(dory_model) != bool(dory_server):
        parser.error('Supply both the Dory GGUF and the local CPU llama-server')
    with ExitStack() as stack:
        reviewer=stack.enter_context(Reviewer(args.qwen,threads=2)) if args.qwen else None
        advisory=None
        if dory_model and dory_server:
            from tracewise.dory23 import dory_runtime
            advisory=stack.enter_context(dory_runtime(dory_model,dory_server,threads=2))

        def read(bundle,focus=None):
            return investigate_package(bundle, reviewer=reviewer, advisory=advisory,
                                       lean=args.lean, focus=focus)
        if args.mode=='serve':
            from tracewise.local23 import server
            cases,summaries=catalog(args.fixtures)
            def analyze(key, focus=None, *, excluded=None):
                bundle = cases[key]
                if excluded is not None:
                    rows = [row for row in bundle['records'] if row['id'] != excluded]
                    if len(rows) + 1 != len(bundle['records']):
                        raise ValueError('Expected one source record in the local evidence view')
                    bundle = {**bundle, 'records': rows}
                report=read(bundle,focus=focus)
                if report['id']!=key:
                    raise ValueError('The registered alert identity changed')
                return report

            def register(document):
                bundle = prepare(document, raw_only=True, live_bigquery=args.bigquery_read)
                summary = BundleSource(bundle).summary()
                key = summary['id']
                if key in cases:
                    raise FileExistsError('Use a new alert ID for a new decision cutoff')
                cases[key] = bundle
                return summary

            with server(summaries,analyze,port=args.port,register=register) as app:
                print(f'Open http://127.0.0.1:{app.server_port}/',flush=True)
                try:
                    app.serve_forever()
                except KeyboardInterrupt:
                    pass
            return
        if args.mode=='case':
            report=read(prepare(bounded_json(args.bundle), live_bigquery=args.bigquery_read))
        else:
            cases,summaries=catalog(args.fixtures)
            selected=next((key for key in cases if summaries[key]['kind']=='synthetic'),next(iter(cases)))
            report=read(cases[selected])
        payload=json.dumps(report,indent=2,ensure_ascii=False,allow_nan=False)+'\n'
        if args.out is None:
            sys.stdout.write(payload)
        else:
            with args.out.open('x',encoding='utf-8') as stream:
                stream.write(payload)
            print(f'Saved {args.out}',flush=True)
        if args.html_out is not None:
            with args.html_out.open('x', encoding='utf-8') as stream:
                stream.write(render_approval(report))
        if args.trace_out is not None:
            with args.trace_out.open('x', encoding='utf-8') as stream:
                stream.write(json.dumps(decision_trace(report), ensure_ascii=False, indent=2, allow_nan=False) + '\n')


def _terminate(signum, _frame):
    raise SystemExit(128+signum)


if __name__=='__main__':
    signal.signal(signal.SIGTERM,_terminate)
    try:
        run()
    except (KeyError,ValueError,OSError,RuntimeError) as exc:
        raise SystemExit('Tracewise could not complete the investigation. '+str(exc)) from None
