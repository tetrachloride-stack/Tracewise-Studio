"""Inspectable CPU demonstration fixtures. No answer labels are passed to the investigator."""
from pathlib import Path
from .replay11 import demo_spec
import json

def shipment():
    run='dispatch-8'
    layer='lane_reader'
    early='2026-12-17T09:10:00Z'
    spec=demo_spec()
    return dict(id='PARCEL-08',component='dispatch_board',at='2026-12-17T09:20:00Z',run_id=run,
       batch_at='2026-12-17T09:12:00Z',metric=dict(name='Published records',value=16,min=26,unit='records',history=[32]*192),
       business=dict(critical_service=True,delay_minutes=24,deadline_minutes=15,affected_count=10),
       events=[dict(at='2026-12-17T09:19:00Z',component='dispatch_board',trace_id='view',blocked_by='publish',kind='failed',detail='Publication blocked by an incomplete manifest.')],
       operations=[
          dict(at='2026-12-17T09:13:00Z',kind='failed',trace_id='read',component=layer,setting='batch_limit',detail='Reader stopped at the configured limit.'),
          dict(at='2026-12-17T09:15:00Z',kind='failed',component='exporter',trace_id='publish',blocked_by='read',detail='Received 16 of 26 approved parcels.')],
       lineage=[{'from':'retired_reader','to':'exporter','valid_until':'2026-12-17T09:11:00Z'},
                {'from':layer,'to':'exporter','valid_from':'2026-12-17T09:11:00Z'},
                {'from':'exporter','to':'dispatch_board'},{'from':'dispatch_board','to':'driver_app'},
                {'from':'dispatch_board','to':'delivery_eta'}],
       settings=[dict(component=layer,run_id=run,at=early,setting='batch_limit',expected=32,actual=16)],
       assets=[dict(repository='dispatch',component=layer,run_id=run,at=early,path='runtime/lane_reader.json',
                    content=json.dumps({'batch_limit':16},indent=2)+'\n')],
       history=[dict(id='SHIFT-34',at='2026-12-15T16:00:00Z',component=layer,closed=True,family='config',
                     target='dispatch_board',resolution='The team checked carrier exclusions before restoring the batch limit.')],
       replay=dict(run_id=run,component=layer,at='2026-12-17T09:13:00Z',spec=spec))

def examples():
    sc=json.loads((Path(__file__).resolve().parents[1]/'showcase/signal.json').read_bytes())
    alert=dict(id='LOAD-53',component='delivery_eta',run_id='request-53',at='2026-12-17T11:20:00Z')
    failure=dict(alert,metric=dict(name='Publication delay',value=19,max=10,unit='min'),
        events=[dict(at='2026-12-17T11:19:00Z',component='delivery_eta',kind='failed',blocked_by='c17'),
                dict(at='2026-12-17T11:18:00Z',component='carrier',trace_id='c17',kind='failed',status=429,
                     message='Provider returned a rate limit response.')])
    uncertain=dict(alert,id='SCAN-17',run_id='scan-17',component='scanner',
        events=[dict(at='2026-12-17T11:19:00Z',component='scanner',kind='failed',
            message='The retry policy for HTTP 429 responses was reviewed yesterday.')],
        metric=dict(name='Failed scans',value=12,max=3))
    healthy=dict(alert,id='SYNC-02',run_id='sync-2',component='route_sync',
        events=[dict(at='2026-12-17T11:19:00Z',component='route_sync',kind='success')],
        metric=dict(name='Execution time',unit='ms',value=760,history=[99,100,101]*6))
    return [shipment(),sc,failure,uncertain,healthy]
