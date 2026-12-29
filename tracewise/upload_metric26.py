"""Inspect the latest measurement without asserting an execution or cause."""
from hashlib import sha256
import math
from .data import instant, iso, profile
from .intake24 import INTAKE_SCHEMA, prepare_intake

def from_points(rows, fmt):
    from .upload26 import UploadError
    if not 1 <= len(rows) <= 256:
        raise UploadError('Choose one metric series with up to 256 measurements.')
    # A single series only. Never merge measurements from multiple resources.
    labels = set()
    series = {}
    for raw in rows:
        r = {}
        for key, val in raw.items():
            field = key.strip().lower().replace('-', '_').replace(' ', '_')
            field = {'time':'at', 'event_time':'at', 'service':'component'}.get(field,field)
            if field in r:
                raise UploadError('Remove duplicate metric columns.')
            r[field]=val
        if set(r) - {'timestamp','at','value','metric','component','unit','name'}:
            raise UploadError('Keep only timestamp and value for a single metric series.')
        if ('timestamp' in r) == ('at' in r):
            raise UploadError('Use a single timestamp column for each measurement.')
        try:
            label=tuple(r.get(key, '') for key in ('metric','component','unit','name'))
            if any(type(v) is not str for v in label):
                raise ValueError()
            labels.add(label)
            at=instant(r.get('timestamp',r.get('at')))
            if type(r['value']) not in (float,int,str):
                raise ValueError()
            value=float(r['value'])
            if not math.isfinite(value) or abs(value)>=1e18:
                raise ValueError()
        except (ValueError, TypeError, OverflowError, KeyError):
            raise UploadError('Use numeric values and ISO timestamps with a timezone, such as 2026-12-29T08:10:00Z.') from None
        if at in series or len(labels)>1:
            raise UploadError('Choose one series with a unique timestamp per row.')
        series[at]=value
    ordered = sorted(series)
    cutoff = iso(ordered[-1])
    values = [series[k] for k in ordered]
    metric = dict(name='Uploaded measurement',value=values[-1],history=values[:-1])
    summary = profile(metric)
    summary.update(values=values, start=iso(ordered[0]), end=cutoff)
    summary.pop('history')
    key=sha256(repr(sorted(series.items())).encode()).hexdigest()[:14].translate(str.maketrans('0123456789','ghijklmnop'))
    bundle=prepare_intake(dict(schema=INTAKE_SCHEMA,alert=dict(
        id='metric-'+key,component='metric-series',at=cutoff,metric=metric,
        title='Latest measurement',target={'provider':'export'}),sources=[]))
    warnings=['Attach matching execution records to identify a failed operation or justify a repair.']
    if len(rows)<9:
        warnings.insert(0,'At least eight earlier measurements are needed for a baseline.')
    stats=dict(format=fmt,records=len(rows),admitted=0,status='incomplete',component='metric-series',
               cutoff=cutoff, warnings=warnings, metric=summary,
               preview=[f'{iso(k)}   {series[k]:g}' for k in ordered[-5:]])
    return bundle,stats
