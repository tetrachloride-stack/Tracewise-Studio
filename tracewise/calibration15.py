"""Regularized sigmoid calibration of the top family on past development cohorts."""
from pathlib import Path
import json, math, hashlib
from functools import lru_cache
ARTIFACT=Path(__file__).with_name('calibration15.json')
FIELDS=('strength','separation','mechanism','multi_source','active','history_only','weak_symptom','strict_link')
def features(candidates):
    if not candidates:return [0.]*len(FIELDS)
    top=candidates[0];score=top['score']
    alt=candidates[1]['score'] if len(candidates)>1 else 1.35
    return [min(score,5)/5,min(score-alt,3)/3,float(top['specific']),float(top['independent']),
            float(top['active']),float(top['history_only']),float(top['weak']),float(top['linked'])]
@lru_cache(maxsize=1)
def read_model():
    raw=ARTIFACT.read_bytes();data=json.loads(raw)
    if tuple(data['features'])!=FIELDS or len(data['weights'])!=len(FIELDS)+1:raise ValueError('Wrong calibration specification')
    return data['weights'],hashlib.sha256(raw).hexdigest()
def predict(candidates):
    w,h=read_model();f=features(candidates)
    z=w[0]+sum(i*j for i,j in zip(f,w[1:]))
    return dict(probability=round(1/(1+math.exp(-z)),6) if candidates else 0.,model_sha256=h,features=f,
                target='Top named family correct on development data. Unverified under domain shift.')
