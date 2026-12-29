"""Build a bounded, review-only queue from the existing two-arm telemetry detector."""
import argparse
import heapq
import json
import os
from pathlib import Path

if __name__ == '__main__':
    os.environ.update(CUDA_VISIBLE_DEVICES='-1', NVIDIA_VISIBLE_DEVICES='void', HIP_VISIBLE_DEVICES='-1',
                      OPENBLAS_NUM_THREADS='1', OMP_NUM_THREADS='1', MKL_NUM_THREADS='1')

import numpy as np

from .engine09 import LiveServer, config, matrix
from .policy09 import combine, evidence
from .sources23 import bounded_json

MAX_OBSERVATIONS = 125000
MAX_BUDGET = 100


def _votes(items):
    sequence = np.asarray(items)
    if (sequence.ndim != 1 or not 1 <= len(sequence) <= MAX_OBSERVATIONS
            or sequence.dtype.kind not in 'biuf' or not np.isin(sequence, [0, 1]).all()):
        raise ValueError('Supply one bounded vector of boolean detector votes')
    return sequence.astype(bool, copy=False)


def _scores(values):
    series = np.asarray(values)
    if (series.ndim != 1 or not 1 <= len(series) <= MAX_OBSERVATIONS
            or series.dtype.kind not in 'biuf' or not np.isfinite(series).all()):
        raise ValueError('Supply one bounded vector of finite scores')
    return series.astype(float, copy=False)


def _rules(seconds, budget, gap_seconds):
    if type(seconds) is not int or not 1 <= seconds <= 86400:
        raise ValueError('Cadence must be between 1 and 86400 seconds')
    if type(budget) is not int or not 0 <= budget <= MAX_BUDGET:
        raise ValueError('Choose a review budget between 0 and 100 leads')
    if type(gap_seconds) is not int or not 0 <= gap_seconds <= 7 * 86400:
        raise ValueError('Lead grouping interval must be between zero and seven days')
    return gap_seconds // seconds


def _groups(mask, detector, limit):
    start = end = None
    support = 0
    for current in np.flatnonzero(mask).tolist():
        if end is not None and current - end > limit:
            yield (support, start, end, detector)
            start = end = None
            support = 0
        if start is None:
            start = current
        end = current
        support += 1
    if start is not None:
        yield (support, start, end, detector)


def queue_votes(forecast, statistical, *, seconds, budget, gap_seconds=900):
    """Rank completed single-arm lead groups by support, with an exact return cap.

    Groups never cross an existing escalated tick. A lead's time bounds are
    evidence times. Ranking is over the observations supplied to this request.
    """
    gap = _rules(seconds, budget, gap_seconds)
    first, second = _votes(forecast), _votes(statistical)
    if first.shape != second.shape:
        raise ValueError('Detector vote streams must cover the same observations')
    active = combine(first, second, 'confirm')
    count = 0

    def counted_groups():
        nonlocal count
        for detector, votes in (('forecast', first & ~second), ('statistical', second & ~first)):
            # Split on admitted confirmation even when it lies inside a long gap.
            start = 0
            for end in [*np.flatnonzero(active).tolist(), len(active)]:
                for support, left, right, name in _groups(votes[start:end], detector, gap):
                    count += 1
                    yield (-support, left + start, right + start, name)
                start = end + 1

    groups = counted_groups()
    ranked = heapq.nsmallest(budget, groups)
    if budget == 0:
        # A disabled queue still reports its candidate volume to reviewers.
        for _ in groups:
            pass
    return {
        'kind': 'telemetry_lead_queue', 'profile': 'v09', 'observations': len(first),
        'cadence_seconds': seconds, 'group_gap_seconds': gap_seconds,
        'budget': budget, 'candidate_groups': count, 'omitted_for_budget': count - len(ranked),
        'read_only': True,
        'leads': [
            {'kind': 'telemetry_lead', 'arm': name, 'first_index': first_index,
             'last_index': last_index, 'first_elapsed_seconds': first_index * seconds,
             'last_elapsed_seconds': last_index * seconds, 'supporting_votes': -support,
             'confirmed': False, 'executable': False}
            for support, first_index, last_index, name in ranked
        ],
    }


def queue_scores(forecast, statistical, *, seconds, budget, gap_seconds=900):
    """Apply the unchanged v09 vote rules to native score vectors."""
    policy = config(3, 'v09')
    scores = {'cnn': _scores(forecast), 'v08': _scores(statistical)}
    if scores['cnn'].shape != scores['v08'].shape:
        raise ValueError('Detector score streams must cover the same observations')
    return queue_votes(evidence(scores, policy['first']), evidence(scores, policy['second']),
                       seconds=seconds, budget=budget, gap_seconds=gap_seconds)


def queue_frames(history, samples, *, seconds, budget, gap_seconds=900):
    """Use the shipping causal LiveServer scoring path without opening alerts."""
    _rules(seconds, budget, gap_seconds)
    warm, test = matrix(history), matrix(samples)
    if warm.shape[1] != test.shape[1] or warm.shape[1] < 3:
        raise ValueError('History and samples must use the same multivariate columns')
    runtime = LiveServer(warm, seconds=seconds, profile='v09')
    first = np.zeros(len(test), dtype=bool)
    second = np.zeros(len(test), dtype=bool)
    for index, row in enumerate(test):
        runtime.step(row)
        # Observe the exact trailing votes already computed by the released
        # runtime. The returned escalation is local and discarded.
        first[index], second[index] = (window[-1] for window in runtime.seen)
    return queue_votes(first, second, seconds=seconds, budget=budget, gap_seconds=gap_seconds)


def _indices_to_votes(values, count):
    if type(count) is not int or not 1 <= count <= MAX_OBSERVATIONS:
        raise ValueError('Supply the number of observations with a bounded vote ledger')
    if (not isinstance(values, list) or len(values) > count
            or any(type(index) is not int or not 0 <= index < count for index in values)
            or len(set(values)) != len(values)):
        raise ValueError('Supply unique vote indices inside the observation range')
    plane = np.zeros(count, dtype=bool)
    plane[values] = True
    return plane


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('input', type=Path, help='A JSON vote ledger, score vectors or telemetry frames')
    parser.add_argument('--seconds', type=int, required=True)
    parser.add_argument('--budget', type=int, required=True)
    parser.add_argument('--gap-seconds', type=int, default=900)
    parser.add_argument('--out', type=Path, help='Write a new JSON file')
    args = parser.parse_args(argv)
    try:
        data = bounded_json(args.input)
        if not isinstance(data, dict):
            raise ValueError('Expected one telemetry input object')
        options = dict(seconds=args.seconds, budget=args.budget, gap_seconds=args.gap_seconds)
        if {'observations', 'forecast_votes', 'statistical_votes'} == set(data):
            result = queue_votes(_indices_to_votes(data['forecast_votes'], data['observations']),
                                 _indices_to_votes(data['statistical_votes'], data['observations']), **options)
        elif {'forecast_scores', 'statistical_scores'} == set(data):
            result = queue_scores(data['forecast_scores'], data['statistical_scores'], **options)
        elif {'history', 'samples'} == set(data):
            result = queue_frames(data['history'], data['samples'], **options)
        else:
            raise ValueError('Supply exactly one supported telemetry input shape')
        rendered = json.dumps(result, indent=2, allow_nan=False) + '\n'
        if args.out is None:
            print(rendered, end='')
        else:
            with args.out.open('x', encoding='utf-8') as stream:
                stream.write(rendered)
    except (OSError, ValueError) as exc:
        parser.exit(2, f'Tracewise lead queue: {exc}\n')


if __name__ == '__main__':
    main()
