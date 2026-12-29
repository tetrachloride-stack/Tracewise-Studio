"""Past-only scalar drift, flatline and burst checks for Tracewise 1.6."""
from collections import deque

import numpy as np
from numpy.lib.stride_tricks import sliding_window_view

from .detect08 import Detector, WARM, _season
from .policy09 import recent

REFERENCE = 960
REFIT = 64
REFERENCE_GAP = 24
HALF_WINDOWS = (12, 24)
BURST_SUPPORT = 8


def _phase_residuals(values, start, end, at, phases):
    block = values[start:end]
    if len(phases) == 0:
        return block
    return block - phases[np.arange(start - at, end - at) % len(phases)]


def _distributions(reference):
    scale = 1.4826 * np.median(np.abs(reference - np.median(reference)))
    floor = max(1e-12, 0.005 * abs(float(np.median(reference))))
    # A margin from the individual-reading scale prevents an artificially flat
    # window statistic from allowing trivial changes to fire.
    for half in HALF_WINDOWS:
        half_medians = np.median(sliding_window_view(reference, half), axis=-1)
        lower, center, upper = np.quantile(half_medians, [0.01, 0.5, 0.99])
        robust_spread = 1.4826 * np.median(np.abs(half_medians - center))
        margin = max(floor, 0.15 * scale)
        yield half, min(lower, center - 3.6 * robust_spread) - margin, max(
            upper, center + 3.6 * robust_spread
        ) + margin


def _run_lengths(values):
    # Exact repeats are appropriate for a flatline. A binary switching stream
    # can also go flat, so compare with repeat lengths previously observed.
    idx = np.r_[0, np.flatnonzero(values[1:] != values[:-1]) + 1]
    return np.arange(len(values)) - np.repeat(idx, np.diff(np.r_[idx, len(values)])) + 1


def shift_flags(values, seconds):
    """Identify simultaneous median displacement on adjacent, disjoint windows.

    Each reference fit precedes the current chunk and skips a short recent
    buffer after startup. Within a chunk each observation depends only on its
    own prefix, regardless of how many later rows the caller provides.
    """
    values = np.asarray(values, dtype=float)
    n = len(values)
    shift, flat = np.zeros(n, dtype=bool), np.zeros(n, dtype=bool)
    runs = _run_lengths(values)
    for start in range(WARM, n, REFIT):
        end = min(n, start + REFIT)
        reference_end = max(WARM, start - REFERENCE_GAP)
        reference_start = max(0, reference_end - REFERENCE)
        history = values[reference_start:reference_end]
        period, _ = _season(history, seconds)
        if period:
            tail = history[-period * (len(history) // period):]
            phases = np.median(tail.reshape(-1, period), axis=0)
        else:
            phases = ()
        reference = _phase_residuals(values, reference_start, reference_end, reference_end, phases)
        for half, lower, upper in _distributions(reference):
            sample = _phase_residuals(values, start - 2 * half + 1, end, reference_end, phases)
            medians = np.median(sliding_window_view(sample, half), axis=-1)
            earlier, current = medians[:-half], medians[half:]
            shift[start:end] |= ((earlier < lower) & (current < lower)) | (
                (earlier > upper) & (current > upper)
            )
        if np.count_nonzero(np.diff(history)) >= len(history) // 8 and len(np.unique(history)) >= 4:
            baseline_repeat = int(np.max(_run_lengths(history)))
            flat[start:end] = runs[start:end] >= max(32, 2 * baseline_repeat)
    return shift, flat


def screened_flags(values, seconds):
    """Keep legacy starts except unsupported extreme-only starts in bursty histories."""
    n = len(values)
    strong, extreme, unusually_large = np.zeros((3, n), dtype=bool)
    if n <= WARM:
        return strong
    detector = Detector(np.asarray(values[:WARM], dtype=float).tolist(), seconds)
    pending = 0
    for index in range(WARM, n):
        value = float(values[index])
        result = detector.step(value)
        fired = result["fired"]
        bursty = result["mode"] in {"bursty", "sparse"}
        if result["start"] and (not bursty or fired != ["extreme"]):
            strong[index] = True
        elif result["start"]:
            pending = BURST_SUPPORT
        if pending:
            # The outer episode group can open on later supporting evidence.
            # Its timestamp is that observation, without backdating.
            extreme[index] = "extreme" in fired
            plan = detector.plan
            residual = value - (result["expected"] - plan.center)
            unusually_large[index] = (
                residual < plan.floor - (plan.center - plan.floor)
                or residual > plan.ceiling + (plan.ceiling - plan.center)
            )
            if any(rule != "extreme" for rule in fired):
                strong[index] = True
            pending -= 1
    return strong | (extreme & ((recent(extreme, BURST_SUPPORT) >= 2) | unusually_large))


def signals(values, seconds):
    """Return a numeric flag for each row and readable reasons for the release desk."""
    shift, flat = shift_flags(values, seconds)
    screened = screened_flags(values, seconds)
    flags = (shift | flat | screened).astype(float)
    sources = (
        ("sustained displacement", shift),
        ("unusual flatline", flat),
        ("supported statistical excursion", screened),
    )
    return flags, sources
