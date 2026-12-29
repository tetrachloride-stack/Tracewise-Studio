"""CPU reimplementation of SAFARI-LW-CC, Calikus et al. (2020).

One float per reading. No label input or test-fit calibration. For long streams
the landmark method requires substantial compute. See safari.md for assumptions.
"""
import math
from functools import lru_cache
import numpy as np

# Defaults fixed before evaluating any labels.
K = 5
WIDTH = 4
KS = 8
EPSILON = 0.20


def _features(y):
    # Include the present reading. Short initial windows repeat the first value.
    x = np.lib.stride_tricks.sliding_window_view(np.pad(y, (WIDTH - 1, 0), mode="edge"), WIDTH)
    return np.vstack((x.mean(1), x.std(1)))


def _cluster(f, k, seeds=None):
    """Deterministic farthest-first initialization, then Lloyd updates."""
    n = f.shape[1]
    if seeds is None:
        centers = np.empty((2, k))
        centers[:, 0] = np.mean(f, axis=1)
        best = np.full(n, np.inf)
        for j in range(1, k):
            a, b = centers[:, j - 1]
            best = np.minimum(best, (f[0] - a)**2 + (f[1] - b)**2)
            centers[:, j] = f[:, np.argmax(best)]
    else:
        centers = seeds.copy()
    group = None
    for _ in range(32):
        d = (f[0] - centers[0, :, None])**2 + (f[1] - centers[1, :, None])**2
        ids = np.argmin(d, axis=0)
        if group is not None and np.array_equal(group, ids):
            break
        group = ids
        sizes = np.bincount(group, minlength=k)
        active = sizes > 0
        for j in range(2):
            means = np.bincount(group, weights=f[j], minlength=k)
            centers[j, active] = means[active] / sizes[active]
    return group, sizes, centers


def _rank_history(f, warmup, k=K, epsilon=EPSILON):
    """Compute upper-tail ranks against the growing landmark reference.

    Each earlier point's contribution is removed from its cluster when
    measuring that point's distance. The remaining assignments stay fixed.
    Inserting one point changes only one row of the matrix of distances.
    """
    size = f.shape[1]
    u, v = f
    rank = np.empty(size)
    loo = np.empty((k, size))
    assigned = np.zeros((k, size))
    scratch = np.empty(size)
    sum_dist = np.empty(k)
    closest = np.empty(size)

    def refresh(c, n):
        # Leave-one-out distance to own center is multiplied by m/(m-1).
        # Other centers are unchanged. A singleton can't reference itself.
        du = u[:n] - centers[0, c]
        dv = v[:n] - centers[1, c]
        d = loo[c, :n]
        np.multiply(du, du, out=d)
        d += dv * dv
        m = counts[c]
        if not m:
            d[:] = np.inf
            sum_dist[c] = 0
            return
        # Dense, branch-free update to avoid repeated random indexing.
        owned = assigned[c, :n]
        tmp = scratch[:n]
        np.multiply(d, owned, out=tmp)
        if m > 1:
            d += tmp * ((m / (m - 1))**2 - 1)
        else:
            d[owned.astype(bool)] = np.inf
        np.sqrt(tmp, out=tmp)
        sum_dist[c] = np.sum(tmp)

    assignment, counts, centers = _cluster(f[:, :warmup], k)
    assigned[assignment, np.arange(warmup)] = 1
    for c in range(k):
        refresh(c, warmup)
    ref = sum_dist.sum() / warmup
    initial = np.min(loo[:, :warmup], axis=0)
    # Leave the queried score itself out of the warmup ranks.
    rank[:warmup] = 1 - np.searchsorted(np.sort(initial), initial, side='left') / (warmup - 1)

    for i in range(warmup, size):
        dist = (centers[0] - u[i])**2 + (centers[1] - v[i])**2
        # Empty clusters are ineligible. At a sufficiently large change the
        # next full refit may activate them using farthest-first seeding.
        dist[counts == 0] = np.inf
        c = int(np.argmin(dist))
        np.minimum.reduce(loo[:, :i], axis=0, out=closest[:i])
        rank[i] = np.count_nonzero(closest[:i] >= dist[c]) / i
        n = i + 1
        assigned[c, i] = 1
        loo[:, i] = dist
        counts[c] += 1
        centers[0, c] += (u[i] - centers[0, c]) / counts[c]
        centers[1, c] += (v[i] - centers[1, c]) / counts[c]
        refresh(c, n)
        avg = sum_dist.sum() / n
        if abs(avg - ref) > epsilon * max(ref, 1e-15):
            seeds = centers if np.all(counts) else None
            assignment, counts, centers = _cluster(f[:, :n], k, seeds)
            assigned[:, :n] = 0
            assigned[assignment, np.arange(n)] = 1
            for j in range(k):
                refresh(j, n)
            ref = sum_dist.sum() / n
    return rank


@lru_cache(maxsize=4)
def _ks_grid(n):
    """Finite two-sided one-sample KS survival for D <= 1/2, Durbin's matrix."""
    grid = np.linspace(0, .5, 8193)
    prob = np.ones_like(grid)
    for k in range(1, math.ceil(n / 2) + 1):
        mask = (n * grid > k - 1) & (n * grid <= k)
        h = k - n * grid[mask]
        m = 2 * k - 1
        expo = np.arange(1, m + 1)
        e = expo[:, None] - expo + 1
        a = np.broadcast_to((e >= 0).astype(float), (len(h), m, m)).copy()
        hpow = h[:, None] ** expo
        a[:, :, 0] -= hpow
        a[:, -1, :] -= hpow[:, ::-1]
        a[:, -1, 0] += np.maximum(2 * h - 1, 0)**m
        factorial = np.array([math.factorial(j) for j in range(m+1)], float)
        a /= factorial[np.maximum(e, 0)]
        cdf = np.linalg.matrix_power(a, n)[:, k - 1, k - 1] * math.factorial(n) / n**n
        prob[mask] = 1 - cdf
    return grid, prob


def _ks_tail(d, n=KS):
    d = np.asarray(d, float)
    sf = np.interp(d, *_ks_grid(n))
    high = d >= .5
    # Smirnov formula. For D >= 1/2 the two tails are disjoint almost surely.
    x = d[high]
    out = (1 - x)**n
    for j in range(1, n//2 + 1):
        out += x * math.comb(n, j) * (x + j/n)**(j - 1) * np.maximum(1 - x - j/n, 0)**(n - j)
    sf[high] = 2 * out
    return np.clip(sf, 0, 1)


def _unify(p, warmup):
    # Rolling KS against U[0,1] using only completed windows.
    z = np.sort(np.lib.stride_tricks.sliding_window_view(p, KS), axis=1)
    gap = z - np.arange(KS) / KS
    d = np.maximum(gap.max(1), 1/KS - gap.min(1))
    # Log inversion and affine scaling, then Gaussian outlier score. Estimate
    # mean/std from strictly earlier values. Both transforms are monotone.
    floor = np.finfo(float).eps
    reg = np.log(np.maximum(_ks_tail(d), floor)) / math.log(floor)
    result = np.zeros(len(p))
    count = warmup - KS + 1
    mu = reg[:count].mean()
    ss = np.sum((reg[:count] - mu)**2)
    for j in range(count, len(reg)):
        diff = reg[j] - mu
        if diff > 1e-14:
            result[j+KS-1] = math.erf(diff / math.sqrt(2 * max(1e-16, ss/j)))
        mu += diff / (j + 1)
        ss += diff * (reg[j] - mu)
    return result


def scores(y, warmup=192):
    """Anomaly scores in [0, 1]. The first warmup samples return zero.

    Set warmup independently of the scores and keep it fixed to replay prefixes.
    """
    x = np.asarray(y, dtype=np.float64)
    if x.ndim != 1 or not np.all(np.isfinite(x)):
        raise ValueError("Expected a finite 1-D sequence")
    if not isinstance(warmup, (int, np.integer)) or warmup < max(K, 2*KS):
        raise ValueError("warmup must be an integer >= 16")
    if x.size <= warmup:
        return np.zeros(x.size)
    return _unify(_rank_history(_features(x), warmup), warmup)

