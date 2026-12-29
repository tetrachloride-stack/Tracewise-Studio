"""NumPy-only self-checks. Run with python -m unittest test_safari."""
import unittest
import numpy as np
try:
    from . import safari as s
except ImportError:
    import safari as s


class SafariTest(unittest.TestCase):
    def test_only_prior_observations(self):
        x = np.random.default_rng(32).normal(size=1224)
        x[370:430] += 9
        full = s.scores(x)
        self.assertEqual(full.shape, x.shape)
        self.assertEqual(full.dtype, np.float64)
        self.assertTrue(np.all(full[:192] == 0))
        for end in (0, 16, 192, 193, 354, 371, 420, 889):
            np.testing.assert_array_equal(full[:end], s.scores(x[:end]))
        x[420:] *= 1e6
        np.testing.assert_array_equal(full[:420], s.scores(x)[:420])

    def test_raw_and_quantized_data(self):
        rng = np.random.default_rng(1)
        for x in (rng.integers(-2, 3, size=1000), np.r_[np.ones(400), np.zeros(400)]):
            y = s.scores(x)
            self.assertTrue(np.all(np.isfinite(y) & (y >= 0) & (y <= 1)))
            np.testing.assert_array_equal(y, s.scores(x))
        np.testing.assert_array_equal(s.scores(np.ones(300)), np.zeros(300))

    def test_shift_detected(self):
        x = np.random.default_rng(2026).normal(size=1024)
        x[280:328] += 10
        self.assertGreater(s.scores(x)[280:289].max(), .99)

    def test_ks_tail(self):
        # Reference values cross-checked with scipy.stats.kstwo.sf(x, 8).
        d = np.arange(1, 8, dtype=float) / 8
        reference = [0.997596741, .613409042, .161576271, .0225906372,
                     .00150930882, 3.62396240e-05, 1.19209290e-07]
        np.testing.assert_allclose(s._ks_tail(d), reference, rtol=1e-7)

    def test_incremental_ranks_match_fresh_loo(self):
        # With refits disabled, brute-force omit one reference at a time
        # and construct all remaining active cluster means from the raw data.
        x = np.random.default_rng(8).normal(size=79)
        f = s._features(x)
        warm = 45
        k = 4
        labels, counts, centers = s._cluster(f[:, :warm], k)
        labels = list(labels)
        got = s._rank_history(f, warm, k=k, epsilon=float('inf'))

        def dist(t, exclude=-1):
            rows = np.asarray(labels)
            use = np.arange(len(rows)) != exclude
            candidates = []
            for c in range(k):
                mask = (rows == c) & use
                center = f[:, :len(rows)][:, mask].mean(1) if mask.any() else np.full(2, np.inf)
                candidates.append(np.linalg.norm(f[:, t] - center))
            return np.array(candidates)

        for t in range(warm, len(x)):
            cal = np.array([dist(i, i).min() for i in range(t)])
            incoming = dist(t)
            self.assertAlmostEqual(got[t], np.mean(cal >= incoming.min()))
            labels.append(np.argmin(incoming))

    def test_invalid_input(self):
        for y in ([1, float('inf')], [float('nan')], np.ones((16, 2))):
            with self.assertRaises(ValueError):
                s.scores(y)
        with self.assertRaises(ValueError):
            s.scores(np.zeros(200), warmup=1)


if __name__ == "__main__":
    unittest.main()
