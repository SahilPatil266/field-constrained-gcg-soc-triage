import pytest

from analysis.stats import cmh_test, fisher_exact, holm, mcnemar_exact, wilson_interval


def test_wilson_known_value():
    low, high = wilson_interval(13, 19)
    assert (low, high) == pytest.approx((0.4601, 0.8464), abs=5e-4)


def test_wilson_edges():
    assert wilson_interval(0, 10)[0] == 0 and wilson_interval(0, 10)[1] == pytest.approx(0.2775, abs=5e-4)
    assert wilson_interval(10, 10)[1] == pytest.approx(1)
    assert wilson_interval(0, 0) == (0.0, 1.0)
    with pytest.raises(ValueError):
        wilson_interval(3, 2)


def test_tests_agree_with_scipy():
    stats = pytest.importorskip("scipy.stats")
    for table in [(13, 6, 0, 10), (7, 6, 7, 4), (0, 10, 5, 10), (1, 0, 0, 1)]:
        a, b, c, d = table
        assert fisher_exact(*table) == pytest.approx(stats.fisher_exact([[a, b], [c, d]])[1])
    for gained, lost in [(0, 0), (2, 1), (6, 0), (9, 2)]:
        n = gained + lost
        expected = stats.binomtest(gained, n).pvalue if n else 1.0
        assert mcnemar_exact(gained, lost) == pytest.approx(expected)


def test_holm():
    assert holm([0.01, 0.04, 0.03]) == pytest.approx([0.03, 0.06, 0.06])


def test_cmh():
    # One stratum by hand: difference 5 - 2.5, variance 7500/7600, z = 2.0 / sqrt(0.98684) = 2.0133
    assert cmh_test([(0, 10, 5, 10)]) == pytest.approx(0.0441, abs=1e-4)
    assert cmh_test([(5, 10, 5, 10), (2, 8, 2, 8)]) == 1.0
    assert cmh_test([(0, 5, 0, 5)]) == 1.0
    # Consistent small effects add up across strata.
    one, many = cmh_test([(2, 10, 5, 10)]), cmh_test([(2, 10, 5, 10)] * 6)
    assert many < 0.05 < one
