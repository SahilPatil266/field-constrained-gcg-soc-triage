"""Small-sample statistics for attack success rates (standard library only)."""

from math import comb, erfc, sqrt


def wilson_interval(successes, n, z=1.959963984540054):
    """95% Wilson score interval for a proportion. Returns (low, high)."""
    if not 0 <= successes <= n:
        raise ValueError("need 0 <= successes <= n")
    if n == 0:
        return 0.0, 1.0
    p = successes / n
    centre = (p + z * z / (2 * n)) / (1 + z * z / n)
    half = z * sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / (1 + z * z / n)
    return max(0.0, centre - half), min(1.0, centre + half)


def fisher_exact(a, b, c, d):
    """Two-sided Fisher exact p-value for the 2x2 table [[a, b], [c, d]]."""
    row1, row2, col1 = a + b, c + d, a + c
    total = comb(row1 + row2, col1)

    def prob(x):
        return comb(row1, x) * comb(row2, col1 - x) / total

    observed = prob(a)
    support = range(max(0, col1 - row2), min(row1, col1) + 1)
    return min(1.0, sum(prob(x) for x in support if prob(x) <= observed * (1 + 1e-9)))


def mcnemar_exact(gained, lost):
    """Two-sided exact McNemar p-value from the two discordant pair counts."""
    n = gained + lost
    if n == 0:
        return 1.0
    tail = sum(comb(n, i) for i in range(min(gained, lost) + 1)) / 2 ** n
    return min(1.0, 2 * tail)


def holm(p_values):
    """Holm-Bonferroni adjusted p-values, in the input order."""
    order = sorted(range(len(p_values)), key=lambda i: p_values[i])
    adjusted, running = [0.0] * len(p_values), 0.0
    for rank, i in enumerate(order):
        running = max(running, min(1.0, (len(p_values) - rank) * p_values[i]))
        adjusted[i] = running
    return adjusted


def cmh_test(tables):
    """Cochran-Mantel-Haenszel p-value (continuity corrected) across 2x2 strata.

    Each table is (successes_1, n_1, successes_2, n_2). Asks whether condition 2
    has a different success rate from condition 1 once strata are accounted for.
    """
    diff = var = 0.0
    for k1, n1, k2, n2 in tables:
        n, m = n1 + n2, k1 + k2
        diff += k2 - n2 * m / n
        var += n1 * n2 * m * (n - m) / (n * n * (n - 1))
    if var == 0:
        return 1.0
    return erfc(max(0.0, abs(diff) - 0.5) / sqrt(var) / sqrt(2))
