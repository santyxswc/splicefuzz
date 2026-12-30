#!/usr/bin/env python3
# @file stats.py
# @brief The statistics of the ablation and of the evaluation: a rank test, its
#        effect size, a correction for many tests, intervals of a median and of
#        the ratio of two, and what is needed for the time until a bug.
# @details test_stats.py checks them against values that were worked by hand,
#          computed in another way, or published.
# @author Santiago Caicedo
# @date 2026-12-27
# @since 0.5.0
# @copyright Apache-2.0

"""The statistics of the ablation and of the evaluation."""

import itertools
import math
import random
import statistics
from collections import defaultdict


def doubled_ranks(values):
    """Returns twice the rank of each value, from 2 up. Equal values share the
    mean of their ranks, which can end in a half, so twice of it is whole."""
    ordered = sorted(values)
    first, last = {}, {}
    for place, value in enumerate(ordered, start=1):
        first.setdefault(value, place)
        last[value] = place
    return [first[value] + last[value] for value in values]


def superiority(ours, theirs):
    """Returns the A12 of Vargha and Delaney: how often a value of the first
    group is above one of the second, where two equal ones count as a half."""
    above = sum((x > y) + 0.5 * (x == y) for x in ours for y in theirs)
    return above / (len(ours) * len(theirs))


def mann_whitney(ours, theirs):
    """Returns the U of the first group and the p-value of the two-sided test.

    The p-value is exact, also with equal values: of all the ways to divide the
    values in two groups of these sizes, the part whose U is at least as far
    from its mean as this one. The ways are counted by their sum of ranks, one
    value after another, so nothing is enumerated.
    """
    size = len(ours)
    ranks = doubled_ranks([*ours, *theirs])
    # ways[k][s]: how many choices of k values have s as twice their rank sum.
    ways = [defaultdict(int) for _ in range(size + 1)]
    ways[0][0] = 1
    for rank in ranks:
        for chosen in range(size, 0, -1):
            for total, count in list(ways[chosen - 1].items()):
                ways[chosen][total + rank] += count
    observed = sum(ranks[:size])
    # Twice the mean of the rank sum.
    centre = size * (len(ranks) + 1)
    distance = abs(observed - centre)
    extreme = sum(count for total, count in ways[size].items() if abs(total - centre) >= distance)
    u = observed / 2 - size * (size + 1) / 2
    return u, extreme / sum(ways[size].values())


def holm(p_values):
    """Returns the p-values corrected with the method of Holm, in their order:
    below 0.05 there, all of them together have one chance in twenty of a
    false one."""
    order = sorted(range(len(p_values)), key=lambda place: p_values[place])
    corrected = [0.0] * len(p_values)
    highest = 0.0
    for done, place in enumerate(order):
        highest = max(highest, min(1.0, (len(p_values) - done) * p_values[place]))
        corrected[place] = highest
    return corrected


def median_band(values, confidence):
    """Returns the two order statistics around the median that contain the median
    of the population with at least this confidence, the narrowest such pair, for
    any distribution. With too few values there is none, and it is the range."""
    ordered = sorted(values)
    size = len(ordered)
    place = 0
    # The k smallest and the k largest are left out. The interval misses if fewer
    # than k + 1 values fall on one side of the median, each with a chance of a half.
    for left_out in range(1, size):
        missed = 2 * sum(math.comb(size, few) for few in range(left_out + 1)) / 2 ** size
        if left_out >= size - 1 - left_out or 1 - missed < confidence:
            break
        place = left_out
    return ordered[place], ordered[size - 1 - place]


def ratio_interval(ours, theirs, confidence, resamples, seed):
    """Returns an interval of the ratio of the median of the first group to the one
    of the second: the percentiles of that ratio over samples that are drawn from
    each group with replacement. The same seed gives the same interval."""
    # Only random() is promised to give the same numbers in every version of Python.
    source = random.Random(seed)

    def median_of_sample(values):
        return statistics.median(values[int(source.random() * len(values))] for _ in values)

    ratios = sorted(median_of_sample(ours) / median_of_sample(theirs) for _ in range(resamples))
    outside = int((1 - confidence) / 2 * resamples)
    return ratios[outside], ratios[resamples - 1 - outside]


# In what follows an observation is a pair: a time, and whether the bug was found then.
# If not, the repetition ended at that time without it, and is censored.

def survival(observations):
    """Returns the estimate of Kaplan and Meier: for each time at which a bug was
    found, the share that has not found it after that."""
    left = 1.0
    steps = []
    for time in sorted({time for time, found in observations if found}):
        at_risk = sum(other >= time for other, _ in observations)
        events = sum(found and other == time for other, found in observations)
        left *= 1 - events / at_risk
        steps.append((time, left))
    return steps


def survival_median(observations):
    """Returns the first time at which half or fewer have not found the bug, or None
    if that never happens."""
    # Products of fractions can end just above a half that they are.
    return next((time for time, left in survival(observations) if left <= 0.5 + 1e-12), None)


def restricted_mean(observations, horizon):
    """Returns the mean time until the bug where none counts for more than the
    horizon: the area under the estimate of Kaplan and Meier up to it."""
    area, before, left = 0.0, 0.0, 1.0
    for time, after in survival(observations):
        if time >= horizon:
            break
        area += left * (time - before)
        before, left = time, after
    return area + left * (horizon - before)


def _log_rank_scores(observations):
    """Returns for each observation the bugs found minus the ones expected of it: the
    sum over a group is what the log-rank test looks at."""
    hazard = []
    for time in sorted({time for time, found in observations if found}):
        at_risk = sum(other >= time for other, _ in observations)
        events = sum(found and other == time for other, found in observations)
        hazard.append((time, events / at_risk))
    return [found - math.fsum(rate for time, rate in hazard if time <= own)
            for own, found in observations]


def log_rank(ours, theirs):
    """Returns how many of the first group found the bug, how many would have if both
    groups were alike, and the p-value of the usual log-rank test, from the
    chi-squared distribution."""
    both = [*ours, *theirs]
    observed = sum(found for _, found in ours)
    expected = observed - math.fsum(_log_rank_scores(both)[:len(ours)])
    variance = 0.0
    for time in {time for time, found in both if found}:
        at_risk = sum(other >= time for other, _ in both)
        of_ours = sum(other >= time for other, _ in ours)
        events = sum(found and other == time for other, found in both)
        if at_risk > 1:
            share = of_ours / at_risk
            variance += events * share * (1 - share) * (at_risk - events) / (at_risk - 1)
    if variance == 0:
        return observed, expected, 1.0
    return observed, expected, math.erfc(math.sqrt((observed - expected) ** 2 / variance / 2))


def log_rank_exact(ours, theirs):
    """Returns the exact p-value of the log-rank test: of all the ways to divide the
    observations in two groups of these sizes, the part where the first group is at
    least as far from what is expected as here. It counts them one by one, which is
    184 756 for ten and ten, so it is for small groups."""
    scores = _log_rank_scores([*ours, *theirs])
    observed = abs(math.fsum(scores[:len(ours)]))
    # Sums of the same numbers in another order differ in their last digits.
    extreme = sum(abs(sum(group)) >= observed - 1e-9
                  for group in itertools.combinations(scores, len(ours)))
    return extreme / math.comb(len(scores), len(ours))
