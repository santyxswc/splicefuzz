#!/usr/bin/env python3
# @file stats.py
# @brief The statistics of the ablation: a rank test, its effect size, and a
#        correction for many tests.
# @details test_stats.py checks them against values that were worked by hand.
# @author Santiago Caicedo
# @date 2026-12-27
# @since 0.5.0
# @copyright Apache-2.0

"""The statistics of the ablation."""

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
