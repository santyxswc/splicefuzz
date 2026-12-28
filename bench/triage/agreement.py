#!/usr/bin/env python3
# @file agreement.py
# @brief How far two ways of grouping the same things agree.
# @author Santiago Caicedo
# @date 2026-12-28
# @since 0.7.0
# @copyright Apache-2.0

"""How far two ways of grouping the same things agree."""

from collections import Counter
from math import comb


def pairs(first, second):
    """Counts the pairs of things, by whether each way puts both in one group.

    Returns (same in both, only in the first, only in the second, in neither). Both
    lists have the group of each thing, in the same order.
    """
    both = sum(comb(count, 2) for count in Counter(zip(first, second, strict=True)).values())
    ours = sum(comb(count, 2) for count in Counter(first).values())
    theirs = sum(comb(count, 2) for count in Counter(second).values())
    return both, ours - both, theirs - both, comb(len(first), 2) - ours - theirs + both


def adjusted_rand(first, second):
    """Returns the adjusted Rand index (L. Hubert and P. Arabie, "Comparing
    partitions", 1985): 1 if both are equal, and about 0 if they agree as chance would.

    If both put everything in one group, or each thing in its own, they are equal and
    the formula divides by zero. That is 1 too.
    """
    both, ours, theirs, neither = pairs(first, second)
    total = both + ours + theirs + neither
    in_first, in_second = both + ours, both + theirs
    if ours == theirs == 0:
        return 1.0
    expected = in_first * in_second / total
    return (both - expected) / ((in_first + in_second) / 2 - expected)
