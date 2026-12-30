#!/usr/bin/env python3
# @file test_stats.py
# @brief Checks the statistics of the ablation and of the evaluation.
# @details ./dev.sh bench python3 -B bench/test_stats.py
# @author Santiago Caicedo
# @date 2026-12-27
# @since 0.5.0
# @copyright Apache-2.0

"""Checks the statistics of the ablation and of the evaluation."""

import itertools
import math
import statistics
import unittest

from stats import (
    doubled_ranks, holm, log_rank, log_rank_exact, mann_whitney, median_band, ratio_interval,
    restricted_mean, superiority, survival, survival_median,
)


class Ranks(unittest.TestCase):
    """The ranks that everything else is made of."""

    def test_equal_values_share_the_mean_of_their_ranks(self):
        """10 has the ranks 1 and 2, 20 has 3, and 30 has 4, 5 and 6."""
        self.assertEqual(doubled_ranks([30, 10, 20, 30, 10, 30]), [10, 3, 6, 10, 3, 10])


class MannWhitney(unittest.TestCase):
    """The test, two-sided and exact."""

    def test_two_groups_apart(self):
        """Of the 20 ways to choose 3 of 6, only the lowest three and the
        highest three are as far apart."""
        self.assertEqual(mann_whitney([1, 2, 3], [4, 5, 6]), (0, 2 / 20))
        self.assertEqual(mann_whitney([4, 5, 6], [1, 2, 3]), (9, 2 / 20))

    def test_two_groups_that_overlap(self):
        """The ranks 1, 2 and 4 add up to 7. The sums up to 7 are 6 and 7, one
        way each, and as many are on the other side."""
        self.assertEqual(mann_whitney([1, 2, 4], [3, 5, 6]), (1, 4 / 20))

    def test_equal_values(self):
        """The ranks are 1.5, 1.5, 3.5, 3.5, 5.5 and 5.5. The first group has
        6.5. Only it, with either of the two 3.5, is that low, and as many are
        that high."""
        self.assertEqual(mann_whitney([1, 1, 2], [2, 3, 3]), (0.5, 4 / 20))

    def test_nothing_but_equal_values(self):
        """No difference at all: every way is as far from the mean."""
        self.assertEqual(mann_whitney([7] * 10, [7] * 10), (50, 1))

    def test_groups_of_different_size(self):
        """One value under three: 1 of the 4 places is as low, 1 as high."""
        self.assertEqual(mann_whitney([1], [2, 3, 4]), (0, 2 / 4))

    def test_ten_and_ten_apart(self):
        """There are 184756 ways to choose 10 of 20, and two of them are this."""
        low, high = list(range(10)), list(range(10, 20))
        self.assertEqual(mann_whitney(low, high), (0, 2 / 184756))

    def test_the_critical_value_of_the_printed_tables(self):
        """For 10 and 10 at 0.05 on two sides the tables have 23: a U of 23 is
        significant, and one of 24 is not. Each number says how many of the
        others a value is above, so U is their sum."""
        theirs = [10 * place for place in range(1, 11)]
        for wins, significant in (([0] * 7 + [3, 10, 10], True), ([0] * 7 + [4, 10, 10], False)):
            ours = [10 * won + 5 + place / 100 for place, won in enumerate(wins)]
            u, p = mann_whitney(ours, theirs)
            self.assertEqual(u, sum(wins))
            self.assertEqual(p < 0.05, significant)


class EffectSize(unittest.TestCase):
    """The A12 of Vargha and Delaney."""

    def test_how_often_one_is_above_the_other(self):
        """All, none, and of the pairs of the third, 1 of 9 above by a half."""
        self.assertEqual(superiority([4, 5], [1, 2]), 1)
        self.assertEqual(superiority([1, 2], [4, 5]), 0)
        self.assertEqual(superiority([1, 1, 2], [2, 3, 3]), 0.5 / 9)

    def test_it_is_u_over_the_pairs(self):
        """U counts the same pairs."""
        ours, theirs = [3, 8, 8, 1], [8, 2, 5]
        self.assertAlmostEqual(superiority(ours, theirs), mann_whitney(ours, theirs)[0] / 12)


class Holm(unittest.TestCase):
    """The correction for many tests."""

    def test_the_smallest_is_multiplied_most(self):
        """0.01 by 3, 0.02 by 2, and 0.03 by 1, which cannot be under 0.04."""
        for found, expected in zip(holm([0.03, 0.01, 0.02]), [0.04, 0.03, 0.04]):
            self.assertAlmostEqual(found, expected)

    def test_none_is_above_one(self):
        """0.6 by 2 is 1.2."""
        self.assertEqual(holm([0.6, 0.9]), [1, 1])


class Band(unittest.TestCase):
    """The band around a median."""

    def test_the_places_are_the_ones_of_the_tables(self):
        """The tables of the sign test: the 1st and 6th of 6 (96.9 %), the 2nd and 9th
        of 10 (97.9 %), the 6th and 15th of 20 (95.9 %)."""
        for size, first, last in ((6, 1, 6), (8, 1, 8), (9, 2, 8), (10, 2, 9), (20, 6, 15)):
            self.assertEqual(median_band(range(1, size + 1), 0.95), (first, last), size)

    def test_few_values_give_their_range(self):
        """The 1st and 5th of 5 have the median with 93.75 %, and nothing is wider."""
        self.assertEqual(median_band([3, 1, 2, 5, 4], 0.95), (1, 5))
        self.assertEqual(median_band([7], 0.95), (7, 7))

    def test_it_has_the_median_as_often_as_it_says(self):
        """Counted: all the ways in which 10 values fall below or above the median."""
        inside = sum(2 <= bin(sides).count("1") <= 8 for sides in range(2 ** 10))
        self.assertGreaterEqual(inside / 2 ** 10, 0.95)
        inside = sum(3 <= bin(sides).count("1") <= 7 for sides in range(2 ** 10))
        self.assertLess(inside / 2 ** 10, 0.95)


class Ratio(unittest.TestCase):
    """The interval of the ratio of two medians."""

    def test_groups_without_spread_have_an_exact_ratio(self):
        """Every sample is the same."""
        self.assertEqual(ratio_interval([9, 9, 9], [10, 10, 10], 0.95, 200, 1), (0.9, 0.9))

    def test_it_repeats(self):
        """The seed decides it."""
        first = ratio_interval([1, 2, 3, 4], [2, 3, 4, 5], 0.95, 500, 8)
        self.assertEqual(first, ratio_interval([1, 2, 3, 4], [2, 3, 4, 5], 0.95, 500, 8))

    def test_it_is_the_one_of_all_the_samples(self):
        """Two groups of three have 27 samples each, so the 729 ratios can be listed.
        The chosen confidence is not at a jump of their distribution."""
        ours, theirs = [10, 13, 17], [11, 19, 23]
        ratios = sorted(statistics.median(a) / statistics.median(b)
                        for a in itertools.product(ours, repeat=3)
                        for b in itertools.product(theirs, repeat=3))
        expected = ratios[int(0.05 * 729)], ratios[728 - int(0.05 * 729)]
        self.assertEqual(ratio_interval(ours, theirs, 0.9, 20000, 3), expected)


# The weeks until a relapse of leukemia in the trial of Freireich and others (Blood 21,
# 1963), the example of many textbooks. A + is an observation without a relapse.
TREATED = [(6, 1), (6, 1), (6, 1), (7, 1), (10, 1), (13, 1), (16, 1), (22, 1), (23, 1),
           (6, 0), (9, 0), (10, 0), (11, 0), (17, 0), (19, 0), (20, 0), (25, 0), (32, 0),
           (32, 0), (34, 0), (35, 0)]
PLACEBO = [(weeks, 1) for weeks in (1, 1, 2, 2, 3, 4, 4, 5, 5, 8, 8, 8, 8, 11, 11, 12, 12, 15,
                                    17, 22, 23)]


class Survival(unittest.TestCase):
    """The time until a bug."""

    def test_the_estimate_of_the_example(self):
        """The factors by hand: 18/21, 16/17, 14/15, 11/12, 10/11, 6/7, 5/6."""
        left, expected = 1.0, []
        for time, top, bottom in ((6, 18, 21), (7, 16, 17), (10, 14, 15), (13, 11, 12),
                                  (16, 10, 11), (22, 6, 7), (23, 5, 6)):
            left *= top / bottom
            expected.append((time, left))
        for (time, share), (wanted, value) in zip(survival(TREATED), expected, strict=True):
            self.assertEqual(time, wanted)
            self.assertAlmostEqual(share, value)

    def test_the_medians_of_the_example(self):
        """The published ones are 23 and 8 weeks."""
        self.assertEqual(survival_median(TREATED), 23)
        self.assertEqual(survival_median(PLACEBO), 8)
        self.assertIsNone(survival_median([(5, 1), (9, 0), (9, 0)]))

    def test_the_mean_without_censoring_is_the_mean(self):
        """And with a horizon, the mean of what is cut at it."""
        self.assertAlmostEqual(restricted_mean(PLACEBO, 23), 182 / 21)
        self.assertAlmostEqual(restricted_mean(PLACEBO, 10),
                               sum(min(time, 10) for time, _ in PLACEBO) / 21)

    def test_the_mean_is_the_area(self):
        """Summed in small steps under the estimate."""
        steps = survival(TREATED)
        area = sum(next((left for time, left in reversed(steps) if time <= tick / 100), 1.0)
                   for tick in range(3000)) / 100
        self.assertAlmostEqual(restricted_mean(TREATED, 30), area)

    def test_nobody_found_it(self):
        """The mean is the horizon."""
        self.assertEqual(restricted_mean([(60, 0), (60, 0)], 60), 60)


class LogRank(unittest.TestCase):
    """The comparison of two groups of times."""

    def test_the_example(self):
        """The published statistic is 16.793 with one degree of freedom."""
        observed, expected, p_value = log_rank(TREATED, PLACEBO)
        self.assertEqual(observed, 9)
        self.assertAlmostEqual(expected, 19.25, places=2)
        self.assertAlmostEqual(p_value, math.erfc(math.sqrt(16.793 / 2)), places=8)

    def test_both_sides_agree(self):
        """What one group has more, the other has less."""
        ours, theirs = log_rank(TREATED, PLACEBO), log_rank(PLACEBO, TREATED)
        self.assertAlmostEqual(ours[0] - ours[1], theirs[1] - theirs[0])
        self.assertAlmostEqual(ours[2], theirs[2])

    def test_exact_by_hand(self):
        """Times 1, 2 against 3, 4: of the six ways, that one and its opposite are the
        furthest, so p is 1/3."""
        self.assertAlmostEqual(log_rank_exact([(1, 1), (2, 1)], [(3, 1), (4, 1)]), 1 / 3)

    def test_exact_of_equal_groups(self):
        """Nothing is nearer than no difference."""
        self.assertEqual(log_rank_exact([(5, 0)] * 3, [(5, 0)] * 3), 1)
        self.assertEqual(log_rank([(5, 0)] * 3, [(5, 0)] * 3)[2], 1)

    def test_exact_of_ten_and_ten(self):
        """All before all: two of the 184 756 ways."""
        ours = [(time, 1) for time in range(1, 11)]
        self.assertAlmostEqual(log_rank_exact(ours, [(60, 0)] * 10), 2 / math.comb(20, 10))


if __name__ == "__main__":
    unittest.main()
