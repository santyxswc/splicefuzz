#!/usr/bin/env python3
# @file test_stats.py
# @brief Checks the statistics of the ablation against values worked by hand.
# @details ./dev.sh bench python3 -B bench/ablation/test_stats.py
# @author Santiago Caicedo
# @date 2026-12-27
# @since 0.5.0
# @copyright Apache-2.0

"""Checks the statistics of the ablation against values worked by hand."""

import unittest

from stats import doubled_ranks, holm, mann_whitney, superiority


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


if __name__ == "__main__":
    unittest.main()
