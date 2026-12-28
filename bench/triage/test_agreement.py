#!/usr/bin/env python3
# @file test_agreement.py
# @brief Tests agreement.py against values that were worked out by hand.
# @author Santiago Caicedo
# @date 2026-12-28
# @since 0.7.0
# @copyright Apache-2.0

"""Tests agreement.py against values that were worked out by hand."""

import unittest

from agreement import adjusted_rand, pairs


class Agreement(unittest.TestCase):
    """The pairs, and the index that comes from them."""

    def test_equal_groups_with_other_names(self):
        """The names of the groups do not count."""
        self.assertEqual(pairs("aabb", "xxyy"), (2, 0, 0, 4))
        self.assertEqual(adjusted_rand("aabb", "xxyy"), 1.0)

    def test_one_group_and_all_alone(self):
        """Where the formula divides by zero, both are equal."""
        self.assertEqual(adjusted_rand("aaa", "xxx"), 1.0)
        self.assertEqual(adjusted_rand("abc", "xyz"), 1.0)
        self.assertEqual(adjusted_rand("a", "x"), 1.0)
        # One against the other is not that case: they agree in nothing.
        self.assertEqual(adjusted_rand("aaa", "xyz"), 0.0)

    def test_by_hand(self):
        """Six things: {1,2,3}{4,5,6} and {1,2}{3,4}{5,6}.

        The first has 6 pairs in one group and the second 3. Of these, {1,2} and {5,6}
        are in one group of both. Of 15 pairs, 6 * 3 / 15 = 1.2 are expected, so the
        index is (2 - 1.2) / (4.5 - 1.2) = 0.2424...
        """
        first, second = [1, 1, 1, 2, 2, 2], "aabbcc"
        self.assertEqual(pairs(first, second), (2, 4, 1, 8))
        self.assertAlmostEqual(adjusted_rand(first, second), 0.8 / 3.3)
        self.assertAlmostEqual(adjusted_rand(second, first), 0.8 / 3.3)

    def test_worse_than_chance(self):
        """{1,2}{3,4} and {1,3}{2,4} share no pair: (0 - 2/3) / (2 - 2/3) = -0.5."""
        self.assertAlmostEqual(adjusted_rand("aabb", "xyxy"), -0.5)

    def test_other_lengths_are_refused(self):
        """Both lists are about the same things."""
        with self.assertRaises(ValueError):
            pairs("aab", "xx")


if __name__ == "__main__":
    unittest.main()
