"""Unit tests for src.calc. Expected to fail until add() is fixed."""

import unittest

from src.calc import add, divide, multiply, subtract


class TestCalc(unittest.TestCase):
    def test_add_positive(self):
        self.assertEqual(add(2, 3), 5)

    def test_add_zero(self):
        self.assertEqual(add(0, 7), 7)

    def test_add_negative(self):
        self.assertEqual(add(-4, 1), -3)

    def test_subtract(self):
        self.assertEqual(subtract(10, 4), 6)

    def test_multiply(self):
        self.assertEqual(multiply(3, 4), 12)

    def test_divide(self):
        self.assertEqual(divide(8, 2), 4)


if __name__ == "__main__":
    unittest.main()
