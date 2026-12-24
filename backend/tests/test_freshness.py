import unittest
from datetime import UTC, datetime, timedelta

from app.services.freshness import freshness


class FreshnessTests(unittest.TestCase):
    def test_states(self):
        now = datetime.now(UTC)
        for enabled, age, expected in [
            (False, None, "DISABLED"),
            (False, 999, "DISABLED"),
            (True, None, "NO_SUCCESS"),
            (True, -1, "CLOCK_SKEW"),
            (True, 0, "FRESH"),
            (True, 120, "FRESH"),
            (True, 120.1, "STALE"),
        ]:
            last = None if age is None else now - timedelta(seconds=age)
            with self.subTest(age=age, enabled=enabled):
                self.assertEqual(freshness(enabled, last, 60, now), expected)

    def test_sqlite(self):
        now = datetime.now(UTC)
        self.assertEqual(freshness(True, now.replace(tzinfo=None), 60, now), "FRESH")
