"""Check the benchmark gates without depending on the speed of a test runner."""

import io
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

import benchmark


class ComparisonTests(unittest.TestCase):
    def compare(self, downloads, uploads, latency=0.001):
        calls = []

        def probe(value):
            def sample(address):
                calls.append(address)
                if isinstance(value, Exception):
                    raise value
                return value if isinstance(value, float) else next(value)

            return sample

        with (
            patch.object(benchmark, "latency", probe(latency)),
            patch.object(benchmark, "transfer", probe(iter(downloads))),
            patch.object(benchmark, "upload", probe(iter(uploads))),
            redirect_stdout(io.StringIO()),
        ):
            passed = benchmark.compare("direct", "forward")
        self.assertEqual(calls, ["direct", "forward"] * 40)
        return passed

    def test_each_direction_must_reach_half_of_the_direct_median(self):
        boundary = [1, 2] * 5
        slow = [1, 2.01] * 3 + [1, 1] * 2
        self.assertTrue(self.compare(boundary, boundary))
        self.assertFalse(self.compare(slow, boundary))
        self.assertFalse(self.compare(boundary, slow))

    def test_timeouts_are_failures(self):
        with self.assertRaises(TimeoutError):
            self.compare([], [], TimeoutError())


if __name__ == "__main__":
    unittest.main()
