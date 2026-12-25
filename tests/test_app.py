"""Run from the repo root: python -m unittest discover tests"""
import random
import string
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "passgen"))
import app as passgen  # noqa: E402


class PassgenTest(unittest.TestCase):
    def setUp(self):
        passgen.rate_buckets.clear()
        self.client = passgen.app.test_client()

    def set(self, **settings):
        patch = mock.patch.multiple(passgen, **settings)
        patch.start()
        self.addCleanup(patch.stop)

    def allowed(self, attempts, **headers):
        """How many of `attempts` requests get through."""
        return sum(
            self.client.get("/api/generate", headers=headers).status_code == 200
            for _ in range(attempts)
        )

    def test_seeding_random_does_not_repeat_passwords(self):
        random.seed(1)
        first = passgen.generate_password(32, True, True, True)
        random.seed(1)
        self.assertNotEqual(first, passgen.generate_password(32, True, True, True))

    def test_length_and_selected_groups(self):
        for _ in range(200):
            pw = passgen.generate_password(8, True, True, True)
            self.assertEqual(len(pw), 8)
            for group in (string.ascii_uppercase, string.digits, string.punctuation):
                self.assertTrue(set(pw) & set(group))

    def test_visitors_behind_the_proxy_have_separate_limits(self):
        self.set(CLIENT_IP_HEADER="CF-Connecting-IP")
        self.assertEqual(self.allowed(61, **{"CF-Connecting-IP": "203.0.113.1"}), 60)
        self.assertEqual(self.allowed(1, **{"CF-Connecting-IP": "203.0.113.2"}), 1)

    def test_ipv6_is_limited_per_64(self):
        self.set(CLIENT_IP_HEADER="CF-Connecting-IP")
        self.allowed(60, **{"CF-Connecting-IP": "2001:db8::1"})
        self.assertEqual(self.allowed(1, **{"CF-Connecting-IP": "2001:db8::2"}), 0)
        self.assertEqual(self.allowed(1, **{"CF-Connecting-IP": "2001:db8:0:1::1"}), 1)

    def test_header_is_ignored_when_not_configured_or_invalid(self):
        self.set(CLIENT_IP_HEADER="")
        self.allowed(1, **{"CF-Connecting-IP": "203.0.113.1"})
        self.set(CLIENT_IP_HEADER="CF-Connecting-IP")
        self.allowed(1, **{"CF-Connecting-IP": "not-an-ip"})
        self.assertEqual(list(passgen.rate_buckets), ["127.0.0.1"])

    def test_no_trusted_tier_without_a_configured_key(self):
        self.set(API_KEY="")
        self.assertEqual(self.allowed(61, **{"X-API-Key": ""}), 60)
        self.assertEqual(self.allowed(1, **{"X-API-Key": "CHANGE_ME_API_KEY"}), 0)

    def test_only_the_configured_key_is_trusted(self):
        self.set(API_KEY="test-key")
        self.assertEqual(self.allowed(61, **{"X-API-Key": "wrong-é"}), 60)
        self.assertEqual(self.allowed(1, **{"X-API-Key": "test-key"}), 1)

    def test_idle_visitors_are_forgotten(self):
        self.set(last_cleanup=0.0)
        with mock.patch.object(passgen.time, "time", return_value=1000.0):
            passgen.check_rate_limit("203.0.113.1", False)
        with mock.patch.object(passgen.time, "time", return_value=1100.0):
            passgen.check_rate_limit("203.0.113.2", False)
        self.assertEqual(list(passgen.rate_buckets), ["203.0.113.2"])


if __name__ == "__main__":
    unittest.main()
