# test_sf_cli_targets.py
"""The CLI must recognise every documented target type."""
import contextlib
import unittest
from argparse import Namespace
from unittest.mock import patch

import sf
from floodplain import SpiderFootHelpers


class TestNormaliseTarget(unittest.TestCase):

    def test_asn_prefix_is_removed(self):
        for target in ("AS1234", "as1234", " AS1234 "):
            self.assertEqual(SpiderFootHelpers.normaliseTarget(target), "1234")

    def test_other_targets_are_unchanged(self):
        for target in ("1234", '"AS1234"', "as1234.example.com", "ASDF", "AS", "AS12x", "example.com"):
            self.assertEqual(SpiderFootHelpers.normaliseTarget(target), target)


class TestCliTargetTypes(unittest.TestCase):

    def resolve(self, target):
        """Run start_scan up to the point where the target type is known.

        Args:
            target (str): value of the -s option

        Returns:
            tuple: target passed to the scan, and its type
        """
        seen = []
        real = SpiderFootHelpers.targetTypeFromString

        def spy(value):
            result = real(value)
            seen.append((value.strip('"'), result))
            return result

        args = Namespace(s=target, t=None, m=None, u=None, x=False, r=False, S=None, D=None, o="csv", f=False, F=None, n=False, H=False)
        with patch.object(SpiderFootHelpers, "targetTypeFromString", side_effect=spy), \
                patch.object(sf, "SpiderFootDb"), patch.object(sf, "SpiderFoot"), \
                patch.object(sf.signal, "signal", side_effect=StopIteration):
            with contextlib.suppress(StopIteration, SystemExit):
                sf.start_scan({}, {}, args, None)
        return seen[-1]

    def test_documented_target_types(self):
        for target, expected in {
            "AS3333": ("3333", "BGP_AS_OWNER"),
            "3333": ("3333", "BGP_AS_OWNER"),
            "2001:db8::1": ("2001:db8::1", "IPV6_ADDRESS"),
            "2001:db8::/32": ("2001:db8::/32", "NETBLOCKV6_OWNER"),
            "1BoatSLRHtKNngkdXEeobR76b53LETtpyT": ("1BoatSLRHtKNngkdXEeobR76b53LETtpyT", "BITCOIN_ADDRESS"),
            "8.8.8.8": ("8.8.8.8", "IP_ADDRESS"),
            "192.0.2.0/24": ("192.0.2.0/24", "NETBLOCK_OWNER"),
            "example.com": ("example.com", "INTERNET_NAME"),
            "bob@example.com": ("bob@example.com", "EMAILADDR"),
            "+12345678901": ("+12345678901", "PHONE_NUMBER"),
            "bob": ("bob", "USERNAME"),
            "John Doe": ("John Doe", "HUMAN_NAME"),
        }.items():
            with self.subTest(target=target):
                self.assertEqual(self.resolve(target), expected)
