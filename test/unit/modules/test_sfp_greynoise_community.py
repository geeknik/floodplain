import json
import unittest

import pytest

from modules.sfp_greynoise_community import sfp_greynoise_community
from sflib import SpiderFoot
from test.unit.module_runner import ModuleRun, response


@pytest.mark.usefixtures
class TestModuleGreynoiseCommunity(unittest.TestCase):

    def _run(self, reply, code='200'):
        run = ModuleRun('sfp_greynoise_community', self.default_options, response(reply, code), api_key='key', age_limit_days=0)
        return run.send('IP_ADDRESS', '192.0.2.1')

    def test_opts(self):
        module = sfp_greynoise_community()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        module = sfp_greynoise_community()
        module.setup(SpiderFoot(self.default_options), {})

    def test_watches_only_addresses(self):
        self.assertEqual(set(sfp_greynoise_community().watchedEvents()), {'IP_ADDRESS', 'AFFILIATE_IPADDR'})

    def test_address_that_was_not_seen_does_not_stop_the_module(self):
        run = self._run('{"ip": "192.0.2.1", "noise": false, "riot": false, "message": "IP not observed scanning the internet."}', '404')
        self.assertFalse(run.module.errorState)
        run.send('IP_ADDRESS', '192.0.2.2')
        self.assertEqual(len(run.urls), 2)
        self.assertEqual(run.found(), [])

    def test_rejected_key_and_rate_limit_stop_the_module(self):
        for code in ('401', '403', '429'):
            with self.subTest(code=code):
                self.assertTrue(self._run('{"message": "error"}', code).module.errorState)

    def test_scanner_is_reported(self):
        run = self._run(json.dumps({'ip': '192.0.2.1', 'noise': True, 'classification': 'malicious', 'last_seen': '2026-12-01', 'name': 'unknown'}))
        self.assertEqual(len(run.found('MALICIOUS_IPADDR')), 1)
