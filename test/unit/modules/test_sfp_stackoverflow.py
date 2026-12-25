import pytest
import unittest
import json

from modules.sfp_stackoverflow import sfp_stackoverflow
from sflib import SpiderFoot
from test.unit.module_runner import ModuleRun, response


@pytest.mark.usefixtures
class TestModuleStackoverflow(unittest.TestCase):

    def test_opts(self):
        module = sfp_stackoverflow()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_stackoverflow()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_stackoverflow()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_stackoverflow()
        self.assertIsInstance(module.producedEvents(), list)

    def _run(self, text, **opts):
        def answer(url):
            if '/search/' in url:
                return response(json.dumps({'items': [{'question_id': 1, 'body': text, 'excerpt': ''}]}))
            return response(json.dumps({'items': [{'owner': {'display_name': 'bob&#39;s'}}]}))

        return ModuleRun('sfp_stackoverflow', self.default_options, answer, **opts).send('DOMAIN_NAME', 'example.com')

    def test_addresses_in_the_text_are_reported(self):
        run = self._run('ping 8.8.8.8, 192.168.0.1, 999.1.1.1 or 1.2.3.4.5; also 2001:4860:4860::8888 and std::string Cafe::add')
        self.assertEqual(run.found('AFFILIATE_IPADDR'), ['8.8.8.8'])
        self.assertEqual(run.found('AFFILIATE_IPV6_ADDRESS'), ['2001:4860:4860::8888'])
        self.assertEqual(run.found('USERNAME'), ["bob's"])

    def test_deleted_author_is_not_reported(self):
        def answer(url):
            return response('{"items": [{"question_id": 1, "body": "x", "excerpt": "y"}]}' if '/search/' in url else '{"items": []}')

        run = ModuleRun('sfp_stackoverflow', self.default_options, answer).send('DOMAIN_NAME', 'example.com')
        self.assertEqual({kind for kind, _ in run.found()}, {'RAW_RIR_DATA'})

    def test_api_key_is_sent(self):
        self.assertTrue(all('key=abc' in url for url in self._run('text', api_key='abc').urls))
        self.assertFalse(any('key=' in url for url in self._run('text').urls))
