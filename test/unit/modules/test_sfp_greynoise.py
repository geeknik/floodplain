import time
import json
import pytest
import unittest

from modules.sfp_greynoise import sfp_greynoise
from sflib import SpiderFoot
from floodplain import SpiderFootEvent, SpiderFootTarget
from test.unit.module_runner import ModuleRun, response


@pytest.mark.usefixtures
class TestModuleGreynoise(unittest.TestCase):

    def test_opts(self):
        module = sfp_greynoise()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_greynoise()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_greynoise()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_greynoise()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_no_api_key_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_greynoise()
        module.setup(sf, dict())

        target_value = 'example target value'
        target_type = 'IP_ADDRESS'
        target = SpiderFootTarget(target_value, target_type)
        module.setTarget(target)

        event_type = 'ROOT'
        event_data = 'example data'
        event_module = ''
        source_event = ''
        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)

        result = module.handleEvent(evt)

        self.assertIsNone(result)
        self.assertTrue(module.errorState)

    def test_old_record_does_not_hide_the_others(self):
        records = [
            {'ip': address, 'seen': True, 'classification': 'malicious', 'last_seen': last_seen}
            for address, last_seen in (('192.0.2.1', '2001-01-01'), ('192.0.2.2', None), ('192.0.2.3', time.strftime('%Y-%m-%d')))
        ]
        run = ModuleRun('sfp_greynoise', self.default_options, response(json.dumps({'data': records})), api_key='key')
        found = run.send('NETBLOCK_OWNER', '192.0.2.0/24').found('MALICIOUS_IPADDR')
        self.assertEqual(len(found), 1)
        self.assertIn('192.0.2.3', found[0])

    def test_only_a_rejected_key_or_rate_limit_stops_the_module(self):
        for code, stopped in (('401', True), ('403', True), ('429', True), ('404', False), ('500', False), (None, False)):
            with self.subTest(code=code):
                run = ModuleRun('sfp_greynoise', self.default_options, response(None, code), api_key='key')
                self.assertEqual(run.send('IP_ADDRESS', '192.0.2.1').module.errorState, stopped)
