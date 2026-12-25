import pytest
import unittest

from modules.sfp_spur import sfp_spur
from sflib import SpiderFoot
from floodplain import SpiderFootEvent, SpiderFootTarget
from test.unit.module_runner import ModuleRun, response


@pytest.mark.usefixtures
class TestModuleSpur(unittest.TestCase):

    def test_opts(self):
        module = sfp_spur()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_spur()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_spur()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_spur()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_no_api_key_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_spur()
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

    def test_address_without_vpn_details(self):
        run = ModuleRun('sfp_spur', self.default_options, response('{"as": {"organization": "Example"}}'), api_key='key')
        self.assertEqual(run.send('IP_ADDRESS', '192.0.2.1').found('COMPANY_NAME'), ['Example'])

    def test_location_without_details(self):
        run = ModuleRun('sfp_spur', self.default_options, response('{"geoLite": {"asn": 1}, "vpnOperators": {"exists": true}}'), api_key='key')
        self.assertEqual(run.send('IP_ADDRESS', '192.0.2.1').found('GEOINFO'), [])
