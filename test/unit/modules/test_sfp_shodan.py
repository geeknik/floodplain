import pytest
import unittest
from unittest.mock import patch

from modules.sfp_shodan import sfp_shodan
from sflib import SpiderFoot
from floodplain import SpiderFootEvent, SpiderFootTarget


@pytest.mark.usefixtures
class TestModuleShodan(unittest.TestCase):

    def test_opts(self):
        module = sfp_shodan()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_shodan()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_shodan()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_shodan()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_no_api_key_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_shodan()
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

    def test_handleEvent_should_prefetch_cves_of_all_services_at_once(self):
        module = sfp_shodan()
        module.setup(SpiderFoot(self.default_options), {'api_key': 'x'})
        host = {'data': [{'port': 80, 'vulns': {'CVE-2021-0001': {}, 'CVE-2021-0002': {}}},
                         {'port': 443, 'vulns': {'CVE-2021-0002': {}, 'CVE-2021-0003': {}}}, {'port': 22}]}
        evt = SpiderFootEvent('IP_ADDRESS', '93.184.216.34', 'test', SpiderFootEvent('ROOT', 'example.com', '', ''))
        with patch.object(module, 'queryHost', return_value=host), patch.object(module, 'notifyListeners'), \
                patch.object(module.sf, 'cvePrefetch') as prefetch, \
                patch.object(module.sf, 'cveInfo', return_value=('VULNERABILITY_GENERAL', 'x')) as info:
            module.handleEvent(evt)
        prefetch.assert_called_once()
        self.assertEqual(set(prefetch.call_args.args[0]), {'CVE-2021-0001', 'CVE-2021-0002', 'CVE-2021-0003'})
        self.assertEqual(info.call_count, 3)
