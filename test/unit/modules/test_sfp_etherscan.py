import pytest
import unittest

from modules.sfp_etherscan import sfp_etherscan
from sflib import SpiderFoot
from floodplain import SpiderFootEvent, SpiderFootTarget
from test.unit.module_runner import ModuleRun, response


@pytest.mark.usefixtures
class TestModuleEtherscan(unittest.TestCase):

    def test_opts(self):
        module = sfp_etherscan()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_etherscan()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_etherscan()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_etherscan()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_no_api_key_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_etherscan()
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

    ADDRESS = '0xde0b295669a9fd93d5f28d9ec85e40f4cb697bae'

    def _run(self, reply):
        return ModuleRun('sfp_etherscan', self.default_options, response(reply), api_key='key').send('ETHEREUM_ADDRESS', self.ADDRESS)

    def test_balance_is_reported(self):
        run = self._run('{"status":"1","message":"OK","result":"1500000000000000000"}')
        self.assertEqual(run.found('ETHEREUM_BALANCE'), ['1.5 ETH'])
        self.assertTrue(run.urls[0].startswith('https://api.etherscan.io/v2/api?chainid=1&'), run.urls)

    def test_error_is_not_reported_as_a_balance(self):
        run = self._run('{"status":"0","message":"NOTOK","result":"Max rate limit reached"}')
        self.assertEqual(run.found(), [])
        self.assertFalse(run.module.errorState)

    def test_rejected_key_stops_the_module(self):
        run = self._run('{"status":"0","message":"NOTOK","result":"Invalid API Key (#err2)"}')
        self.assertEqual(run.found(), [])
        self.assertTrue(run.module.errorState)
