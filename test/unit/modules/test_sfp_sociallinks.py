import pytest
import unittest

from modules.sfp_sociallinks import sfp_sociallinks
from sflib import SpiderFoot
from floodplain import SpiderFootEvent, SpiderFootTarget
from test.unit.module_runner import ModuleRun, response


@pytest.mark.usefixtures
class TestModuleSociallinks(unittest.TestCase):

    def test_opts(self):
        module = sfp_sociallinks()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_sociallinks()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_sociallinks()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_sociallinks()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_no_api_key_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_sociallinks()
        module.setup(sf, dict())

        target_value = 'example target value'
        target_type = 'EMAILADDR'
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

    def test_incomplete_profiles(self):
        def answer(url):
            if '/flickr/' in url:
                return response('[{"entities": [{"data": {"location": {"_content": "Berlin"}}}]}]')
            return response('{"result": [{}]}')

        run = ModuleRun('sfp_sociallinks', self.default_options, answer, api_key='key')
        self.assertEqual(run.send('EMAILADDR', 'bob@example.com').found('GEOINFO'), ['Berlin'])
