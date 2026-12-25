import pytest
import unittest
import json

from modules.sfp_hunter import sfp_hunter
from sflib import SpiderFoot
from floodplain import SpiderFootEvent, SpiderFootTarget
from test.unit.module_runner import ModuleRun, response


@pytest.mark.usefixtures
class TestModuleHunter(unittest.TestCase):

    def test_opts(self):
        module = sfp_hunter()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_hunter()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_hunter()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_hunter()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_no_api_key_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_hunter()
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

    def _run(self, pages):
        def answer(url):
            offset = int(url.split('offset=')[1].split('&')[0])
            emails = [{'value': f'user{n}@example.com'} for n in range(offset, min(offset + 10, pages * 10))]
            return response(json.dumps({'data': {'emails': emails}, 'meta': {'results': 40}}))

        return ModuleRun('sfp_hunter', self.default_options, answer, api_key='key').send('DOMAIN_NAME', 'example.com')

    def test_stops_when_a_page_has_no_addresses(self):
        run = self._run(pages=2)
        self.assertEqual(len(run.urls), 3)
        self.assertEqual(len(run.found('EMAILADDR')), 20)

    def test_all_pages_are_fetched(self):
        run = self._run(pages=4)
        self.assertEqual(len(run.urls), 4)
        self.assertEqual(len(run.found('EMAILADDR')), 40)
