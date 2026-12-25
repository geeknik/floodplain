import json
import pytest
import unittest
from unittest.mock import patch

from modules.sfp_onyphe import sfp_onyphe
from sflib import SpiderFoot
from floodplain import SpiderFootEvent, SpiderFootTarget
from test.unit.module_runner import ModuleRun, response


@pytest.mark.usefixtures
class TestModuleOnyphe(unittest.TestCase):

    def test_opts(self):
        module = sfp_onyphe()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_onyphe()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_onyphe()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_onyphe()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_no_api_key_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_onyphe()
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

    def test_handleEvent_should_prefetch_cves(self):
        module = sfp_onyphe()
        module.setup(SpiderFoot(self.default_options), {'api_key': 'x', 'age_limit_days': 0})
        cves = ['CVE-2021-0001', 'CVE-2021-0002']
        evt = SpiderFootEvent('IP_ADDRESS', '93.184.216.34', 'test', SpiderFootEvent('ROOT', 'example.com', '', ''))
        with patch.object(module, 'query', side_effect=lambda kind, _: [{'results': [{'cve': cves}]}] if kind == 'vulnscan' else None), \
                patch.object(module, 'notifyListeners'), patch.object(module.sf, 'cvePrefetch') as prefetch, \
                patch.object(module.sf, 'cveInfo', return_value=('VULNERABILITY_GENERAL', 'x')) as info:
            module.handleEvent(evt)
        prefetch.assert_called_once_with(cves)
        self.assertEqual(info.call_count, 2)

    def test_rejected_request_stops_the_module(self):
        run = ModuleRun('sfp_onyphe', self.default_options, response('{}', '400'), api_key='key').send('IP_ADDRESS', '192.0.2.1')
        self.assertTrue(run.module.errorState)
        self.assertEqual(len(run.urls), 1)

    def test_location_without_city_and_country(self):
        reply = '{"status": "ok", "page": 1, "max_page": 1, "results": [{"location": "1.0,2.0"}]}'

        def answer(url):
            return response(reply if '/geoloc/' in url else '{"status": "ok", "results": []}')

        run = ModuleRun('sfp_onyphe', self.default_options, answer, api_key='key', age_limit_days=0)
        run.send('IP_ADDRESS', '192.0.2.1')
        self.assertEqual(run.found('GEOINFO'), [])
        self.assertEqual(run.found('PHYSICAL_COORDINATES'), ['1.0,2.0'])

    def test_every_record_of_a_city_is_used(self):
        results = [{'city': 'Berlin', 'location': '1.0,2.0', 'domain': [name]} for name in ('example.com', 'example.org', 'example.org')]

        def answer(url):
            return response(json.dumps({'status': 'ok', 'page': 1, 'max_page': 1, 'results': results if '/geoloc/' in url else []}))

        run = ModuleRun('sfp_onyphe', self.default_options, answer, api_key='key', age_limit_days=0, verify=False)
        run.send('IP_ADDRESS', '192.0.2.1')
        self.assertEqual(run.found('GEOINFO'), ['Berlin'])
        self.assertEqual(run.found('DOMAIN_NAME'), ['example.com'])
        self.assertEqual(run.found('CO_HOSTED_SITE'), ['example.org'])
