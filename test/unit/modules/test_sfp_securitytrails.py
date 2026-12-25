import pytest
import unittest

from modules.sfp_securitytrails import sfp_securitytrails
from sflib import SpiderFoot
from floodplain import SpiderFootEvent, SpiderFootTarget
from test.unit.module_runner import ModuleRun, response


@pytest.mark.usefixtures
class TestModuleSecuritytrails(unittest.TestCase):

    def test_opts(self):
        module = sfp_securitytrails()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_securitytrails()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_securitytrails()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_securitytrails()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_no_api_key_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_securitytrails()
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

    def test_watches_only_events_it_can_search(self):
        for event_type in sfp_securitytrails().watchedEvents():
            with self.subTest(event_type=event_type):
                run = ModuleRun('sfp_securitytrails', self.default_options, response('{}'), api_key='key')
                self.assertEqual(len(run.send(event_type, 'data').urls), 1)

    def test_hosts_are_reported_once(self):
        reply = '{"records": [{"hostname": "www.example.org"}, {"hostname": "www.example.org"}]}'
        run = ModuleRun('sfp_securitytrails', self.default_options, response(reply), api_key='key', verify=False)
        self.assertEqual(run.send('IP_ADDRESS', '192.0.2.1').found('CO_HOSTED_SITE'), ['www.example.org'])

    def test_first_page_with_few_records_is_kept(self):
        reply = '{"record_count": 150, "records": [{"hostname": "www.example.org"}]}'
        run = ModuleRun('sfp_securitytrails', self.default_options, response(reply), api_key='key', verify=False)
        self.assertEqual(run.send('IP_ADDRESS', '192.0.2.1').found('CO_HOSTED_SITE'), ['www.example.org'])
