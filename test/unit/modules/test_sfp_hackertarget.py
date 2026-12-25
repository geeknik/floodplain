import pytest
import unittest

from modules.sfp_hackertarget import sfp_hackertarget
from sflib import SpiderFoot
from test.unit.module_runner import ModuleRun, response


@pytest.mark.usefixtures
class TestModuleHackertarget(unittest.TestCase):

    def test_opts(self):
        module = sfp_hackertarget()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_hackertarget()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_hackertarget()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_hackertarget()
        self.assertIsInstance(module.producedEvents(), list)

    def test_exceeded_quota_stops_the_module(self):
        reply = response('API count exceeded - Increase Quota with Membership')
        for event_type, data in (('IP_ADDRESS', '192.0.2.1'), ('DOMAIN_NAME_PARENT', 'example.com')):
            with self.subTest(event_type=event_type):
                run = ModuleRun('sfp_hackertarget', self.default_options, reply).send(event_type, data)
                self.assertEqual(len(run.urls), 1)
                self.assertTrue(run.module.errorState)
                self.assertEqual(run.found(), [])

    def test_error_message_is_not_reported_as_dns_records(self):
        run = ModuleRun('sfp_hackertarget', self.default_options, response('error check your search parameter'))
        self.assertEqual(run.send('DOMAIN_NAME_PARENT', 'example.com').found(), [])
