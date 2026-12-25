import pytest
import unittest

from modules.sfp_stevenblack_hosts import sfp_stevenblack_hosts
from sflib import SpiderFoot
from test.unit.module_runner import ModuleRun, response


@pytest.mark.usefixtures
class TestModuleStevenblackHosts(unittest.TestCase):

    def test_opts(self):
        module = sfp_stevenblack_hosts()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_stevenblack_hosts()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_stevenblack_hosts()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_stevenblack_hosts()
        self.assertIsInstance(module.producedEvents(), list)

    def test_malformed_line_does_not_hide_the_others(self):
        for feed in ('broken\n0.0.0.0 bad.example.com # comment', '0.0.0.0\tbad.example.com'):
            with self.subTest(feed=feed):
                run = ModuleRun('sfp_stevenblack_hosts', self.default_options, response(feed)).send('INTERNET_NAME', 'bad.example.com')
                self.assertTrue(run.found())
