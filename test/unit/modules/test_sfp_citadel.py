import pytest
import unittest

from modules.sfp_citadel import sfp_citadel
from sflib import SpiderFoot
from test.unit.module_runner import ModuleRun, response


@pytest.mark.usefixtures
class TestModulecitadel(unittest.TestCase):

    def test_opts(self):
        module = sfp_citadel()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_citadel()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_citadel()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_citadel()
        self.assertIsInstance(module.producedEvents(), list)

    def test_rate_limit_is_retried_a_few_times(self):
        run = ModuleRun('sfp_citadel', self.default_options, response(None, '429')).send('EMAILADDR', 'bob@example.com')
        self.assertEqual(len(run.urls), 3)
        self.assertEqual(run.found(), [])
