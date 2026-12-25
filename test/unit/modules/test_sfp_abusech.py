import pytest
import unittest

from modules.sfp_abusech import sfp_abusech
from sflib import SpiderFoot
from test.unit.module_runner import ModuleRun, response


@pytest.mark.usefixtures
class TestModuleAbusech(unittest.TestCase):

    def test_opts(self):
        module = sfp_abusech()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_abusech()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_abusech()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_abusech()
        self.assertIsInstance(module.producedEvents(), list)

    def test_lists_can_be_turned_off(self):
        for option, name in (('abusefeodoip', 'feodotracker'), ('abusesslblip', 'sslbl'), ('abuseurlhaus', 'urlhaus')):
            with self.subTest(option=option):
                run = ModuleRun('sfp_abusech', self.default_options, response('# empty')).send('IP_ADDRESS', '192.0.2.1')
                self.assertTrue(any(name in url for url in run.urls), run.urls)
                run = ModuleRun('sfp_abusech', self.default_options, response('# empty'), **{option: False})
                self.assertFalse(any(name in url for url in run.send('IP_ADDRESS', '192.0.2.1').urls))
