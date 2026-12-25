import pytest
import unittest

from modules.sfp_phishtank import sfp_phishtank
from sflib import SpiderFoot
from test.unit.module_runner import ModuleRun, response


@pytest.mark.usefixtures
class TestModulePhishtank(unittest.TestCase):

    def test_opts(self):
        module = sfp_phishtank()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_phishtank()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_phishtank()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_phishtank()
        self.assertIsInstance(module.producedEvents(), list)

    def test_malformed_line_does_not_hide_the_others(self):
        feed = 'phish_id,url\nbroken\n123,http://bad.example.com/login'
        run = ModuleRun('sfp_phishtank', self.default_options, response(feed)).send('INTERNET_NAME', 'bad.example.com')
        self.assertEqual(len(run.found('MALICIOUS_INTERNET_NAME')), 1)

    def test_only_the_listed_host_matches(self):
        for host, count in (('t.co', 0), ('reddit.com', 1)):
            with self.subTest(host=host):
                run = ModuleRun('sfp_phishtank', self.default_options, response('1,http://reddit.com:8080/login,x'), target=host)
                self.assertEqual(len(run.send('INTERNET_NAME', host).found('MALICIOUS_INTERNET_NAME')), count)
