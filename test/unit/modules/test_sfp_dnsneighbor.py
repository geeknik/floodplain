import pytest
import unittest

from modules.sfp_dnsneighbor import sfp_dnsneighbor
from sflib import SpiderFoot
from test.unit.module_runner import ModuleRun, response


@pytest.mark.usefixtures
class TestModuleDnsNeighbor(unittest.TestCase):

    def test_opts(self):
        module = sfp_dnsneighbor()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_dnsneighbor()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_dnsneighbor()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_dnsneighbor()
        self.assertIsInstance(module.producedEvents(), list)

    def _run(self, names, **opts):
        run = ModuleRun('sfp_dnsneighbor', self.default_options, response(None), lookasidebits=1, **opts)
        run.names = names
        run.sf.resolveIP = lambda address: ['www.example.com'] if address == '192.0.2.1' else []
        return run.send('IP_ADDRESS', '192.0.2.0').found()

    def test_neighbor_whose_name_does_not_resolve_back_is_an_affiliate(self):
        self.assertEqual(self._run({'www.example.com': ['198.51.100.1']}), [('AFFILIATE_IPADDR', '192.0.2.1')])

    def test_neighbor_whose_name_resolves_back_belongs_to_the_target(self):
        self.assertEqual(self._run({'www.example.com': ['192.0.2.1']}), [('IP_ADDRESS', '192.0.2.1')])

    def test_validation_can_be_turned_off(self):
        self.assertEqual(self._run({}, validatereverse=False), [('IP_ADDRESS', '192.0.2.1')])
