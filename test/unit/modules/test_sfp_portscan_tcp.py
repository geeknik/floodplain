import pytest
import unittest
from unittest.mock import patch

from modules.sfp_portscan_tcp import sfp_portscan_tcp
from floodplain import SpiderFootEvent
from sflib import SpiderFoot
from test.unit.socks_server import SocksServer


@pytest.mark.usefixtures
class TestModulePortscanTcp(unittest.TestCase):

    def test_opts(self):
        module = sfp_portscan_tcp()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_portscan_tcp()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_portscan_tcp()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_portscan_tcp()
        self.assertIsInstance(module.producedEvents(), list)


@pytest.mark.usefixtures
class TestModulePortscanTcpProxy(unittest.TestCase):

    def setUp(self):
        self.server = SocksServer.start(self)

    def scan(self, *ips):
        module = sfp_portscan_tcp()
        module.portlist = []
        module.setup(SpiderFoot(self.default_options), {'ports': ['22', '80', '81'], 'timeout': 2})
        module.sf.socksProxy = self.server.url
        emitted = []
        with patch.object(module, 'notifyListeners', side_effect=emitted.append):
            for ip in ips:
                module.handleEvent(SpiderFootEvent('IP_ADDRESS', ip, 'test', SpiderFootEvent('ROOT', ip, '', '')))
        return module, sorted((e.eventType, e.data) for e in emitted)

    def test_ports_are_scanned_through_the_proxy(self):
        self.server.refused = {9, 81}
        self.server.banners = {22: b'SSH-2.0-test'}
        _, events = self.scan('198.51.100.7', '198.51.100.8')
        self.assertEqual(events, [
            ('TCP_PORT_OPEN', '198.51.100.7:22'), ('TCP_PORT_OPEN', '198.51.100.7:80'),
            ('TCP_PORT_OPEN', '198.51.100.8:22'), ('TCP_PORT_OPEN', '198.51.100.8:80'),
            ('TCP_PORT_OPEN_BANNER', 'SSH-2.0-test'), ('TCP_PORT_OPEN_BANNER', 'SSH-2.0-test')])
        self.assertEqual(self.server.direct, [])
        self.assertEqual(self.server.destinations.count('192.0.2.1:9'), 1)

    def test_no_scan_through_a_proxy_that_accepts_every_connection(self):
        module, events = self.scan('198.51.100.7')
        self.assertEqual(events, [])
        self.assertTrue(module.errorState)
        self.assertEqual(self.server.destinations, ['192.0.2.1:9'])
