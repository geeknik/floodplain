"""Modules that ask DNS servers themselves must do so through the proxy."""
import importlib
import re
import unittest
from pathlib import Path
from unittest.mock import patch

import dns.message
import dns.rcode
import pytest

from floodplain import SpiderFootEvent, SpiderFootTarget, proxydns
from sflib import SpiderFoot
from test.unit.socks_server import SocksServer

MODULES = Path(__file__).parents[3] / 'modules'


@pytest.mark.usefixtures
class TestProxiedDnsModules(unittest.TestCase):

    def _run(self, name, records, event_type='INTERNET_NAME', data='host.example'):
        server = SocksServer.start(self)
        server.refused = {443}  # no TLS, so DNS falls back to TCP
        server.records = records
        sf = SpiderFoot(self.default_options)
        sf.socksProxy = server.url
        module = getattr(importlib.import_module(f'modules.{name}'), name)()
        module.setup(sf, dict())
        module.setTarget(SpiderFootTarget('host.example', 'INTERNET_NAME'))
        events = []
        module.notifyListeners = events.append
        root = SpiderFootEvent('ROOT', 'host.example', '', '')
        module.handleEvent(SpiderFootEvent(event_type, data, 'sfp_other', root))
        self.assertEqual(server.direct, [])
        return server, [(event.eventType, event.data) for event in events]

    def test_no_module_should_create_its_own_resolver_or_query(self):
        pattern = re.compile(r'dns\.(?:query\.|asyncquery\.|resolver\.(?:Resolver|resolve|query|get_default_resolver)\b)')
        offenders = [path.name for path in MODULES.glob('*.py') if pattern.search(path.read_text(encoding='utf-8'))]
        self.assertEqual(offenders, [], 'use self.sf.dnsResolver() or self.sf.dnsTransfer()')

    def _run_blocklist(self, name, blocklist_lookup):
        """Look up a name that exists, with a blocklist that answers differently.

        Args:
            name (str): module name
            blocklist_lookup (callable): answers for the blocklist's servers

        Returns:
            list: types of the reported events
        """
        lookup = SocksServer.lookup

        def answer(server, host, wire):
            return (lookup if host in proxydns.SERVERS else blocklist_lookup)(server, host, wire)

        with patch.object(SocksServer, 'lookup', answer), patch.object(SocksServer, 'handle_error'):
            _, events = self._run(name, {('host.example', 'A'): ['192.0.2.7']})
        return [event_type for event_type, _ in events]

    def test_blocklists_should_report_a_name_that_is_blocked(self):
        def nxdomain(server, host, wire):
            response = dns.message.make_response(dns.message.from_wire(wire))
            response.set_rcode(dns.rcode.NXDOMAIN)
            return response.to_wire()

        for name in ('sfp_quad9', 'sfp_comodo', 'sfp_cleanbrowsing'):
            with self.subTest(name):
                self.assertIn('MALICIOUS_INTERNET_NAME', self._run_blocklist(name, nxdomain))

    def test_blocklists_should_not_report_a_name_they_could_not_look_up(self):
        def disconnect(server, host, wire):
            raise ConnectionResetError

        for name in ('sfp_quad9', 'sfp_comodo', 'sfp_cleanbrowsing'):
            with self.subTest(name):
                self.assertEqual(self._run_blocklist(name, disconnect), [])

    def test_blocklists_should_not_report_a_name_without_an_ipv4_address(self):
        for name in ('sfp_quad9', 'sfp_comodo', 'sfp_cleanbrowsing'):
            with self.subTest(name):
                _, events = self._run(name, {('host.example', 'AAAA'): ['2001:db8::7']})
                self.assertEqual(events, [])

    def test_blocklists_should_ask_their_own_servers(self):
        blocked = {
            'sfp_cloudflaredns': '0.0.0.0', 'sfp_adguard_dns': '94.140.14.35', 'sfp_dns_for_family': '159.69.10.249',
            'sfp_yandexdns': '213.180.193.250', 'sfp_opendns': '146.112.61.108',
        }
        for name, address in blocked.items():
            with self.subTest(name):
                server, events = self._run(name, {('host.example', 'A'): [address]})
                self.assertIn('BLACKLISTED_INTERNET_NAME', [event_type for event_type, _ in events])
                self.assertNotIn('1.1.1.1', {lookup[0] for lookup in server.lookups})

    def test_opennic_should_use_the_proxy(self):
        _, events = self._run('sfp_opennic', {('host.geek', 'A'): ['192.0.2.7']}, data='host.geek')
        self.assertEqual([data for _, data in events], ['192.0.2.7'])

    def test_dnsraw_should_report_records(self):
        _, events = self._run('sfp_dnsraw', {
            ('host.example', 'A'): ['192.0.2.7'],
            ('host.example', 'MX'): ['10 mail.example.'],
            ('host.example', 'NS'): ['ns.example.'],
            ('host.example', 'TXT'): ['"v=spf1 -all"'],
        })
        self.assertIn(('PROVIDER_MAIL', 'mail.example'), events)
        self.assertIn(('PROVIDER_DNS', 'ns.example'), events)
        self.assertIn(('RAW_DNS_RECORDS', 'host.example. 300 IN TXT "v=spf1 -all"'), events)

    def test_dnscommonsrv_should_report_services(self):
        _, events = self._run('sfp_dnscommonsrv', {('_ldap._tcp.host.example', 'SRV'): ['0 0 389 dc.host.example.']})
        self.assertEqual(events, [('DNS_SRV', '_ldap._tcp.host.example'), ('INTERNET_NAME', 'dc.host.example')])

    def test_dnszonexfer_should_report_names(self):
        soa = ('host.example.', 'SOA', 'ns.example. admin.example. 1 2 3 4 5')
        server, events = self._run(
            'sfp_dnszonexfer', {('host.example', 'AXFR'): [soa, ('www.host.example.', 'A', '192.0.2.8'), soa]},
            'PROVIDER_DNS', '192.0.2.53')
        self.assertIn(('INTERNET_NAME', 'www.host.example'), events)
        self.assertEqual(server.destinations, ['192.0.2.53:53'])
