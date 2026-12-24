import unittest
from unittest.mock import MagicMock

import dns.message
import dns.query
import pytest

from floodplain import proxydns
from sflib import SpiderFoot
from test.unit.socks_server import SocksServer


@pytest.mark.usefixtures
class TestProxyDns(unittest.TestCase):

    def _session(self, content, status=200):
        response = MagicMock(status_code=status)
        response.raw.read.side_effect = lambda size, **_: content[:size]
        response.__enter__.return_value = response
        session = MagicMock()
        session.post.return_value = response
        return session

    def _query(self, session):
        server = proxydns.HttpsNameserver('https://192.0.2.1/dns-query', session, 'socks5h://127.0.0.1:1')
        return server.query(self.request, 5, None, 0, True)

    def setUp(self):
        self.request = dns.message.make_query('host.example', 'A')

    def test_https_lookup_should_use_the_proxy(self):
        proxy = SocksServer.start(self)
        proxy.records = {('host.example', 'A'): ['192.0.2.7']}
        sf = SpiderFoot(self.default_options)
        sf.socksProxy = proxy.url
        server = proxydns.HttpsNameserver('http://192.0.2.1/dns-query', sf.getSession(), proxy.url)
        response = server.query(self.request, 5, None, 0, True)
        self.assertEqual(response.answer[0][0].to_text(), '192.0.2.7')
        self.assertEqual(proxy.lookups, [('192.0.2.1', 'host.example', 'A')])
        self.assertEqual(proxy.direct, [])

    def test_https_lookup_should_pin_the_proxy_and_refuse_redirects(self):
        session = self._session(dns.message.make_response(self.request).to_wire())
        self._query(session)
        options = session.post.call_args.kwargs
        self.assertEqual(set(options['proxies'].values()), {'socks5h://127.0.0.1:1'})
        self.assertFalse(options['allow_redirects'])
        self.assertNotIn('verify', options)

    def test_https_lookup_should_reject_hostile_responses(self):
        valid = dns.message.make_response(self.request).to_wire()
        other = dns.message.make_response(dns.message.make_query('other.example', 'A')).to_wire()
        cases = {'error': (valid, 500), 'redirect': (valid, 302), 'too large': (valid + bytes(70000), 200),
                 'garbage': (b'<html>', 200), 'empty': (b'', 200), 'other question': (other, 200)}
        for name, (content, status) in cases.items():
            with self.subTest(name), self.assertRaises((OSError, dns.exception.DNSException)):
                self._query(self._session(content, status))

    def test_default_servers_should_be_encrypted_first(self):
        resolver = proxydns.resolver(MagicMock(socksProxy='socks5h://127.0.0.1:1'))
        self.assertEqual([server.kind() for server in resolver.nameservers], ['DoH', 'DoH', 'Do53', 'Do53'])
        self.assertTrue(all(str(server).startswith('https://') for server in resolver.nameservers[:2]))

    def test_nameservers_should_not_have_a_direct_async_path(self):
        for server in proxydns.resolver(MagicMock(socksProxy='socks5h://127.0.0.1:1')).nameservers:
            with self.subTest(server=str(server)), self.assertRaises(NotImplementedError):
                server.async_query(self.request, 1, None, 0, True, None).send(None)

    def test_transfer_should_use_the_proxy(self):
        proxy = SocksServer.start(self)
        soa = ('zone.example.', 'SOA', 'ns.example. admin.example. 1 2 3 4 5')
        proxy.records = {('zone.example', 'AXFR'): [soa, ('www.zone.example.', 'A', '192.0.2.8'), soa]}
        sf = SpiderFoot(self.default_options)
        sf.socksProxy = proxy.url
        messages = list(proxydns.transfer(sf, '192.0.2.53', 'zone.example', 5))
        self.assertIn('192.0.2.8', messages[0].to_text())
        self.assertEqual(proxy.destinations, ['192.0.2.53:53'])
        self.assertEqual(proxy.direct, [])

    def test_refused_transfer_should_fail(self):
        proxy = SocksServer.start(self)
        sf = SpiderFoot(self.default_options)
        sf.socksProxy = proxy.url
        with self.assertRaises(dns.exception.DNSException):
            list(proxydns.transfer(sf, '192.0.2.53', 'zone.example', 5))
