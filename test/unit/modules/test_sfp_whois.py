import os
import socket
import tempfile
import unittest
import urllib.error
import urllib.request
from unittest.mock import Mock, patch

import pytest

from modules.sfp_whois import _ProxyOpener, sfp_whois
from floodplain import SpiderFootEvent
from sflib import SpiderFoot
from test.unit.socks_server import SocksServer


@pytest.mark.usefixtures
class TestModuleWhois(unittest.TestCase):

    def test_opts(self):
        module = sfp_whois()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_whois()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_whois()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_whois()
        self.assertIsInstance(module.producedEvents(), list)


DATA = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'data', 'rdap')
WHOIS_TEXT = 'Domain Name: example\nRegistrar: Whois Registrar Ltd\n' + 'x' * 300


@pytest.mark.usefixtures
class TestModuleWhoisRdap(unittest.TestCase):

    def setUp(self):
        cache = tempfile.TemporaryDirectory()
        self.addCleanup(cache.cleanup)
        env = patch.dict(os.environ, {'FLOODPLAIN_CACHE': cache.name})
        env.start()
        self.addCleanup(env.stop)
        self.pages = {
            'https://data.iana.org/rdap/dns.json': 'bootstrap',
            'https://rdap.verisign.com/com/v1/domain/github.com': 'github.com-registry',
            'https://rdap.markmonitor.com/rdap/domain/GITHUB.COM': 'github.com-registrar',
        }
        self.urls = []

    def fetch(self, url, **_):
        self.urls.append(url)
        if url not in self.pages:
            return {'code': '404', 'content': ''}
        with open(os.path.join(DATA, f'{self.pages[url]}.json'), encoding='utf-8') as f:
            return {'code': '200', 'content': f.read()}

    def lookup(self, *domains, etype='DOMAIN_NAME'):
        """Send domains to one module instance.

        Args:
            domains (str): domain names
            etype (str): event type

        Returns:
            tuple: emitted (type, data) pairs, and domains looked up by WHOIS
        """
        class Whois(dict):
            text = WHOIS_TEXT

        module = sfp_whois()
        module.setup(SpiderFoot(self.default_options), {})
        root = SpiderFootEvent('ROOT', 'example.com', '', '')
        emitted = []
        with patch.object(module.sf, 'fetchUrl', side_effect=self.fetch), \
                patch.object(module, 'notifyListeners', side_effect=emitted.append), \
                patch('modules.sfp_whois.whois.whois', return_value=Whois(registrar='Whois Registrar Ltd')) as whois:
            for domain in domains:
                module.handleEvent(SpiderFootEvent(etype, domain, 'test', root))
        return [(e.eventType, e.data) for e in emitted], [c.args[0] for c in whois.call_args_list]

    def test_rdap_replaces_whois(self):
        events, whois = self.lookup('github.com')
        self.assertEqual([e[0] for e in events], ['DOMAIN_WHOIS', 'DOMAIN_REGISTRAR'])
        self.assertIn('Registrar Abuse Contact Email: abusecomplaints@markmonitor.com', events[0][1])
        self.assertIn('Registrant State/Province: CA', events[0][1])
        self.assertEqual(events[1][1], 'MarkMonitor Inc.')
        self.assertEqual(whois, [])

    def test_registry_answer_is_enough_if_the_registrar_fails(self):
        del self.pages['https://rdap.markmonitor.com/rdap/domain/GITHUB.COM']
        events, whois = self.lookup('github.com')
        self.assertEqual(events[1], ('DOMAIN_REGISTRAR', 'MarkMonitor Inc.'))
        self.assertEqual(whois, [])

    def test_whois_is_used_without_an_rdap_service_or_answer(self):
        for domain in ('denic.de', 'missing.com'):
            with self.subTest(domain=domain):
                events, whois = self.lookup(domain)
                self.assertEqual(events, [('DOMAIN_WHOIS', WHOIS_TEXT), ('DOMAIN_REGISTRAR', 'Whois Registrar Ltd')])
                self.assertEqual(whois, [domain])

    def test_bootstrap_is_fetched_once_and_cached(self):
        self.lookup('github.com', 'a.com', 'b.com')
        self.lookup('github.com')
        self.assertEqual(self.urls.count('https://data.iana.org/rdap/dns.json'), 1)

    def test_bootstrap_failure_uses_whois_without_retrying_each_time(self):
        self.pages = {}
        _, whois = self.lookup('github.com', 'a.com')
        self.assertEqual(whois, ['github.com', 'a.com'])
        self.assertEqual(self.urls, ['https://data.iana.org/rdap/dns.json'])

    def test_other_domain_types_get_no_registrar_event(self):
        for etype, expected in (('AFFILIATE_DOMAIN_NAME', 'AFFILIATE_DOMAIN_WHOIS'), ('SIMILARDOMAIN', 'SIMILARDOMAIN_WHOIS'),
                                ('CO_HOSTED_SITE_DOMAIN', 'CO_HOSTED_SITE_DOMAIN_WHOIS')):
            with self.subTest(etype=etype):
                events, _ = self.lookup('github.com', etype=etype)
                self.assertEqual([e[0] for e in events], [expected])


@pytest.mark.usefixtures
class TestModuleWhoisProxy(unittest.TestCase):

    def setUp(self):
        self.server = SocksServer.start(self)
        self.server.default_answer = WHOIS_TEXT
        self.direct = self.server.direct
        self.proxy = self.server.url

    def lookup(self, etype, data):
        module = sfp_whois()
        module.setup(SpiderFoot(self.default_options), {})
        module.sf.socksProxy = self.proxy
        emitted = []
        with patch.object(module, 'queryRdap', return_value=None), \
                patch.object(module, 'notifyListeners', side_effect=emitted.append):
            module.handleEvent(SpiderFootEvent(etype, data, 'test', SpiderFootEvent('ROOT', data, '', '')))
        return [(e.eventType, e.data) for e in emitted]

    def test_whois_goes_through_the_proxy(self):
        self.assertEqual(self.lookup('DOMAIN_NAME', 'denic.de'),
                         [('DOMAIN_WHOIS', WHOIS_TEXT)])
        self.assertEqual(self.server.destinations, ['whois.denic.de:43'])
        self.assertEqual(self.direct, [])

    def test_netblock_lookup_tries_http_if_the_proxy_refuses_whois(self):
        self.server.refused.add(43)
        for etype, netblock in (('NETBLOCK_OWNER', '8.8.8.0/24'), ('NETBLOCKV6_OWNER', '2001:4860::/32')):
            with self.subTest(netblock=netblock):
                self.server.destinations.clear()
                self.lookup(etype, netblock)
                self.assertEqual(set(self.server.destinations), {'whois.cymru.com:43', 'whois.arin.net:443'})
                self.assertEqual(self.direct, [])

    def test_netblock_registry_is_found_through_the_proxy(self):
        self.server.answers['whois.cymru.com'] = '3333 | 193.0.0.0 | 193.0.0.0/21 | NL | ripencc | 1993-09-01 | RIPE-NCC-AS, NL\n'
        self.lookup('NETBLOCK_OWNER', '193.0.0.0/21')
        self.assertEqual(self.server.queries, ['-r -a -c -p -f 193.0.0.0'])
        self.assertEqual(set(self.server.destinations), {'whois.cymru.com:43', 'rdap.db.ripe.net:443'})
        self.assertEqual(self.direct, [])

    def test_nothing_connects_directly_if_the_proxy_is_unusable(self):
        with socket.socket() as unused:
            unused.bind(('127.0.0.1', 0))
            down = f'socks5h://127.0.0.1:{unused.getsockname()[1]}'
        for proxy in (down, 'unknown://127.0.0.1:1', 'socks5h://'):
            for etype, data in (('DOMAIN_NAME', 'denic.de'), ('NETBLOCK_OWNER', '8.8.8.0/24')):
                with self.subTest(proxy=proxy, data=data):
                    self.proxy = proxy
                    self.assertEqual(self.lookup(etype, data), [])
                    self.assertEqual(self.direct, [])

    def test_proxy_opener_behaves_like_urllib(self):
        session = Mock()
        session.request.return_value = Mock(ok=True, content=b'{}')
        request = urllib.request.Request('https://rdap.example/ip/1', headers={'Accept': 'application/rdap+json'})
        self.assertEqual(_ProxyOpener(session).open(request, timeout=5).read(), b'{}')
        session.request.assert_called_once_with(
            'GET', 'https://rdap.example/ip/1', data=None, headers={'Accept': 'application/rdap+json'}, timeout=5)

        session.request.return_value = Mock(ok=False, status_code=429, reason='Too Many Requests', headers={})
        with self.assertRaises(urllib.error.HTTPError) as raised:
            _ProxyOpener(session).open(request, timeout=5)
        self.assertEqual(raised.exception.code, 429)
