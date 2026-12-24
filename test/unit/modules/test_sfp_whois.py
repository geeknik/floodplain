import os
import tempfile
import unittest
from unittest.mock import patch

import pytest

from modules.sfp_whois import sfp_whois
from floodplain import SpiderFootEvent
from sflib import SpiderFoot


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
