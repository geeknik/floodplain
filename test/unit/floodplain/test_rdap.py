"""RDAP parsing, tested against real registry and registrar responses."""
import json
import os
import unittest

from floodplain import rdap

DATA = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'data', 'rdap')


def load(name):
    with open(os.path.join(DATA, f'{name}.json'), encoding='utf-8') as f:
        return f.read()


class TestRdap(unittest.TestCase):

    def test_domainUrl_uses_the_registry_of_the_longest_suffix(self):
        services = rdap.parseBootstrap(load('bootstrap'))
        self.assertEqual(rdap.domainUrl(services, 'GitHub.com'), 'https://rdap.verisign.com/com/v1/domain/github.com')
        self.assertEqual(rdap.domainUrl(services, 'bbc.co.uk'), 'https://rdap.nominet.uk/uk/domain/bbc.co.uk')
        services['co.uk'] = 'https://rdap.example/'
        self.assertEqual(rdap.domainUrl(services, 'bbc.co.uk'), 'https://rdap.example/domain/bbc.co.uk')

    def test_domainUrl_is_none_without_an_https_service_or_valid_domain(self):
        services = rdap.parseBootstrap(load('bootstrap'))
        for domain in ('denic.de', 'nic.kg', 'com', '', 'a b.com', 'x.com/../y.com', 'x.com?a=.com', 'x.com\n', '.com'):
            with self.subTest(domain=domain):
                self.assertIsNone(rdap.domainUrl(services, domain))

    def test_unlisted_services_are_added_unless_iana_lists_one(self):
        services = rdap.parseBootstrap(load('bootstrap'))
        self.assertEqual(rdap.domainUrl(services, 'github.io'), 'https://rdap.identitydigital.services/rdap/domain/github.io')
        listed = rdap.parseBootstrap('{"services": [[["io"], ["https://rdap.example/"]]]}')
        self.assertEqual(rdap.domainUrl(listed, 'github.io'), 'https://rdap.example/domain/github.io')

    def test_domainUrl_encodes_international_names(self):
        services = rdap.parseBootstrap(load('bootstrap'))
        self.assertTrue(rdap.domainUrl(services, 'bücher.com').endswith('/domain/xn--bcher-kva.com'))

    def test_parseBootstrap_rejects_other_content(self):
        for content in ('', '<html>', '[]', '{}', '{"services": 1}', '{"services": [1, [["com"]], [[5], ["https://x/"]]]}', '[' * 100000):
            with self.subTest(content=content[:40]):
                self.assertFalse(rdap.parseBootstrap(content))

    def test_registry_record(self):
        record = rdap.parseDomain(load('github.com-registry'), 'github.com')
        self.assertEqual(record.registrar, 'MarkMonitor Inc.')
        self.assertEqual(record.registrarUrl, 'https://rdap.markmonitor.com/rdap/domain/GITHUB.COM')
        text = rdap.toText(record)
        for line in ('Domain Name: github.com', 'Registrar: MarkMonitor Inc.', 'Registrar IANA ID: 292',
                     'Creation Date: 2007-10-09T18:20:50Z', 'Registry Expiry Date: 2028-10-09T18:20:50Z',
                     'Registrar Abuse Contact Email: abusecomplaints@markmonitor.com',
                     'Registrar Abuse Contact Phone: +1.2086851750',
                     'Domain Status: client delete prohibited', 'Name Server: dns1.p08.nsone.net'):
            with self.subTest(line=line):
                self.assertIn(line, text.split('\n'))

    def test_contacts_use_whois_labels(self):
        lines = rdap.toText(rdap.parseDomain(load('nic.fr'), 'nic.fr')).split('\n')
        for line in ('Registrant Name: AFNIC', 'Registrant Street: 7, avenue du 8 mai 1945', 'Registrant City: Guyancourt',
                     'Registrant Postal Code: 78280', 'Registrant Country: FR', 'Registrant Phone: +33.139308300',
                     'Registrant Fax: +33.139308301', 'Registrant Email: juridique@afnic.fr', 'Admin Email: contact@nic.fr',
                     'Tech Organization: ASSOCIATION FRANÇAISE POUR LE NOMMAGE INTERNET EN COOPERATION'):
            with self.subTest(line=line):
                self.assertIn(line, lines)

    def test_redacted_and_empty_values_are_left_out(self):
        for name, domain in (('github.com-registrar', 'github.com'), ('bbc.co.uk', 'bbc.co.uk')):
            with self.subTest(name=name):
                text = rdap.toText(rdap.parseDomain(load(name), domain))
                self.assertNotIn('redacted', text.lower())
                self.assertNotRegex(text, r'(?m):\s*$')

    def test_merge_adds_only_what_the_registry_lacks(self):
        record = rdap.merge(rdap.parseDomain(load('github.com-registry'), 'github.com'),
                            rdap.parseDomain(load('github.com-registrar'), 'github.com'))
        text = rdap.toText(record)
        self.assertEqual(record.registrar, 'MarkMonitor Inc.')
        self.assertIn('Registrant State/Province: CA', text)
        self.assertEqual(text.count('Creation Date:'), 1)

    def test_record_for_another_domain_is_rejected(self):
        self.assertIsNone(rdap.parseDomain(load('github.com-registry'), 'example.com'))

    def test_malformed_records_are_rejected_or_skipped(self):
        for content in ('', 'null', '[]', '{}', '[' * 100000, '{"ldhName": 5}', '{"errorCode": 404}'):
            with self.subTest(content=content[:40]):
                self.assertIsNone(rdap.parseDomain(content, 'x.com'))
        odd = {'ldhName': 'x.com', 'status': 7, 'events': [None, {'eventAction': []}], 'nameservers': [3, {'ldhName': {}}],
               'links': 'x', 'secureDNS': [], 'entities': [
                   None, {'roles': 'registrar'}, {'roles': [[], 'registrant'], 'vcardArray': ['vcard', [
                       None, ['fn'], ['fn', {}, 'text', {'a': 1}], ['adr', None, 'text', 'x'], ['adr', {'cc': 5}, 'text', [[None], 1]]]]}]}
        self.assertEqual(rdap.toText(rdap.parseDomain(json.dumps(odd), 'x.com')), 'Domain Name: x.com')

    def test_values_cannot_add_lines_or_grow_without_limit(self):
        entity = {'roles': ['registrant'], 'vcardArray': ['vcard', [
            ['fn', {}, 'text', 'Eve\nRegistrar: Fake Inc.'], ['email', {}, 'text', 'e' * 10000]]]}
        text = rdap.toText(rdap.parseDomain(json.dumps({
            'ldhName': 'x.com', 'entities': [entity] * 200,
            'nameservers': [{'ldhName': f'ns{i}.x.com'} for i in range(5000)]}), 'x.com'))
        self.assertNotIn('\nRegistrar: Fake', text)
        self.assertLess(len(text), 50000)

    def test_registrar_link_must_be_a_public_https_rdap_address(self):
        good = 'https://rdap.registrar.example/v1/domain/X.COM'
        bad = ('http://rdap.registrar.example/domain/x.com', 'https://127.0.0.1/domain/x.com', 'https://[::1]/domain/x.com',
               'https://2130706433/domain/x.com', 'https://localhost/domain/x.com', 'https://intranet/domain/x.com',
               'https://db.internal/domain/x.com', 'https://nas.local/domain/x.com', 'https://0x7f.1/domain/x.com',
               'https://user@rdap.example/domain/x.com', 'https://rdap.example:8443/domain/x.com', 'https://rdap.example/admin?/domain/x.com',
               'https://rdap.example/domain/other.com', 'https://[bad/domain/x.com', 'file:///domain/x.com', None, 5)
        for href, expected in [(good, good)] + [(b, None) for b in bad]:
            with self.subTest(href=href):
                content = json.dumps({'ldhName': 'x.com', 'links': [{'rel': 'related', 'type': 'application/rdap+json', 'href': href}]})
                self.assertEqual(rdap.parseDomain(content, 'x.com').registrarUrl, expected)
