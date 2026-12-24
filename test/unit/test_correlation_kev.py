"""The shipped KEV rule, run by the real correlation engine on a temporary database."""
import os
import tempfile
import unittest

from floodplain import SpiderFootCorrelator, SpiderFootDb, SpiderFootEvent

RULE = 'vulnerability_known_exploited'
KEV_LINE = 'Known exploited: listed in CISA KEV since 2021-12-10'


def cveText(cve, extra=''):
    return f'{cve}\n<SFURL>https://nvd.nist.gov/vuln/detail/{cve}</SFURL>\nScore: 9.8\n{extra}Description: text'


class TestKevRule(unittest.TestCase):

    def correlate(self, findings):
        """Store findings for hosts and run the rule on them.

        Args:
            findings (list): (host, event type, data) tuples

        Returns:
            list: correlation titles
        """
        with open(os.path.join('correlations', f'{RULE}.yaml'), encoding='utf-8') as f:
            rules = {RULE: f.read()}
        with tempfile.TemporaryDirectory() as folder:
            dbh = SpiderFootDb({'__database': os.path.join(folder, 'test.db')}, True)
            dbh.scanInstanceCreate('scan', 'scan', 'example.com')
            root = SpiderFootEvent('ROOT', 'example.com', '', '')
            dbh.scanEventStore('scan', root)
            hosts = {}
            for host, etype, data in findings:
                if host not in hosts:
                    hosts[host] = SpiderFootEvent('IP_ADDRESS', host, 'test', root)
                    dbh.scanEventStore('scan', hosts[host])
                dbh.scanEventStore('scan', SpiderFootEvent(etype, data, 'test', hosts[host]))
            dbh.scanInstanceSet('scan', status='FINISHED')
            correlator = SpiderFootCorrelator(dbh, rules, 'scan')
            correlator.run_correlations()
            titles = sorted(row[1] for row in dbh.scanCorrelationList('scan'))
            dbh.close()
            return titles

    def test_one_result_per_host_whatever_the_severity(self):
        self.assertEqual(self.correlate([
            ('192.0.2.1', 'VULNERABILITY_CVE_CRITICAL', cveText('CVE-2021-0001', KEV_LINE + '\n')),
            ('192.0.2.1', 'VULNERABILITY_CVE_LOW', cveText('CVE-2021-0002', KEV_LINE + '\n')),
            ('192.0.2.2', 'VULNERABILITY_GENERAL', cveText('CVE-2021-0003', KEV_LINE + '\n')),
        ]), ['Known exploited vulnerability found on 192.0.2.1', 'Known exploited vulnerability found on 192.0.2.2'])

    def test_unlisted_cve_does_not_match(self):
        self.assertEqual(self.correlate([('192.0.2.1', 'VULNERABILITY_CVE_CRITICAL', cveText('CVE-2021-0001'))]), [])

    def test_text_from_a_scanned_site_cannot_fake_it(self):
        self.assertEqual(self.correlate([
            ('192.0.2.1', 'VULNERABILITY_GENERAL', f'Template: x\nMatched at: https://192.0.2.1/\n{KEV_LINE}\n'),
            ('192.0.2.1', 'VULNERABILITY_CVE_HIGH', cveText('CVE-2021-0001') + f'\n{KEV_LINE}\n'),
        ]), [])
