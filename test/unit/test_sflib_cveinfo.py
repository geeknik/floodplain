"""CVE ratings, tested against trimmed copies of real CIRCL and NVD responses."""
import json
import os
import tempfile
import unittest
from unittest.mock import patch

from floodplain.cve import CvssScore, parseResponse, pickScore
from sflib import SpiderFoot

DATA = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'data', 'cve')
ERROR_PAGE = '<!DOCTYPE html><html><body>Request forbidden</body></html>'
LOG4SHELL = 'CVE-2021-44228'


def load(name):
    with open(os.path.join(DATA, name), encoding='utf-8') as f:
        return json.load(f)


class FakeServices:
    """Answer like CIRCL's bulk API and NVD, including their rate limits."""

    def __init__(self, circl=True, nvd=True):
        self.records = {e['id']: e for e in load('circl-bulk.json')['data']}
        self.up = {'circl': circl, 'nvd': nvd}
        self.left = {'circl': 20, 'nvd': 5}
        self.calls = []

    def fetchUrl(self, url, postData=None, **_):
        name = 'circl' if url.startswith('https://vulnerability.circl.lu/') else 'nvd'
        self.calls.append(name)
        if not self.up[name]:
            return {'code': '403', 'content': ERROR_PAGE}
        if not self.left[name]:
            return {'code': '429', 'content': 'Too Many Requests'}
        self.left[name] -= 1
        if name == 'nvd':
            path = f"nvd-{url.split('cveId=')[1]}.json"
            found = os.path.exists(os.path.join(DATA, path))
            return {'code': '200', 'content': json.dumps(load(path) if found else {'vulnerabilities': []})}
        ids = json.loads(postData)['ids']
        if len(ids) > 100:
            return {'code': '400', 'content': '{}'}
        data = [self.records.get(i) or {'id': i, 'vulnerability': None} for i in ids]
        return {'code': '200', 'content': json.dumps({'metadata': {}, 'data': data})}

    def addCopies(self, count):
        """Serve extra CVEs that copy a real record.

        Args:
            count (int): how many

        Returns:
            list: their CVE IDs
        """
        real = self.records['fkie_cve-2018-15473']['vulnerability']
        ids = [f'CVE-2030-{10000 + i}' for i in range(count)]
        for cve in ids:
            self.records[f'fkie_{cve.lower()}'] = {'id': f'fkie_{cve.lower()}', 'vulnerability': {**real, 'id': cve}}
        return ids


class TestCveInfo(unittest.TestCase):

    def setUp(self):
        cache = tempfile.TemporaryDirectory()
        self.addCleanup(cache.cleanup)
        env = patch.dict(os.environ, {'FLOODPLAIN_CACHE': cache.name})
        env.start()
        self.addCleanup(env.stop)

    def connect(self, services):
        sf = SpiderFoot({'_debug': False, '__logging': False})
        sf.fetchUrl = services.fetchUrl
        return sf

    def test_cves_are_rated(self):
        sf = self.connect(FakeServices())
        for cve, expected in ((LOG4SHELL, 'CRITICAL'), ('CVE-2026-156442', 'HIGH'),
                              ('CVE-2018-15473', 'MEDIUM'), ('CVE-2003-0001', 'MEDIUM')):
            with self.subTest(cve=cve):
                etype, text = sf.cveInfo(cve)
                self.assertEqual(etype, f'VULNERABILITY_CVE_{expected}')
                self.assertNotIn('Unknown', text)

    def test_nvd_score_beats_a_submitted_one(self):
        # The real record has 7.7 from the submitter and 8.1 from NVD.
        self.assertIn('Score: 8.1', self.connect(FakeServices()).cveInfo('CVE-2026-156442')[1])

    def test_score_rule(self):
        cases = (
            ('newest version beats a higher old score', [CvssScore(2.0, 9.3, True), CvssScore(3.1, 5.0, False)], 5.0),
            ('NVD beats a higher submitted score', [CvssScore(3.1, 9.8, False), CvssScore(3.1, 6.1, True)], 6.1),
            ('higher score breaks a tie', [CvssScore(3.1, 4.0, False), CvssScore(3.1, 7.0, False)], 7.0),
            ('no scores', [], None),
        )
        for name, scores, expected in cases:
            with self.subTest(name):
                self.assertEqual(pickScore(scores), expected)
                self.assertEqual(pickScore(scores[::-1]), expected)

    def test_text_has_link_score_and_description(self):
        _, text = self.connect(FakeServices()).cveInfo(LOG4SHELL)
        self.assertTrue(text.startswith(
            f'{LOG4SHELL}\n<SFURL>https://nvd.nist.gov/vuln/detail/{LOG4SHELL}</SFURL>\nScore: 10.0\n'))
        self.assertIn('\nDescription: Apache Log4j2', text)

    def test_prefetched_cves_stay_within_the_rate_limits(self):
        services = FakeServices()
        cves = services.addCopies(250)
        sf = self.connect(services)
        sf.cvePrefetch(cves)
        self.assertEqual({sf.cveInfo(cve)[0] for cve in cves}, {'VULNERABILITY_CVE_MEDIUM'})
        self.assertEqual(services.calls, ['circl'] * 3)

    def test_prefetch_skips_cached_and_malformed_ids(self):
        services = FakeServices()
        sf = self.connect(services)
        sf.cvePrefetch([LOG4SHELL, LOG4SHELL, 'CVE-bad', None, 7])
        sf.cvePrefetch([LOG4SHELL])
        sf.cvePrefetch([])
        self.assertEqual(services.calls, ['circl'])

    def test_nvd_is_used_when_circl_is_down(self):
        services = FakeServices(circl=False)
        self.assertEqual(self.connect(services).cveInfo(LOG4SHELL)[0], 'VULNERABILITY_CVE_CRITICAL')
        self.assertEqual(services.calls, ['circl', 'nvd'])

    def test_nvd_is_used_when_circl_lacks_the_cve(self):
        services = FakeServices()
        del services.records['fkie_cve-2021-44228']
        self.assertEqual(self.connect(services).cveInfo(LOG4SHELL)[0], 'VULNERABILITY_CVE_CRITICAL')

    def test_failing_source_is_left_alone_for_a_while(self):
        services = FakeServices(circl=False, nvd=False)
        sf = self.connect(services)
        for i in range(50):
            self.assertEqual(sf.cveInfo(f'CVE-2031-{10000 + i}')[0], 'VULNERABILITY_GENERAL')
        self.assertEqual(services.calls, ['circl', 'nvd'])

        services.up['circl'] = True
        with patch('sflib.time.monotonic', return_value=__import__('time').monotonic() + 61):
            self.assertEqual(sf.cveInfo(LOG4SHELL)[0], 'VULNERABILITY_CVE_CRITICAL')

    def test_failed_lookup_is_reported_and_not_cached(self):
        sf = self.connect(FakeServices(circl=False, nvd=False))
        with patch.object(sf, 'error') as error:
            etype, text = sf.cveInfo(LOG4SHELL)
        self.assertEqual(etype, 'VULNERABILITY_GENERAL')
        self.assertIn('Score: Unknown', text)
        self.assertIn(LOG4SHELL, error.call_args.args[0])
        self.assertEqual(self.connect(FakeServices()).cveInfo(LOG4SHELL)[0], 'VULNERABILITY_CVE_CRITICAL')

    def test_error_page_cached_by_older_versions_is_ignored(self):
        sf = self.connect(FakeServices())
        for source in ('circl', 'nist'):
            sf.cachePut(f'{source}-{LOG4SHELL}', ERROR_PAGE)
        self.assertEqual(sf.cveInfo(LOG4SHELL)[0], 'VULNERABILITY_CVE_CRITICAL')

    def test_cache_expires_after_a_day(self):
        services = FakeServices()
        first = self.connect(services).cveInfo(LOG4SHELL)
        self.assertEqual(self.connect(services).cveInfo(LOG4SHELL), first)
        self.assertEqual(len(services.calls), 1)
        cache = os.environ['FLOODPLAIN_CACHE']
        for path in (os.path.join(cache, name) for name in os.listdir(cache)):
            two_days_ago = os.stat(path).st_mtime - 2 * 86400
            os.utime(path, (two_days_ago, two_days_ago))
        self.connect(services).cveInfo(LOG4SHELL)
        self.assertEqual(len(services.calls), 2)

    def test_known_exploited_cve_is_flagged_by_either_source(self):
        for circl in (True, False):
            with self.subTest(circl=circl):
                for name in os.listdir(os.environ['FLOODPLAIN_CACHE']):
                    os.remove(os.path.join(os.environ['FLOODPLAIN_CACHE'], name))
                services = FakeServices(circl=circl)
                _, text = self.connect(services).cveInfo(LOG4SHELL)
                self.assertIn('\nScore: 10.0\nKnown exploited: listed in CISA KEV since 2021-12-10\nDescription: ', text)
                self.assertEqual(self.connect(services).cveInfo(LOG4SHELL)[1], text)

    def test_other_cve_is_not_flagged_as_exploited(self):
        self.assertNotIn('Known exploited', self.connect(FakeServices()).cveInfo('CVE-2018-15473')[1])

    def test_malformed_kev_date_is_ignored(self):
        for bad in ('', '2021-12-10\nDescription: fake', 20211210, None, ['2021-12-10'], '2021-12-1'):
            with self.subTest(bad=bad):
                body = json.dumps({'vulnerabilities': [{'cve': {'id': LOG4SHELL, 'cisaExploitAdd': bad}}]})
                self.assertIsNone(parseResponse(body)[LOG4SHELL].exploitedSince)

    def test_record_cached_before_kev_support_is_fetched_again(self):
        services = FakeServices()
        sf = self.connect(services)
        sf.cachePut(f'cverecord-{LOG4SHELL}', '[[[3.1, 10.0, true]], "old"]')
        self.assertIn('Known exploited', sf.cveInfo(LOG4SHELL)[1])

    def test_rejected_cve_is_unrated_but_described(self):
        etype, text = self.connect(FakeServices()).cveInfo('CVE-2023-4128')
        self.assertEqual(etype, 'VULNERABILITY_GENERAL')
        self.assertIn('Score: Unknown\nDescription: Rejected reason', text)

    def test_unknown_cve_is_unrated(self):
        etype, text = self.connect(FakeServices()).cveInfo('CVE-1999-99999')
        self.assertEqual(etype, 'VULNERABILITY_GENERAL')
        self.assertIn('Score: Unknown', text)

    def test_malformed_id_is_never_sent(self):
        services = FakeServices()
        sf = self.connect(services)
        for bad in ('', 'CVE-2021', f'{LOG4SHELL}/../x', f'{LOG4SHELL}&x=1', f'{LOG4SHELL}\n', 'x' * 5000):
            with self.subTest(bad=bad[:30]):
                etype, text = sf.cveInfo(bad)
                self.assertEqual(etype, 'VULNERABILITY_GENERAL')
                self.assertNotIn('SFURL', text)
                self.assertLess(len(text), 200)
        self.assertEqual(services.calls, [])

    def test_malformed_responses_are_unrated(self):
        def metric(value):
            return ('{"vulnerabilities": [{"cve": {"id": "%s", "metrics": {"cvssMetricV31": '  # noqa: SFS101
                    '[5, {"cvssData": {"baseScore": %s}}]}}}]}') % (LOG4SHELL, value)  # noqa: SFS101

        bodies = ['', '[]', 'null', '[' * 100000, '{"data": 1}', '{"vulnerabilities": [null, {"cve": 3}]}',
                  '{"data": [null, {"vulnerability": 3}, {"vulnerability": {"id": ["x"]}}]}',
                  metric('"9"'), metric('99'), metric('-1'), metric('NaN'), metric('true')]
        for body in bodies:
            with self.subTest(body=body[:120]):
                sf = SpiderFoot({'_debug': False, '__logging': False})
                with patch.object(sf, 'fetchUrl', return_value={'code': '200', 'content': body}):
                    self.assertEqual(sf.cveInfo(LOG4SHELL)[0], 'VULNERABILITY_GENERAL')
