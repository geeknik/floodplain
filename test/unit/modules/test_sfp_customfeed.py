import pytest
import unittest

from modules.sfp_customfeed import sfp_customfeed
from sflib import SpiderFoot
from floodplain import SpiderFootEvent, SpiderFootTarget
from test.unit.module_runner import ModuleRun, response


@pytest.mark.usefixtures
class TestModuleCustomfeed(unittest.TestCase):

    def test_opts(self):
        module = sfp_customfeed()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_customfeed()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_customfeed()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_customfeed()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_no_feed_url_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_customfeed()
        module.setup(sf, dict())

        target_value = 'example target value'
        target_type = 'IP_ADDRESS'
        target = SpiderFootTarget(target_value, target_type)
        module.setTarget(target)

        event_type = 'ROOT'
        event_data = 'example data'
        event_module = ''
        source_event = ''
        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)

        result = module.handleEvent(evt)

        self.assertIsNone(result)
        self.assertTrue(module.errorState)

    URL = 'https://feed.example.org/list.txt'

    def _run(self, feed='# comment\r\nbad.example.com\r\n192.0.2.1\r\n', **opts):
        return ModuleRun('sfp_customfeed', self.default_options, response(feed), url=self.URL, **opts)

    def test_listed_hosts_and_addresses_are_reported(self):
        run = self._run()
        run.send('INTERNET_NAME', 'BAD.example.com').send('IP_ADDRESS', '192.0.2.1')
        self.assertEqual([kind for kind, _ in run.found()], ['MALICIOUS_INTERNET_NAME', 'MALICIOUS_IPADDR'])
        self.assertIn(self.URL, run.found('MALICIOUS_IPADDR')[0])

    def test_host_on_a_listed_domain_is_reported(self):
        self.assertEqual(len(self._run('example.com').send('INTERNET_NAME', 'www.example.com').found('MALICIOUS_INTERNET_NAME')), 1)

    def test_only_exact_matches_count(self):
        run = self._run('192a0b2c1\nbadXexample.com\n192.0.2.10')
        run.send('IP_ADDRESS', '192.0.2.1').send('INTERNET_NAME', 'bad.example.com')
        self.assertEqual(run.found(), [])

    def test_feed_is_downloaded_once_per_scan(self):
        run = self._run()
        run.send('IP_ADDRESS', '192.0.2.1').send('IP_ADDRESS', '192.0.2.2')
        self.assertEqual(run.urls, [self.URL])

    def test_cache_period_of_zero_ignores_the_cache(self):
        run = self._run(cacheperiod=0)
        run.sf.cacheGet = lambda label, hours: '192.0.2.9'
        self.assertEqual(len(run.send('IP_ADDRESS', '192.0.2.1').found()), 1)
        self.assertEqual(run.cache, {})

    def test_cache_depends_on_the_feed_address(self):
        run = self._run(cacheperiod=1)
        run.send('IP_ADDRESS', '192.0.2.1')
        other = self._run('192.0.2.7', cacheperiod=1)
        other.cache.update(run.cache)
        other.module.opts['url'] = 'https://feed.example.org/other.txt'
        self.assertEqual(len(other.send('IP_ADDRESS', '192.0.2.7').found()), 1)

    def test_feed_that_cannot_be_downloaded_stops_the_module(self):
        run = ModuleRun('sfp_customfeed', self.default_options, response('192.0.2.1', '500'), url=self.URL, cacheperiod=1)
        self.assertEqual(run.send('IP_ADDRESS', '192.0.2.1').found(), [])
        self.assertTrue(run.module.errorState)
        self.assertEqual(run.cache, {})

    def test_netblocks_and_networks_are_compared_by_address(self):
        run = self._run('192.0.2.0/25\n198.51.100.7\n2001:db8::/32\nAS64500')
        for event_type, data, expected in (
            ('IP_ADDRESS', '192.0.2.5', 'MALICIOUS_IPADDR'),
            ('IP_ADDRESS', '192.0.2.200', None),
            ('AFFILIATE_IPADDR', '198.51.100.7', 'MALICIOUS_AFFILIATE_IPADDR'),
            ('IPV6_ADDRESS', '2001:db8::5', 'MALICIOUS_IPADDR'),
            ('NETBLOCK_OWNER', '192.0.2.0/24', 'MALICIOUS_NETBLOCK'),
            ('NETBLOCK_MEMBER', '198.51.100.0/24', 'MALICIOUS_SUBNET'),
            ('NETBLOCK_OWNER', '203.0.113.0/24', None),
            ('BGP_AS_OWNER', '64500', 'MALICIOUS_ASN'),
            ('BGP_AS_MEMBER', '64501', None),
        ):
            with self.subTest(data=data):
                run.events.clear()
                self.assertEqual([kind for kind, _ in run.send(event_type, data).found()], [expected] if expected else [])

    def test_checks_can_be_turned_off(self):
        for option, event_type, data in (
            ('checkaffiliates', 'AFFILIATE_INTERNET_NAME', 'bad.example.org'),
            ('checkaffiliates', 'AFFILIATE_IPADDR', '192.0.2.1'),
            ('checkcohosts', 'CO_HOSTED_SITE', 'bad.example.org'),
            ('checknetblocks', 'NETBLOCK_OWNER', '192.0.2.0/24'),
            ('checksubnets', 'NETBLOCK_MEMBER', '192.0.2.0/24'),
        ):
            for enabled in (True, False):
                with self.subTest(event_type=event_type, enabled=enabled):
                    run = self._run('bad.example.org\n192.0.2.1', **{option: enabled}).send(event_type, data)
                    self.assertEqual(len(run.found()), int(enabled))
