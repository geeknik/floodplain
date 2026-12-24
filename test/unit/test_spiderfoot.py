# test_spiderfoot.py
import pytest
import socket
import socks
import ssl
import unittest
from unittest.mock import patch

from sflib import SpiderFoot
from test.unit.socks_server import SocksServer


@pytest.mark.usefixtures
class TestSpiderFoot(unittest.TestCase):

    default_modules = [
        "sfp_binstring",
        "sfp_company",
        "sfp_cookie",
        "sfp_countryname",
        "sfp_creditcard",
        "sfp_email",
        "sfp_errors",
        "sfp_ethereum",
        "sfp_filemeta",
        "sfp_hashes",
        "sfp_iban",
        "sfp_names",
        "sfp_pageinfo",
        "sfp_phone",
        "sfp_webanalytics"
    ]

    test_tlds = "// ===BEGIN ICANN DOMAINS===\n\ncom\nnet\norg\n\n// // ===END ICANN DOMAINS===\n"

    def test_init_argument_options_of_invalid_type_should_raise_TypeError(self):
        invalid_types = [None, "", bytes(), list(), int()]
        for invalid_type in invalid_types:
            with self.subTest(invalid_type=invalid_type), self.assertRaises(TypeError):
                SpiderFoot(invalid_type)

    def test_init_argument_options_with_empty_dict(self):
        sf = SpiderFoot(dict())
        self.assertIsInstance(sf, SpiderFoot)

    def test_init_argument_options_with_default_options(self):
        sf = SpiderFoot(self.default_options)
        self.assertIsInstance(sf, SpiderFoot)

    def test_attribute_dbh(self):
        sf = SpiderFoot(dict())

        sf.dbh = 'new handle'
        self.assertEqual('new handle', sf.dbh)

    def test_attribute_scanId(self):
        sf = SpiderFoot(dict())

        sf.scanId = 'new guid'
        self.assertEqual('new guid', sf.scanId)

    def test_proxySocket_should_use_the_configured_proxy(self):
        sf = SpiderFoot(self.default_options)
        cases = (
            ('socks5h://user:p%40ss@127.0.0.1:9050', (socks.SOCKS5, '127.0.0.1', 9050, True, b'user', b'p@ss')),
            ('socks5://127.0.0.1:1080', (socks.SOCKS5, '127.0.0.1', 1080, True, None, None)),
            ('socks4://127.0.0.1:1080', (socks.SOCKS4, '127.0.0.1', 1080, False, None, None)),
            ('http://127.0.0.1:8080', (socks.HTTP, '127.0.0.1', 8080, True, None, None)),
        )
        for proxy, expected in cases:
            with self.subTest(proxy=proxy):
                sf.socksProxy = proxy
                with sf.proxySocket() as sock:
                    self.assertEqual(sock.proxy, expected)

    def test_proxySocket_should_fail_without_a_usable_proxy(self):
        sf = SpiderFoot(self.default_options)
        for proxy in (None, '', 'socks5h://', 'unknown://127.0.0.1:1', '127.0.0.1:9050'):
            with self.subTest(proxy=proxy):
                sf.socksProxy = proxy
                with self.assertRaises(ValueError):
                    sf.proxySocket()

    def test_attribute_socksProxy(self):
        sf = SpiderFoot(dict())

        sf.socksProxy = 'new socket'
        self.assertEqual('new socket', sf.socksProxy)

    def test_optValueToData_should_return_data_as_string(self):
        sf = SpiderFoot(self.default_options)

        test_string = "example string"
        opt_data = sf.optValueToData(test_string)
        self.assertIsInstance(opt_data, str)
        self.assertEqual(test_string, opt_data)

    def test_optValueToData_argument_val_filename_should_return_file_contents_as_string(self):
        sf = SpiderFoot(self.default_options)

        test_string = "@VERSION"
        opt_data = sf.optValueToData(test_string)
        self.assertIsInstance(opt_data, str)
        self.assertTrue(opt_data.startswith("Floodplain"))

    def test_optValueToData_argument_val_invalid_type_should_return_None(self):
        sf = SpiderFoot(self.default_options)

        invalid_types = [None, bytes(), list(), int(), dict()]
        for invalid_type in invalid_types:
            with self.subTest(invalid_type=invalid_type):
                opt_data = sf.optValueToData(invalid_type)
                self.assertEqual(opt_data, None)

    def test_error(self):
        sf = SpiderFoot(self.default_options)

        sf.error(None)
        self.assertEqual('TBD', 'TBD')

    def test_fatal_should_exit(self):
        sf = SpiderFoot(self.default_options)

        with self.assertRaises(SystemExit) as cm:
            sf.fatal(None)

        self.assertEqual(cm.exception.code, -1)

    def test_status(self):
        sf = SpiderFoot(self.default_options)

        sf.status(None)
        self.assertEqual('TBD', 'TBD')

    def test_info(self):
        sf = SpiderFoot(self.default_options)

        sf.info(None)
        self.assertEqual('TBD', 'TBD')

    def test_debug(self):
        sf = SpiderFoot(self.default_options)

        sf.debug(None)
        self.assertEqual('TBD', 'TBD')

    def test_hash_string_should_return_a_string(self):
        sf = SpiderFoot(dict())

        hash_string = sf.hashstring('example string')
        self.assertIsInstance(hash_string, str)
        self.assertEqual("aedfb92b3053a21a114f4f301a02a3c6ad5dff504d124dc2cee6117623eec706", hash_string)

    def test_cache_get_should_return_a_string(self):
        sf = SpiderFoot(dict())

        label = 'test-cache-label'
        data = 'test-cache-data'

        sf.cachePut(label, data)

        cache_get = sf.cacheGet(label, sf.opts.get('cacheperiod', 0))
        self.assertIsInstance(cache_get, str)
        self.assertEqual(data, cache_get)

    def test_config_serialize_invalid_opts_should_raise(self):
        sf = SpiderFoot(dict())

        with self.assertRaises(TypeError):
            sf.configSerialize(None, None)

    def test_config_serialize_should_return_a_dict(self):
        sf = SpiderFoot(dict())

        config = sf.configSerialize(dict(), None)
        self.assertIsInstance(config, dict)

    def test_config_unserialize_invalid_opts_should_raise(self):
        sf = SpiderFoot(dict())

        with self.assertRaises(TypeError):
            sf.configUnserialize(None, dict(), None)

    def test_config_unserialize_invalid_reference_point_should_raise(self):
        sf = SpiderFoot(dict())

        with self.assertRaises(TypeError):
            sf.configUnserialize(dict(), None, None)

    def test_config_unserialize_should_return_a_dict(self):
        sf = SpiderFoot(dict())

        config = sf.configUnserialize(dict(), dict(), True)
        self.assertIsInstance(config, dict)

    def test_cache_get_invalid_label_should_return_none(self):
        sf = SpiderFoot(dict())

        cache_get = sf.cacheGet('', sf.opts.get('cacheperiod', 0))
        self.assertEqual(None, cache_get)

    def test_cache_get_invalid_timeout_should_return_none(self):
        sf = SpiderFoot(dict())

        cache_get = sf.cacheGet('', None)
        self.assertEqual(None, cache_get)

    def test_modulesProducing_argument_events_should_return_a_list(self):
        sf = SpiderFoot(self.default_options)

        events = ['IP_ADDRESS', 'DOMAIN_NAME', 'INTERNET_NAME']

        modules_producing = sf.modulesProducing(events)
        self.assertIsInstance(modules_producing, list)

    def test_modulesProducing_argument_events_with_empty_value_should_return_a_list(self):
        sf = SpiderFoot(dict())

        modules_producing = sf.modulesProducing(list())
        self.assertIsInstance(modules_producing, list)

    def test_modulesConsuming_argument_events_should_return_a_list(self):
        sf = SpiderFoot(self.default_options)

        events = ['IP_ADDRESS', 'DOMAIN_NAME', 'INTERNET_NAME']

        modules_consuming = sf.modulesConsuming(events)
        self.assertIsInstance(modules_consuming, list)

    def test_modulesConsuming_argument_events_with_empty_value_should_return_a_list(self):
        sf = SpiderFoot(dict())

        modules_consuming = sf.modulesConsuming(list())
        self.assertIsInstance(modules_consuming, list)

    def test_eventsFromModules_argument_modules_with_empty_value_should_return_a_list(self):
        sf = SpiderFoot(self.default_options)

        events_from_modules = sf.eventsFromModules(list())
        self.assertIsInstance(events_from_modules, list)

    def test_eventsFromModules_argument_modules_should_return_events(self):
        sf = SpiderFoot(self.default_options)

        events_from_modules = sf.eventsFromModules(self.default_modules)
        self.assertIsInstance(events_from_modules, list)

    def test_eventsToModules_argument_modules_with_empty_value_should_return_a_list(self):
        sf = SpiderFoot(self.default_options)

        events_to_modules = sf.eventsToModules(list())
        self.assertIsInstance(events_to_modules, list)

    def test_eventsToModules_argument_modules_should_return_events(self):
        sf = SpiderFoot(self.default_options)

        events_to_modules = sf.eventsToModules(self.default_modules)
        self.assertIsInstance(events_to_modules, list)

    def test_url_fqdn_should_return_a_string(self):
        sf = SpiderFoot(dict())

        fqdn = sf.urlFQDN('http://localhost.local')
        self.assertIsInstance(fqdn, str)
        self.assertEqual("localhost.local", fqdn)

    def test_domain_keyword_should_return_a_string(self):
        sf = SpiderFoot(self.default_options)
        sf.opts['_internettlds'] = self.test_tlds

        keyword = sf.domainKeyword('www.spiderfoot.net', sf.opts.get('_internettlds'))
        self.assertIsInstance(keyword, str)
        self.assertEqual('spiderfoot', keyword)

        keyword = sf.domainKeyword('spiderfööt.example', sf.opts.get('_internettlds'))
        self.assertIsInstance(keyword, str)
        self.assertEqual('spiderfööt', keyword)

    def test_domain_keyword_invalid_domain_should_return_none(self):
        sf = SpiderFoot(self.default_options)
        sf.opts['_internettlds'] = self.test_tlds

        keyword = sf.domainKeyword("", sf.opts.get('_internettlds'))
        self.assertEqual(None, keyword)
        keyword = sf.domainKeyword([], sf.opts.get('_internettlds'))
        self.assertEqual(None, keyword)
        keyword = sf.domainKeyword(None, sf.opts.get('_internettlds'))
        self.assertEqual(None, keyword)
        keyword = sf.domainKeyword("net", sf.opts.get('_internettlds'))
        self.assertEqual(None, keyword)
        keyword = sf.domainKeyword(".net", sf.opts.get('_internettlds'))
        self.assertEqual(None, keyword)
        keyword = sf.domainKeyword(".", sf.opts.get('_internettlds'))
        self.assertEqual(None, keyword)

    def test_domain_keywords_should_return_a_set(self):
        sf = SpiderFoot(self.default_options)
        sf.opts['_internettlds'] = self.test_tlds

        domain_list = ['www.example.com', 'localhost.local']
        keywords = sf.domainKeywords(domain_list, sf.opts.get('_internettlds'))
        self.assertIsInstance(keywords, set)
        self.assertIn('localhost', keywords)
        self.assertIn('example', keywords)

    def test_domain_keywords_invalid_domainlist_should_return_a_set(self):
        sf = SpiderFoot(self.default_options)
        sf.opts['_internettlds'] = self.test_tlds

        keywords = sf.domainKeywords("", sf.opts.get('_internettlds'))
        self.assertIsInstance(keywords, set)
        keywords = sf.domainKeywords([], sf.opts.get('_internettlds'))
        self.assertIsInstance(keywords, set)
        keywords = sf.domainKeywords(None, sf.opts.get('_internettlds'))
        self.assertIsInstance(keywords, set)

    def test_host_domain_invalid_host_should_return_none(self):
        sf = SpiderFoot(self.default_options)
        sf.opts['_internettlds'] = self.test_tlds

        host_domain = sf.hostDomain(None, sf.opts.get('_internettlds'))
        self.assertEqual(None, host_domain)

    def test_host_domain_should_return_a_string(self):
        sf = SpiderFoot(self.default_options)
        sf.opts['_internettlds'] = self.test_tlds

        host_domain = sf.hostDomain('www.spiderfoot.net', sf.opts.get('_internettlds'))
        self.assertIsInstance(host_domain, str)
        self.assertEqual('spiderfoot.net', host_domain)

        host_domain = sf.hostDomain('spiderfoot.net', sf.opts.get('_internettlds'))
        self.assertIsInstance(host_domain, str)
        self.assertEqual('spiderfoot.net', host_domain)

        host_domain = sf.hostDomain('abc.www.spiderfoot.net', sf.opts.get('_internettlds'))
        self.assertIsInstance(host_domain, str)
        self.assertEqual('spiderfoot.net', host_domain)

    def test_host_domain_invalid_tldlist_should_return_none(self):
        sf = SpiderFoot(dict())

        host_domain = sf.hostDomain('spiderfoot.net', None)
        self.assertEqual(None, host_domain)

    def test_is_domain_valid_domain_should_return_true(self):
        sf = SpiderFoot(self.default_options)
        sf.opts['_internettlds'] = self.test_tlds

        is_domain = sf.isDomain('spiderfoot.net', sf.opts.get('_internettlds'))
        self.assertIsInstance(is_domain, bool)
        self.assertTrue(is_domain)

    def test_is_domain_invalid_domain_should_return_false(self):
        sf = SpiderFoot(self.default_options)
        sf.opts['_internettlds'] = self.test_tlds

        invalid_types = [None, "", bytes(), list(), dict()]
        for invalid_type in invalid_types:
            with self.subTest(invalid_type=invalid_type):
                is_domain = sf.isDomain(invalid_type, sf.opts.get('_internettlds'))
                self.assertIsInstance(is_domain, bool)
                self.assertFalse(is_domain)

        is_domain = sf.isDomain("local", sf.opts.get('_internettlds'))
        self.assertIsInstance(is_domain, bool)
        self.assertFalse(is_domain)

        is_domain = sf.isDomain("spiderfoot.net\n.com", sf.opts.get('_internettlds'))
        self.assertIsInstance(is_domain, bool)
        self.assertFalse(is_domain)

    def test_is_domain_invalid_tldlist_should_return_false(self):
        sf = SpiderFoot(self.default_options)

        is_domain = sf.isDomain('spiderfoot.net', None)
        self.assertIsInstance(is_domain, bool)
        self.assertFalse(is_domain)

    def test_is_domain_invalid_tld_should_return_false(self):
        sf = SpiderFoot(self.default_options)
        sf.opts['_internettlds'] = self.test_tlds

        is_domain = sf.isDomain('spiderfoot.not_a_tld', sf.opts.get('_internettlds'))
        self.assertIsInstance(is_domain, bool)
        self.assertFalse(is_domain)

    def test_valid_host_invalid_tldlist_should_return_false(self):
        sf = SpiderFoot(self.default_options)

        is_host = sf.validHost('spiderfoot.net', None)
        self.assertIsInstance(is_host, bool)
        self.assertFalse(is_host)

    def test_valid_host_valid_host_should_return_true(self):
        sf = SpiderFoot(self.default_options)
        sf.opts['_internettlds'] = self.test_tlds

        is_host = sf.validHost('spiderfoot.net', sf.opts.get('_internettlds'))
        self.assertIsInstance(is_host, bool)
        self.assertTrue(is_host)

    def test_valid_host_invalid_host_should_return_false(self):
        sf = SpiderFoot(self.default_options)
        sf.opts['_internettlds'] = self.test_tlds

        invalid_types = [None, "", bytes(), list(), dict()]
        for invalid_type in invalid_types:
            with self.subTest(invalid_type=invalid_type):
                is_valid = sf.validHost(invalid_type, sf.opts.get('_internettlds'))
                self.assertIsInstance(is_valid, bool)
                self.assertFalse(is_valid)

        is_valid = sf.validHost("local", sf.opts.get('_internettlds'))
        self.assertIsInstance(is_valid, bool)
        self.assertFalse(is_valid)

        is_valid = sf.validHost('something.gif', sf.opts.get('_internettlds'))
        self.assertIsInstance(is_valid, bool)
        self.assertFalse(is_valid)

        is_valid = sf.validHost(".", sf.opts.get('_internettlds'))
        self.assertIsInstance(is_valid, bool)
        self.assertFalse(is_valid)

        is_valid = sf.validHost("spiderfoot.net\n.com", sf.opts.get('_internettlds'))
        self.assertIsInstance(is_valid, bool)
        self.assertFalse(is_valid)

    def test_valid_ip_should_return_a_boolean(self):
        sf = SpiderFoot(dict())

        valid_ip = sf.validIP('0.0.0.0')
        self.assertIsInstance(valid_ip, bool)
        self.assertTrue(valid_ip)

    def test_valid_ip6_should_return_a_boolean(self):
        sf = SpiderFoot(dict())

        valid_ip6 = sf.validIP6('::1')
        self.assertIsInstance(valid_ip6, bool)
        self.assertTrue(valid_ip6)

    def test_valid_ip_network_should_return_a_boolean(self):
        sf = SpiderFoot(dict())

        invalid_types = [None, "", bytes(), list(), dict()]
        for invalid_type in invalid_types:
            with self.subTest(invalid_type=invalid_type):
                valid_ip_network = sf.validIpNetwork(invalid_type)
                self.assertIsInstance(valid_ip_network, bool)
                self.assertFalse(valid_ip_network)

        valid_ip_network = sf.validIpNetwork("/")
        self.assertIsInstance(valid_ip_network, bool)
        self.assertFalse(valid_ip_network)

        valid_ip_network = sf.validIpNetwork('0.0.0.0/0')
        self.assertIsInstance(valid_ip_network, bool)
        self.assertTrue(valid_ip_network)

    def test_isPublicIpAddress_argument_ip_public_ip_address_should_return_True(self):
        sf = SpiderFoot(dict())
        self.assertTrue(sf.isPublicIpAddress('1.1.1.1'))
        self.assertTrue(sf.isPublicIpAddress('8.8.8.8'))

    def test_isPublicIpAddress_argument_ip_nonpublic_ip_address_should_return_False(self):
        sf = SpiderFoot(dict())

        ips = [
            '0.0.0.0',
            '127.0.0.1',
            '10.1.1.1',
            '172.16.1.1',
            '192.168.1.1',
            '255.240.0.0',
            '172.31.255.255',
            '224.0.1.0',
            '255.255.255.255',
            '169.254.0.1',
            '253.0.0.1',
            '::1',
            'ff00::1',
        ]
        for ip in ips:
            with self.subTest(ip=ip):
                self.assertFalse(sf.isPublicIpAddress(ip))

    def test_isPublicIpAddress_argument_ip_invalid_ip_address_should_return_False(self):
        sf = SpiderFoot(dict())
        self.assertFalse(sf.isPublicIpAddress('invalid ip address'))

        invalid_types = [None, "", bytes(), list(), dict()]
        for invalid_type in invalid_types:
            with self.subTest(invalid_type=invalid_type):
                self.assertFalse(sf.isPublicIpAddress(invalid_type))

    def test_normalizeDNS_should_strip_trailing_dots(self):
        sf = SpiderFoot(self.default_options)
        dns = sf.normalizeDNS(["example.local.", ["spiderfoot.net."]])
        self.assertIsInstance(dns, list)
        self.assertIn("example.local", dns)
        self.assertIn("spiderfoot.net", dns)

    def test_normalizeDNS_should_return_list(self):
        sf = SpiderFoot(self.default_options)

        invalid_types = [None, "", bytes(), list(), dict()]
        for invalid_type in invalid_types:
            with self.subTest(invalid_type=invalid_type):
                dns = sf.normalizeDNS(invalid_type)
                self.assertIsInstance(dns, list)

    def test_resolve_host_should_return_list(self):
        sf = SpiderFoot(self.default_options)

        # Mock DNS so the test is deterministic and network-independent (CI runners
        # have flaky/variable external DNS).
        with patch('sflib.socket.gethostbyname_ex', return_value=('one.one.one.one', [], ['1.1.1.1'])):
            addrs = sf.resolveHost('one.one.one.one')
        self.assertIsInstance(addrs, list)
        self.assertTrue(addrs)
        self.assertIn('1.1.1.1', addrs)

        addrs = sf.resolveHost(None)
        self.assertFalse(addrs)
        self.assertIsInstance(addrs, list)

    def test_resolve_ip_should_return_list(self):
        sf = SpiderFoot(self.default_options)

        # Mock reverse DNS so the test is deterministic and network-independent.
        with patch('sflib.socket.gethostbyaddr', return_value=('one.one.one.one', [], ['1.1.1.1'])):
            addrs = sf.resolveIP('1.1.1.1')
            self.assertIsInstance(addrs, list)
            self.assertTrue(addrs)
            self.assertIn('one.one.one.one', addrs)

            addrs = sf.resolveIP('2606:4700:4700::1001')
            self.assertIsInstance(addrs, list)
            self.assertTrue(addrs)
            self.assertIn('one.one.one.one', addrs)

        addrs = sf.resolveIP(None)
        self.assertFalse(addrs)
        self.assertIsInstance(addrs, list)

        addrs = sf.resolveIP([])
        self.assertFalse(addrs)
        self.assertIsInstance(addrs, list)

        addrs = sf.resolveIP("")
        self.assertFalse(addrs)
        self.assertIsInstance(addrs, list)

    def test_resolve_host6_should_return_a_list(self):
        sf = SpiderFoot(self.default_options)

        # Mock DNS (getaddrinfo) so the test is deterministic and does not depend
        # on external IPv6 resolution, which is unavailable on some CI runners.
        ipv6_getaddrinfo = [(0, 0, 0, '', ('2606:4700:4700::1001', 0, 0, 0))]
        with patch('sflib.socket.getaddrinfo', return_value=ipv6_getaddrinfo):
            addrs = sf.resolveHost6('one.one.one.one')
        self.assertIsInstance(addrs, list)
        self.assertTrue(addrs)
        self.assertIn('2606:4700:4700::1001', addrs)

        addrs = sf.resolveHost6(None)
        self.assertFalse(addrs)
        self.assertIsInstance(addrs, list)

    def test_validate_ip_should_return_bool(self):
        sf = SpiderFoot(self.default_options)

        validate_ip = sf.validateIP(None, None)
        self.assertIsInstance(validate_ip, bool)
        self.assertFalse(validate_ip)

        # Mock DNS so the test is deterministic and network-independent.
        with patch('sflib.socket.gethostbyname_ex', return_value=('one.one.one.one', [], ['1.1.1.1'])):
            validate_ip = sf.validateIP('one.one.one.one', '1.1.1.1')
        self.assertIsInstance(validate_ip, bool)
        self.assertTrue(validate_ip)

    def _proxied(self, **options):
        server = SocksServer.start(self)
        server.refused = {443}  # this proxy does not speak TLS, so DNS falls back to TCP
        server.records = {
            ('host.example', 'A'): ['192.0.2.7'],
            ('host.example', 'AAAA'): ['2001:db8::7'],
            ('7.2.0.192.in-addr.arpa', 'PTR'): ['unverified.example.'],
        }
        sf = SpiderFoot(self.default_options | options)
        sf.socksProxy = server.url
        return sf, server

    def test_lookups_should_use_the_proxy(self):
        sf, server = self._proxied()
        self.assertCountEqual(sf.resolveHost('host.example'), ['host.example', '192.0.2.7'])
        self.assertEqual(sf.resolveHost6('host.example'), ['2001:db8::7'])
        # The name does not resolve back, which must not hide it.
        self.assertCountEqual(sf.resolveIP('192.0.2.7'), ['unverified.example', '192.0.2.7'])
        self.assertEqual(sf.resolveHost('missing.example'), [])
        self.assertEqual({lookup[1:] for lookup in server.lookups}, {
            ('host.example', 'A'), ('host.example', 'AAAA'), ('7.2.0.192.in-addr.arpa', 'PTR'), ('missing.example', 'A')})
        self.assertEqual(server.direct, [])

    def test_lookups_by_libraries_should_use_the_proxy(self):
        _, server = self._proxied()
        self.assertEqual(socket.gethostbyname('host.example'), '192.0.2.7')
        self.assertEqual(server.lookups[-1][1:], ('host.example', 'A'))
        self.assertEqual(server.direct, [])

    def test_lookups_should_use_the_configured_dns_server_through_the_proxy(self):
        sf, server = self._proxied(_dnsserver='192.0.2.53')
        self.assertIn('192.0.2.7', sf.resolveHost('host.example'))
        self.assertEqual(server.destinations, ['192.0.2.53:53'])
        self.assertEqual(server.direct, [])

    def test_lookups_should_not_add_the_local_domain(self):
        with patch('socket.gethostname', return_value='workstation.internal.example'):
            sf, server = self._proxied()
            self.assertEqual(sf.resolveHost('missing'), [])
        self.assertEqual({name for _, name, _ in server.lookups}, {'missing'})

    def test_lookups_should_fail_if_the_proxy_is_unusable(self):
        server = SocksServer.start(self)
        sf = SpiderFoot(self.default_options)
        with patch('floodplain.proxydns.LIFETIME', 1):
            sf.socksProxy = 'unknown://127.0.0.1:1'
            self.assertEqual(sf.resolveHost('host.example'), [])
            self.assertEqual(sf.resolveIP('192.0.2.7'), [])
        self.assertEqual(server.direct, [])

    def test_lookups_should_be_direct_again_without_a_proxy(self):
        lookup = socket.gethostbyname_ex
        sf = SpiderFoot(self.default_options)
        sf.socksProxy = 'socks5h://127.0.0.1:1'
        self.assertIsNot(socket.gethostbyname_ex, lookup)
        sf.socksProxy = None
        self.assertIs(socket.gethostbyname_ex, lookup)

    def test_socksProxy_should_reject_a_host_name(self):
        # Looking up its own name through the proxy would never end.
        with self.assertRaises(ValueError):
            SpiderFoot(self.default_options).socksProxy = 'socks5h://proxy.example:1080'

    def test_dnsResolver_should_ask_the_given_servers_through_the_proxy(self):
        sf, server = self._proxied()
        answer = sf.dnsResolver(['192.0.2.99']).resolve('host.example')
        self.assertEqual([str(record) for record in answer], ['192.0.2.7'])
        self.assertEqual(server.lookups, [('192.0.2.99', 'host.example', 'A')])
        self.assertEqual(server.direct, [])

    def test_dnsResolver_should_reject_an_invalid_server(self):
        sf, _ = self._proxied()
        with self.assertRaises(ValueError):
            sf.dnsResolver(['dns.example'])

    def test_dnsResolver_without_a_proxy_should_ask_the_given_servers(self):
        sf = SpiderFoot(self.default_options)
        self.assertEqual(sf.dnsResolver(['192.0.2.99']).nameservers, ['192.0.2.99'])
        sf.opts['_dnsserver'] = '192.0.2.53'
        self.assertEqual(sf.dnsResolver().nameservers, ['192.0.2.53'])

    def test_toolEnvironment_without_a_proxy_should_be_unchanged(self):
        self.assertIsNone(SpiderFoot(self.default_options).toolEnvironment('Tool'))

    def test_toolEnvironment_should_set_only_our_proxy(self):
        sf = SpiderFoot(self.default_options)
        cases = (
            ('http://user:pass@127.0.0.1:8080', 'http', 'http://user:pass@127.0.0.1:8080'),
            ('socks5h://127.0.0.1:9050', 'socks5', 'socks5h://127.0.0.1:9050'),
            ('socks5://127.0.0.1:1080', 'socks5', 'socks5h://127.0.0.1:1080'),
            ('socks4://127.0.0.1:1080', 'socks4', 'socks4a://127.0.0.1:1080'),
        )
        inherited = {'PATH': '/bin', 'NO_PROXY': '*', 'no_proxy': '*', 'ftp_proxy': 'http://other:1', 'HTTPS_PROXY': 'http://other:1'}
        for proxy, kind, expected in cases:
            with self.subTest(proxy=proxy), patch.dict('os.environ', inherited, clear=True):
                sf.socksProxy = proxy
                env = sf.toolEnvironment('Tool', kind)
                self.assertEqual(env.pop('PATH'), '/bin')
                self.assertEqual(env, dict.fromkeys(
                    ('http_proxy', 'https_proxy', 'all_proxy', 'HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY'), expected))

    def test_toolEnvironment_should_refuse_a_proxy_the_tool_cannot_use(self):
        sf = SpiderFoot(self.default_options)
        for proxy, kinds in (
            ('socks5h://u:S3CRET@127.0.0.1:1', ('http',)), ('http://u:S3CRET@127.0.0.1:1', ()),
            ('unknown://127.0.0.1:1', ('http', 'socks4', 'socks5')), ('127.0.0.1:1', ('http',)),
        ):
            with self.subTest(proxy=proxy):
                sf.socksProxy = proxy
                with self.assertRaisesRegex(ValueError, 'Tool') as raised:
                    sf.toolEnvironment('Tool', *kinds)
                self.assertNotIn('S3CRET', str(raised.exception))

    def test_safe_sockets_should_use_the_proxy(self):
        server = SocksServer.start(self)
        server.banners = {22: b'SSH', 443: b'not TLS'}
        server.refused = {81}
        sf = SpiderFoot(self.default_options)
        sf.socksProxy = server.url
        with sf.safeSocket('host.example', 22, 5) as sock:
            self.assertEqual(sock.recv(10), b'SSH')
        with self.assertRaises(ssl.SSLError):
            sf.safeSSLSocket('host.example', 443, 5)
        with self.assertRaises(OSError):
            sf.safeSocket('host.example', 81, 5)
        self.assertEqual(server.destinations, ['host.example:22', 'host.example:443', 'host.example:81'])
        self.assertEqual(server.direct, [])

    def test_safe_sockets_should_not_connect_directly_if_the_proxy_is_unusable(self):
        server = SocksServer.start(self)
        sf = SpiderFoot(self.default_options)
        sf.socksProxy = 'unknown://127.0.0.1:1'
        for method in (sf.safeSocket, sf.safeSSLSocket):
            with self.subTest(method=method.__name__), self.assertRaises(ValueError):
                method('192.0.2.1', 443, 5)
        self.assertEqual(server.direct, [])

    def test_safe_sockets_should_connect_directly_without_a_proxy(self):
        server = SocksServer.start(self)
        sf = SpiderFoot(self.default_options)
        for method in (sf.safeSocket, sf.safeSSLSocket):
            with self.subTest(method=method.__name__):
                server.direct.clear()
                with self.assertRaises(OSError):
                    method('192.0.2.1', 443, 5)
                self.assertEqual(server.direct, [('192.0.2.1', 443)])

    def test_parse_cert_should_return_a_dict(self):
        sf = SpiderFoot(self.default_options)

        cert = "-----BEGIN CERTIFICATE-----\r\nMIIEkjCCA3qgAwIBAgIQCgFBQgAAAVOFc2oLheynCDANBgkqhkiG9w0BAQsFADA/MSQwIgYDVQQKExtEaWdpdGFsIFNpZ25hdHVyZSBUcnVzdCBDby4xFzAVBgNVBAMTDkRTVCBSb290IENBIFgzMB4XDTE2MDMxNzE2NDA0NloXDTIxMDMxNzE2NDA0NlowSjELMAkGA1UEBhMCVVMxFjAUBgNVBAoTDUxldCdzIEVuY3J5cHQxIzAhBgNVBAMTGkxldCdzIEVuY3J5cHQgQXV0aG9yaXR5IFgzMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAnNMM8FrlLke3cl03g7NoYzDq1zUmGSXhvb418XCSL7e4S0EFq6meNQhY7LEqxGiHC6PjdeTm86dicbp5gWAf15Gan/PQeGdxyGkOlZHP/uaZ6WA8SMx+yk13EiSdRxta67nsHjcAHJyse6cF6s5K671B5TaYucv9bTyWaN8jKkKQDIZ0Z8h/pZq4UmEUEz9l6YKHy9v6Dlb2honzhT+Xhq+w3Brvaw2VFn3EK6BlspkENnWAa6xK8xuQSXgvopZPKiAlKQTGdMDQMc2PMTiVFrqoM7hD8bEfwzB/onkxEz0tNvjj/PIzark5McWvxI0NHWQWM6r6hCm21AvA2H3DkwIDAQABo4IBfTCCAXkwEgYDVR0TAQH/BAgwBgEB/wIBADAOBgNVHQ8BAf8EBAMCAYYwfwYIKwYBBQUHAQEEczBxMDIGCCsGAQUFBzABhiZodHRwOi8vaXNyZy50cnVzdGlkLm9jc3AuaWRlbnRydXN0LmNvbTA7BggrBgEFBQcwAoYvaHR0cDovL2FwcHMuaWRlbnRydXN0LmNvbS9yb290cy9kc3Ryb290Y2F4My5wN2MwHwYDVR0jBBgwFoAUxKexpHsscfrb4UuQdf/EFWCFiRAwVAYDVR0gBE0wSzAIBgZngQwBAgEwPwYLKwYBBAGC3xMBAQEwMDAuBggrBgEFBQcCARYiaHR0cDovL2Nwcy5yb290LXgxLmxldHNlbmNyeXB0Lm9yZzA8BgNVHR8ENTAzMDGgL6AthitodHRwOi8vY3JsLmlkZW50cnVzdC5jb20vRFNUUk9PVENBWDNDUkwuY3JsMB0GA1UdDgQWBBSoSmpjBH3duubRObemRWXv86jsoTANBgkqhkiG9w0BAQsFAAOCAQEA3TPXEfNjWDjdGBX7CVW+dla5cEilaUcne8IkCJLxWh9KEik3JHRRHGJouM2VcGfl96S8TihRzZvoroed6ti6WqEBmtzw3Wodatg+VyOeph4EYpr/1wXKtx8/wApIvJSwtmVi4MFU5aMqrSDE6ea73Mj2tcMyo5jMd6jmeWUHK8so/joWUoHOUgwuX4Po1QYz+3dszkDqMp4fklxBwXRsW10KXzPMTZ+sOPAveyxindmjkW8lGy+QsRlGPfZ+G6Z6h7mjem0Y+iWlkYcV4PIWL1iwBi8saCbGS5jN2p8M+X+Q7UNKEkROb3N6KOqkqm57TH2H3eDJAkSnh6/DNFu0Qg==\r\n-----END CERTIFICATE-----"

        parse_cert = sf.parseCert(cert)
        self.assertIsInstance(parse_cert, dict)

        parse_cert = sf.parseCert(cert, 'spiderfoot.net')
        self.assertIsInstance(parse_cert, dict)

    def test_parse_cert_invalid_cert_should_return_none(self):
        sf = SpiderFoot(self.default_options)

        invalid_types = [None, "", bytes(), list(), dict()]
        for invalid_type in invalid_types:
            with self.subTest(invalid_type=invalid_type):
                parse_cert = sf.parseCert(invalid_type, 'spiderfoot.net', 30)
                self.assertEqual(None, parse_cert)

    def test_parse_cert_invalid_fqdn_should_return_none(self):
        sf = SpiderFoot(self.default_options)

        invalid_types = [None, "", bytes(), list(), dict()]
        for invalid_type in invalid_types:
            with self.subTest(invalid_type=invalid_type):
                parse_cert = sf.parseCert(None, invalid_type, 30)
                self.assertEqual(None, parse_cert)

    def test_parse_cert_invalid_expiringdays_should_return_none(self):
        sf = SpiderFoot(self.default_options)

        invalid_types = [None, "", bytes(), list()]
        for invalid_type in invalid_types:
            with self.subTest(invalid_type=invalid_type):
                parse_cert = sf.parseCert(None, 'spiderfoot.net', invalid_type)
                self.assertEqual(None, parse_cert)

    def test_get_session_should_return_a_session(self):
        sf = SpiderFoot(self.default_options)
        session = sf.getSession()
        self.assertIn("requests.sessions.Session", str(session))

    def test_remove_url_creds_should_remove_credentials_from_url(self):
        url = "http://local/?key=secret&pass=secret&user=secret&password=secret"

        sf = SpiderFoot(self.default_options)
        new_url = sf.removeUrlCreds(url)
        self.assertNotIn("secret", new_url)

    def test_isValidLocalOrLoopbackIp_argument_ip_valid_local_or_loopback_should_return_True(self):
        sf = SpiderFoot(self.default_options)
        self.assertTrue(sf.isValidLocalOrLoopbackIp('127.0.0.1'))
        self.assertTrue(sf.isValidLocalOrLoopbackIp('127.0.0.2'))
        self.assertTrue(sf.isValidLocalOrLoopbackIp('::1'))
        self.assertTrue(sf.isValidLocalOrLoopbackIp('10.1.1.1'))
        self.assertTrue(sf.isValidLocalOrLoopbackIp('fdd1:a677:c70c:b8c5:1234:1234:1234:1234'))

    def test_isValidLocalOrLoopbackIp_argument_ip_remote_ip_should_return_False(self):
        sf = SpiderFoot(self.default_options)
        self.assertFalse(sf.isValidLocalOrLoopbackIp('1.1.1.1'))
        self.assertFalse(sf.isValidLocalOrLoopbackIp('2606:4700:4700::1111'))

    def test_isValidLocalOrLoopbackIp_argument_ip_invalid_ip_should_return_False(self):
        sf = SpiderFoot(self.default_options)
        self.assertFalse(sf.isValidLocalOrLoopbackIp('0'))
        self.assertFalse(sf.isValidLocalOrLoopbackIp('invalid ip address'))

    def test_useProxyForUrl_argument_url_with_private_host_should_return_False(self):
        opts = self.default_options

        proxy_host = 'proxy.spiderfoot.net'

        opts['_socks1type'] = '5'
        opts['_socks2addr'] = proxy_host
        opts['_socks3port'] = '8080'

        sf = SpiderFoot(opts)
        self.assertFalse(sf.useProxyForUrl('10.1.1.1'))
        self.assertFalse(sf.useProxyForUrl('172.16.1.1'))
        self.assertFalse(sf.useProxyForUrl('192.168.1.1'))
        self.assertFalse(sf.useProxyForUrl('127.0.0.1'))
        self.assertFalse(sf.useProxyForUrl('localhost'))
        self.assertFalse(sf.useProxyForUrl('test.local'))

    def test_useProxyForUrl_argument_url_with_proxy_host_should_return_False(self):
        opts = self.default_options

        proxy_host = 'proxy.spiderfoot.net'

        opts['_socks1type'] = '5'
        opts['_socks2addr'] = proxy_host
        opts['_socks3port'] = '8080'

        sf = SpiderFoot(opts)
        self.assertFalse(sf.useProxyForUrl(proxy_host))

    def test_useProxyForUrl_argument_url_with_public_host_should_return_True(self):
        opts = self.default_options

        proxy_host = 'proxy.spiderfoot.net'

        opts['_socks1type'] = '5'
        opts['_socks2addr'] = proxy_host
        opts['_socks3port'] = '8080'

        sf = SpiderFoot(opts)
        self.assertTrue(sf.useProxyForUrl('spiderfoot.net'))
        self.assertTrue(sf.useProxyForUrl('1.1.1.1'))

    @unittest.skip("Performs a live HTTP request to an external host (spiderfoot.net) and asserts a specific status code; non-deterministic in CI. Tracked for a responses-mocked replacement.")
    def test_fetchUrl_argument_url_should_return_http_response_as_dict(self):
        sf = SpiderFoot(self.default_options)

        res = sf.fetchUrl("https://spiderfoot.net/")
        self.assertIsInstance(res, dict)
        self.assertEqual(res['code'], "200")
        self.assertNotEqual(res['content'], None)

    @unittest.skip("Performs a live HTTP request to an external host (spiderfoot.net) and asserts a specific redirect code; non-deterministic in CI. Tracked for a responses-mocked replacement.")
    def test_fetchUrl_argument_headOnly_should_return_http_response_as_dict(self):
        sf = SpiderFoot(self.default_options)

        res = sf.fetchUrl("https://spiderfoot.net/", headOnly=True)
        self.assertIsInstance(res, dict)
        self.assertEqual(res['code'], "301")
        self.assertEqual(res['content'], None)

    def test_fetchUrl_argument_url_invalid_type_should_return_none(self):
        sf = SpiderFoot(self.default_options)

        invalid_types = [None, list(), bytes(), dict(), int()]
        for invalid_type in invalid_types:
            with self.subTest(invalid_type=invalid_type):
                res = sf.fetchUrl(invalid_type)
                self.assertEqual(None, res)

    def test_fetchUrl_argument_url_invalid_url_should_return_None(self):
        sf = SpiderFoot(self.default_options)

        res = sf.fetchUrl("")
        self.assertEqual(None, res)

        res = sf.fetchUrl("://spiderfoot.net/")
        self.assertEqual(None, res)

        res = sf.fetchUrl("file:///etc/hosts")
        self.assertEqual(None, res)

        res = sf.fetchUrl("irc://spiderfoot.net:6697/")
        self.assertEqual(None, res)

    def test_check_dns_wildcard_invalid_target_should_return_none(self):
        sf = SpiderFoot(self.default_options)

        invalid_types = [None, "", bytes(), list(), dict()]
        for invalid_type in invalid_types:
            with self.subTest(invalid_type=invalid_type):
                check_dns_wildcard = sf.checkDnsWildcard(invalid_type)
                self.assertIsInstance(check_dns_wildcard, bool)

    @unittest.skip("Performs live DNS resolution; non-deterministic / can hang in CI. Tracked for a mocked replacement.")
    def test_check_dns_wildcard_should_return_a_boolean(self):
        sf = SpiderFoot(self.default_options)

        check_dns_wildcard = sf.checkDnsWildcard('local')
        self.assertIsInstance(check_dns_wildcard, bool)
