# test_failed_responses.py
"""No module may crash, or send requests forever, when a service answers with an error or no data.

A module that raises an exception is disabled for the rest of the scan.
"""
import glob
import os
from unittest.mock import patch

import pytest

from floodplain import SpiderFootHelpers
from test.unit.module_runner import ModuleRun, response

MODULES = sorted(
    name for path in glob.glob(os.path.join(os.path.dirname(__file__), '../../../modules/sfp_*.py'))
    if '_tool_' not in (name := os.path.basename(path)[:-3])
    and name not in ('sfp_template', 'sfp__stor_db', 'sfp__stor_stdout')
)

RESPONSES = {
    'no reply': response(None, None),
    'not found': response('Not found', '404'),
    'not found, empty': response(None, '404'),
    'forbidden': response('Forbidden', '403'),
    'rate limit': response('Too many requests', '429'),
    'server error': response(None, '500'),
    'empty': response(''),
    'web page': response('<html><body>\nDown for maintenance\n</body></html>'),
    'empty object': response('{}'),
}

DATA = {
    'IP_ADDRESS': '192.0.2.1', 'IPV6_ADDRESS': '2001:db8::1',
    'AFFILIATE_IPADDR': '192.0.2.1', 'AFFILIATE_IPV6_ADDRESS': '2001:db8::1',
    'NETBLOCK_OWNER': '192.0.2.0/30', 'NETBLOCKV6_OWNER': '2001:db8::/126',
    'NETBLOCK_MEMBER': '192.0.2.0/30', 'NETBLOCKV6_MEMBER': '2001:db8::/126',
    'EMAILADDR': 'bob@example.com', 'EMAILADDR_GENERIC': 'info@example.com', 'AFFILIATE_EMAILADDR': 'bob@example.org',
    'PHONE_NUMBER': '+12025550123', 'BGP_AS_OWNER': '3333', 'BGP_AS_MEMBER': '3333',
    'BITCOIN_ADDRESS': '1BoatSLRHtKNngkdXEeobR76b53LETtpyT', 'ETHEREUM_ADDRESS': '0x' + 'a' * 40,
    'HASH': 'd41d8cd98f00b204e9800998ecf8427e', 'TCP_PORT_OPEN': '192.0.2.1:443', 'DOMAIN_NAME': 'example.com',
    'LINKED_URL_INTERNAL': 'http://www.example.com/a?b=c', 'LINKED_URL_EXTERNAL': 'http://example.org/',
    'WEBSERVER_HTTPHEADERS': '{"server": "x"}', 'PHYSICAL_COORDINATES': '1.0,2.0',
    'SOCIAL_MEDIA': 'Twitter: <SFURL>https://twitter.com/bob</SFURL>',
}


def sample(event_type):
    """Choose data for an event.

    Args:
        event_type (str): event type

    Returns:
        str: event data
    """
    if event_type in DATA:
        return DATA[event_type]
    if any(word in event_type for word in ('NAME', 'SITE', 'DOMAIN')) and event_type not in ('USERNAME', 'HUMAN_NAME', 'COMPANY_NAME'):
        return 'www.example.com'
    return 'some data'


class TestFailedResponses:

    @pytest.mark.parametrize('name', MODULES)
    def test_module_survives(self, name):
        def offline(*args, **kwargs):
            raise OSError('no network')

        options = self.default_options | {'_genericusers': 'info,admin'}
        failures = []
        with patch('socket.socket.connect', offline), patch('socket.getaddrinfo', offline), \
                patch('dns.resolver.Resolver.resolve', offline), patch('subprocess.Popen', offline), \
                patch.object(SpiderFootHelpers, 'dictionaryWordsFromWordlists', return_value={'example'}), \
                patch.object(SpiderFootHelpers, 'humanNamesFromWordlists', return_value={'bob'}):
            for description, reply in RESPONSES.items():
                run = ModuleRun(name, options, reply)
                watched = [event_type for event_type in run.module.watchedEvents() if event_type != '*'] or ['DOMAIN_NAME']
                for event_type in watched:
                    run = ModuleRun(name, options, reply)
                    for option, value in run.module.opts.items():
                        if value is False and not option.startswith('_'):
                            run.module.opts[option] = True
                        elif value == '' and not option.startswith('_'):
                            run.module.opts[option] = 'abcd1234'
                    run.names = {'www.example.com': ['192.0.2.1']}
                    try:
                        run.send(event_type, sample(event_type))
                    except BaseException as e:  # noqa: B036 - EndlessRequests is not an Exception
                        if isinstance(e, KeyboardInterrupt):
                            raise
                        failures.append(f"{description}, {event_type}: {type(e).__name__}: {e}")
        assert not failures, '\n'.join(failures[:10])
