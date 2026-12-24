"""External tools must use the proxy for everything, or not run."""
import importlib
import re
import unittest
from contextlib import suppress
from pathlib import Path
from unittest.mock import patch

import pytest

from floodplain import SpiderFootEvent, SpiderFootTarget
from sflib import SpiderFoot

MODULES = Path(__file__).parents[3] / 'modules'
HTTP = 'http://127.0.0.1:8080'
HTTP_LOGIN = 'http://user:S3CRET@127.0.0.1:8080'
SOCKS4 = 'socks4://127.0.0.1:1080'
SOCKS5 = 'socks5h://127.0.0.1:1080'

# Module to its path options and the proxies it may run with, as measured by
# recording every connection of each tool. Do not add one without doing that.
TOOLS = {
    'sfp_tool_cmseek': (['cmseekpath'], {HTTP, HTTP_LOGIN}),
    'sfp_tool_dnstwist': (['dnstwistpath'], set()),
    'sfp_tool_nbtscan': (['nbtscan_path'], set()),
    'sfp_tool_nmap': (['nmappath'], set()),
    'sfp_tool_nuclei': (['nuclei_path', 'template_path'], set()),
    'sfp_tool_onesixtyone': (['onesixtyone_path'], set()),
    'sfp_tool_retirejs': (['retirejs_path'], {HTTP, HTTP_LOGIN}),
    'sfp_tool_snallygaster': (['snallygaster_path'], set()),
    'sfp_tool_testsslsh': (['testsslsh_path'], {HTTP}),
    'sfp_tool_trufflehog': (['trufflehog_path'], {HTTP, HTTP_LOGIN, SOCKS4, SOCKS5}),
    'sfp_tool_wafw00f': (['wafw00f_path'], {HTTP, HTTP_LOGIN, SOCKS4, SOCKS5}),
    'sfp_tool_whatweb': (['whatweb_path'], set()),
}
EVENTS = {
    'sfp_tool_dnstwist': ('DOMAIN_NAME', 'example.com'),
    'sfp_tool_nbtscan': ('IP_ADDRESS', '192.0.2.1'),
    'sfp_tool_nmap': ('IP_ADDRESS', '192.0.2.1'),
    'sfp_tool_onesixtyone': ('IP_ADDRESS', '192.0.2.1'),
    'sfp_tool_retirejs': ('LINKED_URL_INTERNAL', 'https://example.com/lib.js'),
    'sfp_tool_trufflehog': ('SOCIAL_MEDIA', 'Github: <SFURL>https://github.com/example/example</SFURL>'),
}


@pytest.mark.usefixtures
class TestProxiedTools(unittest.TestCase):

    def _run(self, name, proxy):
        """Send a module one event and return how it started its tool.

        Args:
            name (str): module name
            proxy (str): proxy URL or None

        Returns:
            tuple: module, and the call that started the tool or None
        """
        sf = SpiderFoot(self.default_options)
        sf.socksProxy = proxy
        module = getattr(importlib.import_module(f'modules.{name}'), name)()
        module.opts = dict(module.opts)  # setup() would change the class's
        # Any existing file will do, because nothing is really started.
        suffix = {'sfp_tool_nmap': 'nmap', 'sfp_tool_cmseek': 'cmseek.py', 'sfp_tool_dnstwist': 'dnstwist.py'}
        path = f'/tools/{suffix.get(name, "tool")}'
        module.setup(sf, dict.fromkeys(TOOLS[name][0], path) | {
            '_fetchtimeout': 5, '_useragent': '', '_internettlds': ['com'], 'skipwildcards': False})
        module.setTarget(SpiderFootTarget('example.com', 'INTERNET_NAME'))
        module.errors = []
        module.error = module.errors.append
        root = SpiderFootEvent('ROOT', 'example.com', '', '')
        event = SpiderFootEvent(*EVENTS.get(name, ('INTERNET_NAME', 'example.com')), 'sfp_other', root)
        with patch(f'modules.{name}.Popen', side_effect=OSError('not started')) as popen, \
                patch('os.path.isfile', return_value=True), patch('pathlib.Path.is_file', return_value=True), \
                patch.object(sf, 'fetchUrl', return_value={'content': b'lib'}):
            with suppress(OSError):
                module.handleEvent(event)
        return module, popen.call_args

    def test_every_tool_should_be_listed(self):
        self.assertEqual({path.stem for path in MODULES.glob('sfp_tool_*.py')}, set(TOOLS))

    def test_no_other_module_should_start_a_program(self):
        pattern = re.compile(r'\b(?:Popen|subprocess|os\.system|os\.popen|pty)\b')
        found = {path.stem for path in MODULES.glob('*.py') if pattern.search(path.read_text(encoding='utf-8'))}
        # sfp_filemeta only starts our own parser, which has no network code.
        self.assertEqual(found - set(TOOLS), {'sfp_filemeta'})

    def test_tools_should_run_normally_without_a_proxy(self):
        for name in TOOLS:
            with self.subTest(name):
                _, started = self._run(name, None)
                self.assertIsNotNone(started)
                self.assertIsNone(started.kwargs['env'])
                self.assertNotIn('--proxy', started.args[0])

    def test_tools_should_use_the_proxy_or_not_run(self):
        for name, (_, supported) in TOOLS.items():
            for proxy in (HTTP, HTTP_LOGIN, SOCKS4, SOCKS5):
                with self.subTest(name=name, proxy=proxy):
                    module, started = self._run(name, proxy)
                    self.assertNotIn('S3CRET', str(module.errors))
                    if proxy in supported:
                        self.assertIn('127.0.0.1', started.kwargs['env']['https_proxy'])
                        # Other users of the computer can read a command line.
                        self.assertNotIn('S3CRET', str(started.args[0]))
                    else:
                        self.assertIsNone(started)
                        self.assertTrue(module.errorState)
                        self.assertIn('was not run', module.errors[0])

    def test_testssl_should_leave_lookups_to_the_proxy(self):
        _, started = self._run('sfp_tool_testsslsh', HTTP)
        self.assertIn('--proxy auto --ip proxy --nodns none', ' '.join(started.args[0]))

    def test_trufflehog_should_ignore_git_settings_that_bypass_the_proxy(self):
        _, started = self._run('sfp_tool_trufflehog', SOCKS5)
        self.assertEqual(started.kwargs['env']['GIT_CONFIG_GLOBAL'], '/dev/null')
        self.assertEqual(started.kwargs['env']['GIT_CONFIG_NOSYSTEM'], '1')

    def test_retirejs_should_not_pass_a_removed_option(self):
        _, started = self._run('sfp_tool_retirejs', None)
        self.assertNotIn('-j', started.args[0])
