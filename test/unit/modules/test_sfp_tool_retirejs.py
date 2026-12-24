import os
import tempfile
import unittest
from subprocess import TimeoutExpired
from unittest.mock import MagicMock, patch

import pytest

from modules.sfp_tool_retirejs import sfp_tool_retirejs
from sflib import SpiderFoot
from floodplain import SpiderFootEvent, SpiderFootTarget


@pytest.mark.usefixtures
class TestModuleToolRetirejs(unittest.TestCase):

    def test_opts(self):
        module = sfp_tool_retirejs()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_tool_retirejs()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_tool_retirejs()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_tool_retirejs()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_no_tool_path_configured_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_tool_retirejs()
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

    def scan(self, script='', content=b'var library;', mode=0o700, process=None):
        """Scan one script with a fake retire.js.

        Args:
            script (str): shell commands of the fake tool
            content (bytes): content of the downloaded script, or None if the download fails
            mode (int): permissions of the fake tool
            process (MagicMock): process to use instead of running the fake tool
        """
        tools = tempfile.TemporaryDirectory()
        self.addCleanup(tools.cleanup)
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.temp = temp.name
        exe = os.path.join(tools.name, 'retire')
        with open(exe, 'w') as f:
            f.write(f"#!/bin/sh\n{script}\n")
        os.chmod(exe, mode)

        sf = SpiderFoot(self.default_options)
        module = sfp_tool_retirejs()
        module.opts = dict(module.opts, _fetchtimeout=5, _useragent='test')
        module.__name__ = 'sfp_tool_retirejs'
        module.setup(sf, {'retirejs_path': exe})
        module.setTarget(SpiderFootTarget('example.com', 'INTERNET_NAME'))
        self.events = []
        root = SpiderFootEvent('ROOT', 'example.com', '', '')
        event = SpiderFootEvent('LINKED_URL_INTERNAL', 'https://example.com/lib.js', 'test', root)
        with patch.object(tempfile, 'tempdir', self.temp), \
                patch.object(sf, 'fetchUrl', return_value={'content': content}), \
                patch('modules.sfp_tool_retirejs.sys.stdin') as stdin, \
                patch.object(module, 'notifyListeners', side_effect=self.events.append):
            stdin.encoding = 'utf-8'
            if process:
                with patch('modules.sfp_tool_retirejs.Popen', return_value=process):
                    module.handleEvent(event)
            else:
                module.handleEvent(event)

    def test_script_is_scanned_and_no_folder_is_left(self):
        # The fake tool reports the content of the script as the summary.
        self.scan("""printf '{"data": [{"results": [{"vulnerabilities": [{"identifiers": {"summary": "%s"},'\\
' "severity": "low", "info": ["https://example.com/info"]}]}]}]}' "$(cat lib.js)"
exit 13""")
        self.assertEqual([e.eventType for e in self.events], ['VULNERABILITY_GENERAL'])
        self.assertTrue(self.events[0].data.startswith('var library;\n'))
        self.assertEqual(os.listdir(self.temp), [])

    def test_no_folder_is_left_when_the_download_fails(self):
        self.scan(content=None)
        self.assertEqual((self.events, os.listdir(self.temp)), ([], []))

    def test_no_folder_is_left_when_the_tool_does_not_start(self):
        with self.assertRaises(PermissionError):
            self.scan(mode=0o600)
        self.assertEqual(os.listdir(self.temp), [])

    def test_no_folder_is_left_when_the_tool_fails(self):
        self.scan('exit 1')
        self.assertEqual((self.events, os.listdir(self.temp)), ([], []))

    def test_no_folder_is_left_when_the_tool_times_out(self):
        process = MagicMock()
        process.communicate.side_effect = [TimeoutExpired('retire', 60), (b'', b'')]
        self.scan(process=process)
        process.kill.assert_called_once_with()
        self.assertEqual((self.events, os.listdir(self.temp)), ([], []))

    def test_no_folder_is_left_when_the_output_is_not_json(self):
        self.scan('echo invalid')
        self.assertEqual((self.events, os.listdir(self.temp)), ([], []))
