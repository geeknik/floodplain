import os
import tempfile
import unittest
from unittest.mock import patch

import pytest

from modules.sfp_tool_onesixtyone import sfp_tool_onesixtyone
from sflib import SpiderFoot
from floodplain import SpiderFootEvent, SpiderFootTarget


@pytest.mark.usefixtures
class TestModuleToolOnesixtyone(unittest.TestCase):

    def test_opts(self):
        module = sfp_tool_onesixtyone()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_tool_onesixtyone()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_tool_onesixtyone()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_tool_onesixtyone()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_no_tool_path_configured_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_tool_onesixtyone()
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

    def scan(self, script, eventType='IP_ADDRESS', eventData='192.0.2.1'):
        """Scan with a fake tool.

        Args:
            script (str): shell commands of the fake tool; $2 is the communities file, $3 the target
            eventType (str): event type
            eventData (str): event data

        Returns:
            tuple: module, the events it sent, and the temporary files left after setup and after the scan
        """
        with tempfile.TemporaryDirectory() as tools, tempfile.TemporaryDirectory() as temp:
            exe = os.path.join(tools, 'onesixtyone')
            with open(exe, 'w') as f:
                f.write(f"#!/bin/sh\n{script}\n")
            os.chmod(exe, 0o700)

            module = sfp_tool_onesixtyone()
            module.opts = dict(module.opts)
            module.__name__ = 'sfp_tool_onesixtyone'
            events = []
            with patch.object(tempfile, 'tempdir', temp), \
                    patch('modules.sfp_tool_onesixtyone.sys.stdin') as stdin, \
                    patch.object(module, 'notifyListeners', side_effect=events.append):
                stdin.encoding = 'utf-8'
                module.setup(SpiderFoot(self.default_options), {'onesixtyone_path': exe, 'communities': 'public, private'})
                afterSetup = os.listdir(temp)
                module.setTarget(SpiderFootTarget('192.0.2.1', 'IP_ADDRESS'))
                root = SpiderFootEvent('ROOT', 'root', '', '')
                module.handleEvent(SpiderFootEvent(eventType, eventData, 'test', root))
                return module, events, afterSetup, os.listdir(temp)

    def test_communities_are_passed_to_tool_and_no_file_is_left(self):
        module, events, afterSetup, afterScan = self.scan('echo "$3 [$(paste -sd, "$2")]"')
        self.assertEqual([e.data for e in events], ['192.0.2.1:161', '192.0.2.1 [public,private]'])
        self.assertFalse(module.errorState)
        self.assertEqual((afterSetup, afterScan), ([], []))

    def test_communities_are_passed_for_every_address_of_a_netblock(self):
        _, events, _, afterScan = self.scan('echo "$3 [$(paste -sd, "$2")]"', 'NETBLOCK_OWNER', '192.0.2.0/30')
        self.assertEqual(
            [e.data for e in events if e.eventType == 'UDP_PORT_OPEN_INFO'],
            ['192.0.2.1 [public,private]', '192.0.2.2 [public,private]'])
        self.assertEqual(afterScan, [])

    def test_no_file_is_left_when_the_tool_fails(self):
        _, events, afterSetup, afterScan = self.scan('exit 1')
        self.assertEqual(events, [])
        self.assertEqual((afterSetup, afterScan), ([], []))

    def test_unwritable_communities_file_should_set_errorState(self):
        with patch('modules.sfp_tool_onesixtyone.tempfile.NamedTemporaryFile', side_effect=OSError('disk full')):
            module, events, _, _ = self.scan('echo "$3"')
        self.assertTrue(module.errorState)
        self.assertEqual(events, [])
