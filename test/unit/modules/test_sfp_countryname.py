import pytest
import unittest

from modules.sfp_countryname import sfp_countryname
from sflib import SpiderFoot
from floodplain import SpiderFootEvent, SpiderFootTarget
from test.unit.module_runner import ModuleRun, response


@pytest.mark.usefixtures
class TestModuleCountryName(unittest.TestCase):

    def test_opts(self):
        module = sfp_countryname()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_countryname()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_countryname()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_countryname()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_phone_number_event_data_containing_countrycode_should_create_country_name_event(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_countryname()
        module.setup(sf, dict())

        target_value = 'spiderfoot.net'
        target_type = 'INTERNET_NAME'
        target = SpiderFootTarget(target_value, target_type)
        module.setTarget(target)

        def new_notifyListeners(self, event):
            expected = 'COUNTRY_NAME'
            if str(event.eventType) != expected:
                raise Exception(f"{event.eventType} != {expected}")

            expected = "United States"
            if str(event.data) != expected:
                raise Exception(f"{event.data} != {expected}")

            raise Exception("OK")

        module.notifyListeners = new_notifyListeners.__get__(module, sfp_countryname)

        event_type = 'ROOT'
        event_data = 'example data'
        event_module = ''
        source_event = ''
        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)

        event_type = 'PHONE_NUMBER'
        event_data = '+12345678901'
        event_module = 'example module'
        source_event = evt
        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)

        with self.assertRaises(Exception) as cm:
            module.handleEvent(evt)

        self.assertEqual("OK", str(cm.exception))

    def test_handleEvent_domain_whois_event_data_containing_countryname_string_should_create_country_name_event(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_countryname()
        module.setup(sf, dict())

        target_value = 'spiderfoot.net'
        target_type = 'INTERNET_NAME'
        target = SpiderFootTarget(target_value, target_type)
        module.setTarget(target)

        def new_notifyListeners(self, event):
            expected = 'COUNTRY_NAME'
            if str(event.eventType) != expected:
                raise Exception(f"{event.eventType} != {expected}")

            expected = "United States"
            if str(event.data) != expected:
                raise Exception(f"{event.data} != {expected}")

            raise Exception("OK")

        module.notifyListeners = new_notifyListeners.__get__(module, sfp_countryname)

        event_type = 'ROOT'
        event_data = 'example data'
        event_module = ''
        source_event = ''
        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)

        event_type = 'DOMAIN_WHOIS'
        event_data = 'example data 123 Fake St, Fakeville, "United States" example data'
        event_module = 'example module'
        source_event = evt
        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)

        with self.assertRaises(Exception) as cm:
            module.handleEvent(evt)

        self.assertEqual("OK", str(cm.exception))

    def test_handleEvent_domain_whois_event_data_not_containing_countryname_string_should_not_create_event(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_countryname()
        module.setup(sf, dict())

        target_value = 'spiderfoot.net'
        target_type = 'INTERNET_NAME'
        target = SpiderFootTarget(target_value, target_type)
        module.setTarget(target)

        def new_notifyListeners(self, event):
            raise Exception(f"Raised event {event.eventType}: {event.data}")

        module.notifyListeners = new_notifyListeners.__get__(module, sfp_countryname)

        event_type = 'ROOT'
        event_data = 'example data'
        event_module = ''
        source_event = ''
        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)

        event_type = 'DOMAIN_WHOIS'
        event_data = 'example data'
        event_module = 'example module'
        source_event = evt
        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)

        result = module.handleEvent(evt)

        self.assertIsNone(result)

    def test_detectCountryFromData_should_read_country_fields(self):
        cases = (
            ('Registrant Country: US', ['United States']),
            ('Registrant City: Paris\r\nRegistrant Country: FR\r\nRegistrant Phone: +33.1', ['France']),
            ('country:        DE\nphone: 1', ['Germany']),
            ('Registrant Country: us', ['United States']),
            ('Registrant Country: US\nAdmin Country: US\nTech Country: CA', ['Canada', 'United States']),
            ('Registrant Country: Germany', ['Germany']),
            ('Registrant Country: REDACTED FOR PRIVACY', []),
            ('Registrant Country: \nUS', []),
            ('Registrant Country: XX', []),
            ('Registrant State: CA', []),
        )
        module = sfp_countryname()
        module.setup(SpiderFoot(self.default_options), dict())
        for data, expected in cases:
            with self.subTest(data=data):
                self.assertEqual(sorted(module.detectCountryFromData(data)), expected)

    def test_generic_tld_option(self):
        for enabled, expected in ((True, ['United States']), (False, [])):
            with self.subTest(enabled=enabled):
                run = ModuleRun('sfp_countryname', self.default_options, response(None), noncountrytld=enabled)
                self.assertEqual(run.send('DOMAIN_NAME', 'example.com').found('COUNTRY_NAME'), expected)

    def test_country_tld_does_not_depend_on_the_generic_tld_option(self):
        run = ModuleRun('sfp_countryname', self.default_options, response(None), noncountrytld=False)
        self.assertEqual(run.send('DOMAIN_NAME', 'example.de').found('COUNTRY_NAME'), ['Germany'])
