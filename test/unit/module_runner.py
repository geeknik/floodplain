"""Run one module against canned HTTP responses, without network access."""
import importlib
import time
from unittest.mock import patch

from floodplain import SpiderFootEvent, SpiderFootTarget
from sflib import SpiderFoot

MAX_REQUESTS = 2000  # sfp_s3bucket sends about 1,000 for one domain
TLDS = ['// ===BEGIN ICANN DOMAINS===', 'com', 'net', 'org', 'de', '// ===END ICANN DOMAINS===']

sleep = time.sleep


class EndlessRequests(BaseException):
    """The module keeps sending requests. Not an Exception, so that modules cannot catch it."""


def response(content, code='200'):
    """Build what SpiderFoot.fetchUrl() returns.

    Args:
        content (str): response body
        code (str): HTTP status code

    Returns:
        dict: response
    """
    return {'code': code, 'content': content, 'headers': {}, 'realurl': 'https://www.example.com/', 'status': 'OK'}


class ModuleRun:
    """A module, the events it reported and the URLs it requested."""

    def __init__(self, name, options, responses, target='example.com', target_type='INTERNET_NAME', **opts):
        """Set up a module.

        Args:
            name (str): module name
            options (dict): global options
            responses (object): a response for every request, or a function that maps a URL to one
            target (str): scan target
            target_type (str): type of the scan target
            **opts: module options
        """
        self.events = []
        self.urls = []
        self.cache = {}
        self.names = {}  # host name to IP addresses, for DNS lookups
        self.responses = responses if callable(responses) else lambda url: responses

        self.sf = SpiderFoot(options | {'_internettlds': TLDS})
        self.sf.fetchUrl = self._fetch
        self.sf.cacheGet = lambda label, hours: self.cache.get(label)
        self.sf.cachePut = self.cache.__setitem__
        self.sf.resolveHost = lambda host: self.names.get(host, [])
        self.sf.resolveHost6 = lambda host: []
        self.sf.resolveIP = lambda address: [host for host, found in self.names.items() if address in found]
        self.sf.validateIP = lambda host, address: address in self.names.get(host, [])

        self.module = getattr(importlib.import_module(f'modules.{name}'), name)()
        self.module.__name__ = name
        self.module.opts = dict(self.module.opts)
        self.module.setup(self.sf, self.sf.opts | opts)
        self.module.setTarget(SpiderFootTarget(target, target_type))
        self.module.notifyListeners = self.events.append

    def _fetch(self, url, *args, **kwargs):
        self.urls.append(url)
        if len(self.urls) > MAX_REQUESTS:
            raise EndlessRequests(url)
        return dict(self.responses(url))

    def send(self, event_type, data):
        """Send an event to the module.

        Args:
            event_type (str): event type
            data (str): event data

        Returns:
            ModuleRun: this object
        """
        root = SpiderFootEvent('ROOT', self.module.getTarget().targetValue, '', '')
        event = SpiderFootEvent(event_type, data, 'test', root)
        event.actualSource = 'https://www.example.com/'  # set by sfp_spider
        with patch('time.sleep', lambda seconds: sleep(0)):
            self.module.handleEvent(event)
        return self

    def found(self, event_type=None):
        """List what the module reported.

        Args:
            event_type (str): only events of this type, whose data is then listed

        Returns:
            list: event data, or (type, data) tuples
        """
        if event_type:
            return [event.data for event in self.events if event.eventType == event_type]
        return [(event.eventType, event.data) for event in self.events]
