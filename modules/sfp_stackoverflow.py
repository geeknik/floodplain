# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_stackoverflow
# Purpose:      Search StackOverflow for any mentions of a target domain name
#
# Author:      Jess Williams <jesscia_williams0@protonmail.com>
#
# Created:     2021-12-12
# Copyright:   (c) Steve Micallef
# Licence:     MIT
# -------------------------------------------------------------------------------

import html
import ipaddress
import json
import re
import time
import urllib.parse

from floodplain import SpiderFootEvent, SpiderFootHelpers, SpiderFootPlugin


class sfp_stackoverflow(SpiderFootPlugin):

    meta = {
        'name': "StackOverflow",
        'summary': "Search StackOverflow for any mentions of a target domain. Returns potentially related information.",
        'flags': ["errorprone", "apikey"],
        'useCases': ["Passive"],
        'categories': ["Content Analysis"],
        'dataSource': {
            'website': "https://www.stackexchange.com",
            'model': "FREE_NOAUTH_LIMITED",
            'references': [
                "https://api.stackexchange.com/docs"
            ],
            'apiKeyInstructions': [
                "Visit https://stackapps.com/apps/oauth/register",
                "Fill out the details in the form with as much details as you're comfortable with.",
                "The OAuth Domain can either be a valid domain you own or control, or stackexchange.com."
                "Select 'Register Your Application'."
                "Under the Title 'Key' is your API key, use this for an increased request quota."
            ],
            'favIcon': "https://cdn.sstatic.net/Sites/stackoverflow/Img/favicon.ico?v=ec617d715196",
            'logo': "https://cdn.sstatic.net/Sites/stackoverflow/Img/apple-touch-icon.png",
            'description': "StackOverflow is a knowledge sharing public platform for IT professionals"
            "and students where users can post questions and get answers from other users."
        }
    }

    # Default Options
    opts = {
        'api_key': '',
    }

    # Option descriptions
    optdescs = {
        "api_key": "StackApps has an optional API key. Using an API key will increase the amount of requests allowed."
    }

    # Results Tracking
    results = None

    # Tracking the error state of the module
    errorState = False

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        self.errorState = False

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    # What events is this module interested in for input
    def watchedEvents(self):
        return ["DOMAIN_NAME"]

    # What events this module produces
    def producedEvents(self):
        return [
            "RAW_RIR_DATA",
            "EMAILADDR",
            "AFFILIATE_EMAILADDR",
            "USERNAME",
            "AFFILIATE_IPADDR",
            "AFFILIATE_IPV6_ADDRESS"
        ]

    def query(self, path, **params):
        """Query the Stack Exchange API for data of Stack Overflow.

        Args:
            path (str): API method
            **params: query parameters

        Returns:
            list: items found
        """
        params['site'] = 'stackoverflow'
        if self.opts['api_key']:
            params['key'] = self.opts['api_key']

        res = self.sf.fetchUrl(
            f"https://api.stackexchange.com/2.3/{path}?{urllib.parse.urlencode(params)}",
            timeout=self.opts['_fetchtimeout'],
            useragent=self.opts.get('_useragent', "Floodplain")
        )
        time.sleep(1)

        if res['content'] is None:
            self.info(f"No StackOverflow info found for {path}")
            return []

        try:
            data = json.loads(res['content'])
        except Exception as e:
            self.error(f"Error processing JSON response from StackOverflow: {e}")
            return []

        # Exceeding the request quota is also reported with HTTP status 400
        if data.get('error_id'):
            self.error(f"StackOverflow returned an error: {data.get('error_message')}. An API key allows more requests.")
            self.errorState = True
            return []

        return data.get('items') or []

    def extractUsernames(self, questionIds):
        """Look up the names of the people who asked questions.

        Args:
            questionIds (list): question IDs, at most 100

        Returns:
            set: display names
        """
        names = set()
        for item in self.query(f"questions/{';'.join(questionIds)}", pagesize=100):
            # There is no name if the account was deleted
            name = (item.get('owner') or {}).get('display_name')
            if name:
                names.add(html.unescape(name))
        return names

    def extractIPs(self, text):
        """Find public IP addresses in text.

        Args:
            text (str): text

        Returns:
            set: IPv4Address and IPv6Address objects
        """
        ips = set()
        for match in re.findall(r'(?<![\w:.])[0-9A-Fa-f:.]{2,45}(?![\w:])', text):
            try:
                ip = ipaddress.ip_address(match.rstrip('.'))
            except ValueError:
                continue
            # Source code contains names that look like IPv6 addresses, such as "Cafe::add"
            if ip.is_global and not ip.is_reserved and not ip.is_multicast:
                ips.add(ip)
        return ips

    def handleEvent(self, event):
        eventData = event.data

        if self.errorState:
            return

        if eventData in self.results:
            self.debug(f"Skipping {eventData}, already checked.")
            return

        self.results[eventData] = True

        emails = set()
        ips = set()
        questionIds = {}

        for item in self.query('search/excerpts', order='desc', q=eventData):
            if self.checkForStop():
                return

            questionId = str(item.get('question_id'))
            questionIds[questionId] = True

            evt = SpiderFootEvent(
                'RAW_RIR_DATA',
                f"<SFURL>https://stackoverflow.com/questions/{questionId}</SFURL>\n{item}",
                self.__name__,
                event
            )
            self.notifyListeners(evt)

            text = html.unescape(f"{item.get('body')}\n{item.get('excerpt')}")
            emails.update(email.lower() for email in SpiderFootHelpers.extractEmailsFromText(text))
            ips.update(self.extractIPs(text))

        if not questionIds or self.checkForStop():
            return

        for email in emails:
            evt_type = 'EMAILADDR' if self.getTarget().matches(email.split('@')[1], includeChildren=True, includeParents=True) else 'AFFILIATE_EMAILADDR'
            evt = SpiderFootEvent(evt_type, email, self.__name__, event)
            self.notifyListeners(evt)

        for ip in ips:
            evt_type = 'AFFILIATE_IPADDR' if ip.version == 4 else 'AFFILIATE_IPV6_ADDRESS'
            evt = SpiderFootEvent(evt_type, str(ip), self.__name__, event)
            self.notifyListeners(evt)

        for name in self.extractUsernames(list(questionIds)[:100]):
            if " " in name:
                evt = SpiderFootEvent('RAW_RIR_DATA', f'Possible full name: {name}', self.__name__, event)
            else:
                evt = SpiderFootEvent('USERNAME', name, self.__name__, event)
            self.notifyListeners(evt)

# End of sfp_stackoverflow class
