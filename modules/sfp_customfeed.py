# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_customfeed
# Purpose:      Checks if an ASN, IP, hostname or domain is listed as malicious
#               in a user-supplied data feed.
#
# Author:       steve@binarypool.com
#
# Created:     11/11/2018
# Copyright:   (c) Steve Micallef, 2018
# Licence:     MIT
# -------------------------------------------------------------------------------

import ipaddress
import re

from floodplain import SpiderFootEvent, SpiderFootPlugin


class sfp_customfeed(SpiderFootPlugin):

    meta = {
        'name': "Custom Threat Feed",
        'summary': "Check if a host/domain, netblock, ASN or IP is malicious according to your custom feed.",
        'flags': [],
        'useCases': ["Investigate", "Passive"],
        'categories': ["Reputation Systems"]
    }

    # Default options
    opts = {
        'checkaffiliates': True,
        'checkcohosts': True,
        'checknetblocks': True,
        'checksubnets': True,
        'url': "",
        'cacheperiod': 0
    }

    # Option descriptions
    optdescs = {
        'url': "The URL where the feed can be found. Exact matching is performed so the format must be a single line per host, ASN, domain, IP or netblock.",
        'checkaffiliates': "Apply checks to affiliates?",
        'checkcohosts': "Apply checks to sites found to be co-hosted on the target's IP?",
        'checknetblocks': "Report if any malicious IPs are found within owned netblocks?",
        'checksubnets': "Check if any malicious IPs are found within the same subnet of the target?",
        'cacheperiod': "Maximum age of data in hours before re-downloading. 0 to always download."
    }

    # Be sure to completely clear any class variables in setup()
    # or you run the risk of data persisting between scan runs.

    results = None
    feed = None
    errorState = False

    # Reported event type for each watched event type
    EVENTS = {
        'INTERNET_NAME': 'MALICIOUS_INTERNET_NAME',
        'AFFILIATE_INTERNET_NAME': 'MALICIOUS_AFFILIATE_INTERNET_NAME',
        'CO_HOSTED_SITE': 'MALICIOUS_COHOST',
        'IP_ADDRESS': 'MALICIOUS_IPADDR',
        'IPV6_ADDRESS': 'MALICIOUS_IPADDR',
        'AFFILIATE_IPADDR': 'MALICIOUS_AFFILIATE_IPADDR',
        'AFFILIATE_IPV6_ADDRESS': 'MALICIOUS_AFFILIATE_IPADDR',
        'NETBLOCK_OWNER': 'MALICIOUS_NETBLOCK',
        'NETBLOCKV6_OWNER': 'MALICIOUS_NETBLOCK',
        'NETBLOCK_MEMBER': 'MALICIOUS_SUBNET',
        'NETBLOCKV6_MEMBER': 'MALICIOUS_SUBNET',
        'BGP_AS_OWNER': 'MALICIOUS_ASN',
        'BGP_AS_MEMBER': 'MALICIOUS_ASN',
    }

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        self.feed = None
        self.errorState = False

        # Clear / reset any other class member variables here
        # or you risk them persisting between threads.

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    # What events is this module interested in for input
    def watchedEvents(self):
        return list(self.EVENTS)

    # What events this module produces
    # This is to support the end user in selecting modules based on events
    # produced.
    def producedEvents(self):
        return sorted(set(self.EVENTS.values()))

    def retrieveFeed(self):
        """Get the feed from the cache or download it.

        Returns:
            str: feed, or None if it could not be downloaded
        """
        url = self.opts['url']
        hours = int(self.opts['cacheperiod'])
        label = f"customfeed_{url}"

        # cacheGet() takes 0 hours to mean that cached data never expires
        content = self.sf.cacheGet(label, hours) if hours > 0 else None
        if content is not None:
            return content

        res = self.sf.fetchUrl(url, timeout=self.opts['_fetchtimeout'], useragent=self.opts['_useragent'])

        if res['code'] != "200" or not res['content']:
            self.error(f"Unable to fetch {url}")
            return None

        if hours > 0:
            self.sf.cachePut(label, res['content'])

        return res['content']

    def parseFeed(self, content):
        """Parse a feed with one host, domain, IP address, netblock or ASN per line.

        Args:
            content (str): feed

        Returns:
            tuple: set of host names and ASNs, and the listed networks as
                   {(IP version, prefix length): set of network addresses}
        """
        names = set()
        networks = {}

        for line in content.splitlines():
            entry = line.strip().lower()
            if not entry or entry.startswith('#'):
                continue
            try:
                network = ipaddress.ip_network(entry, strict=False)
            except ValueError:
                names.add(entry)
            else:
                networks.setdefault((network.version, network.prefixlen), set()).add(int(network.network_address))

        return names, networks

    def listed(self, eventName, eventData):
        """Check whether the feed lists something.

        Args:
            eventName (str): event type
            eventData (str): host name, IP address, netblock or ASN

        Returns:
            bool: listed
        """
        names, networks = self.feed

        if eventName.startswith('BGP_AS_'):
            asn = re.sub(r'^as', '', eventData.strip().lower())
            return asn in names or f"as{asn}" in names

        if eventName in ('INTERNET_NAME', 'AFFILIATE_INTERNET_NAME', 'CO_HOSTED_SITE'):
            host = eventData.lower()
            return host in names or self.sf.hostDomain(host, self.opts['_internettlds']) in names

        try:
            network = ipaddress.ip_network(eventData, strict=False)
        except ValueError:
            self.debug(f"Invalid IP address or netblock: {eventData}")
            return False

        first, last = int(network.network_address), int(network.broadcast_address)
        for (version, prefixlen), addresses in networks.items():
            if version != network.version:
                continue
            # A listed network that contains this one
            shift = network.max_prefixlen - prefixlen
            if first >> shift << shift in addresses and prefixlen <= network.prefixlen:
                return True
            # A listed address or network within this one
            if prefixlen > network.prefixlen and any(first <= address <= last for address in addresses):
                return True

        return False

    # Handle events sent to this module
    def handleEvent(self, event):
        eventName = event.eventType
        eventData = event.data

        self.debug(f"Received event, {eventName}, from {event.module}")

        if self.errorState:
            return

        if self.opts['url'] == "":
            self.error("You enabled sfp_customfeed but defined no custom feed URL!")
            self.errorState = True
            return

        if eventName not in self.EVENTS:
            return

        if eventData in self.results:
            self.debug(f"Skipping {eventData}, already checked.")
            return

        self.results[eventData] = True

        if eventName == 'CO_HOSTED_SITE' and not self.opts['checkcohosts']:
            return
        if eventName.startswith('AFFILIATE_') and not self.opts['checkaffiliates']:
            return
        if eventName in ('NETBLOCK_OWNER', 'NETBLOCKV6_OWNER') and not self.opts['checknetblocks']:
            return
        if eventName in ('NETBLOCK_MEMBER', 'NETBLOCKV6_MEMBER') and not self.opts['checksubnets']:
            return

        if self.feed is None:
            content = self.retrieveFeed()
            if content is None:
                self.errorState = True
                return
            self.feed = self.parseFeed(content)

        if self.listed(eventName, eventData):
            text = f"Custom Threat Data [{eventData}]\n<SFURL>{self.opts['url']}</SFURL>"
            evt = SpiderFootEvent(self.EVENTS[eventName], text, self.__name__, event)
            self.notifyListeners(evt)

# End of sfp_customfeed class
