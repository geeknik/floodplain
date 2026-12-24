# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_whois
# Purpose:      Floodplain module for looking up the registration data of domain
#               names and netblocks, using RDAP and Whois.
#
# Author:      Steve Micallef <steve@binarypool.com>
#
# Created:     06/04/2015
# Copyright:   (c) Steve Micallef 2012
# Licence:     MIT
# -------------------------------------------------------------------------------

import ipwhois
import netaddr
import whois

from floodplain import SpiderFootEvent, SpiderFootPlugin, rdap

_BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"
_MAX_RESPONSE_SIZE = 1000000


class sfp_whois(SpiderFootPlugin):

    meta = {
        'name': "Whois",
        'summary': "Look up registration data (RDAP or WHOIS) for domain names and owned netblocks.",
        'flags': [],
        'useCases': ["Footprint", "Investigate", "Passive"],
        'categories': ["Public Registries"]
    }

    # Default options
    opts = {
    }

    # Option descriptions
    optdescs = {
    }

    results = None
    rdapServices = None

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        self.rdapServices = None

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    # What events is this module interested in for input
    def watchedEvents(self):
        return ["DOMAIN_NAME", "DOMAIN_NAME_PARENT", "NETBLOCK_OWNER", "NETBLOCKV6_OWNER",
                "CO_HOSTED_SITE_DOMAIN", "AFFILIATE_DOMAIN_NAME", "SIMILARDOMAIN"]

    # What events this module produces
    # This is to support the end user in selecting modules based on events
    # produced.
    def producedEvents(self):
        return ["DOMAIN_WHOIS", "NETBLOCK_WHOIS", "DOMAIN_REGISTRAR",
                "CO_HOSTED_SITE_DOMAIN_WHOIS", "AFFILIATE_DOMAIN_WHOIS",
                "SIMILARDOMAIN_WHOIS"]

    def fetchRdap(self, url):
        """Fetch a JSON document.

        Args:
            url (str): URL

        Returns:
            str: response body, or None if the request failed
        """
        res = self.sf.fetchUrl(url, timeout=15, headers={"Accept": "application/rdap+json, application/json"})
        if not res or res['code'] != "200" or not res['content'] or len(res['content']) > _MAX_RESPONSE_SIZE:
            self.debug(f"No RDAP response from {url} (HTTP {res['code'] if res else None})")
            return None
        return res['content']

    def loadRdapServices(self):
        """Get the RDAP service of each top-level domain, from cache if possible.

        Returns:
            dict: domain suffix to URL; empty if the list is unavailable
        """
        services = rdap.parseBootstrap(self.sf.cacheGet("rdap-bootstrap-dns", 24))
        if services:
            return services

        content = self.fetchRdap(_BOOTSTRAP_URL)
        services = rdap.parseBootstrap(content)
        if services:
            self.sf.cachePut("rdap-bootstrap-dns", content)
        else:
            self.error("Unable to load the list of RDAP services; using WHOIS only")
        return services

    def queryRdap(self, domain):
        """Look up a domain with RDAP at its registry, then at its registrar.

        Args:
            domain (str): domain name

        Returns:
            rdap.RdapRecord: the record, or None if RDAP has no answer
        """
        if self.rdapServices is None:
            self.rdapServices = self.loadRdapServices()

        url = rdap.domainUrl(self.rdapServices, domain)
        record = rdap.parseDomain(self.fetchRdap(url), domain) if url else None
        if not record or not record.registrarUrl:
            return record
        return rdap.merge(record, rdap.parseDomain(self.fetchRdap(record.registrarUrl), domain))

    def queryWhois(self, domain):
        """Look up a domain with WHOIS.

        Args:
            domain (str): domain name

        Returns:
            tuple: text and registrar; either can be None
        """
        self.debug(f"Sending WHOIS query for domain: {domain}")
        try:
            whoisdata = whois.whois(domain)
            data = str(whoisdata.text)
        except Exception as e:
            self.error(f"Unable to perform WHOIS query on {domain}: {e}")
            return None, None

        # This is likely to be an error about being throttled rather than real data
        if len(data) < 250:
            self.error(f"WHOIS data ({len(data)} bytes) is smaller than 250 bytes. Throttling from WHOIS server is probably happening. Ignoring response.")
            return None, None
        return data, whoisdata.get('registrar')

    # Handle events sent to this module
    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        if eventData in self.results:
            return

        self.results[eventData] = True

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if eventName.startswith("DOMAIN_NAME"):
            typ = "DOMAIN_WHOIS"
        elif eventName.startswith("NETBLOCK"):
            typ = "NETBLOCK_WHOIS"
        elif eventName.startswith("AFFILIATE_DOMAIN_NAME"):
            typ = "AFFILIATE_DOMAIN_WHOIS"
        elif eventName.startswith("CO_HOSTED_SITE_DOMAIN"):
            typ = "CO_HOSTED_SITE_DOMAIN_WHOIS"
        elif eventName == "SIMILARDOMAIN":
            typ = "SIMILARDOMAIN_WHOIS"
        else:
            self.error(f"Invalid event type: {eventName}")
            return

        data = None
        registrar = None

        if eventName in ["NETBLOCK_OWNER", "NETBLOCKV6_OWNER"]:
            try:
                netblock = netaddr.IPNetwork(eventData)
            except Exception as e:
                self.error(f"Invalid netblock {eventData}: {e}")
                return

            ip = netblock[0]
            self.debug(f"Sending RDAP query for IP address: {ip}")

            try:
                # TODO: this should use the configured proxy
                r = ipwhois.IPWhois(ip)
                data = str(r.lookup_rdap(depth=1))
            except Exception as e:
                self.error(f"Unable to perform WHOIS query on {ip}: {e}")
        else:
            record = self.queryRdap(eventData)
            if record:
                data, registrar = rdap.toText(record), record.registrar
            else:
                data, registrar = self.queryWhois(eventData)

        if not data:
            self.error(f"No WHOIS record for {eventData}")
            return

        rawevt = SpiderFootEvent(typ, data, self.__name__, event)
        self.notifyListeners(rawevt)

        if registrar and eventName.startswith("DOMAIN_NAME"):
            evt = SpiderFootEvent("DOMAIN_REGISTRAR", registrar, self.__name__, event)
            self.notifyListeners(evt)

# End of sfp_whois class
