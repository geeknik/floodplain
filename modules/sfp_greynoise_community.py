# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_greynoise_community
# Purpose:      Query GreyNoise's Community API
#
# Author:       Brad Chiappetta, GreyNoise
# Updated By:   Brad Chiappetta, GreyNoise
#
# Created:      31-Aug-2022
# Updated:      31-Aug-2022
# Copyright:    (c) Steve Micallef
# Licence:      MIT
# -------------------------------------------------------------------------------

import json
import time
from datetime import datetime

from floodplain import SpiderFootEvent, SpiderFootPlugin


class sfp_greynoise_community(SpiderFootPlugin):

    meta = {
        "name": "GreyNoise Community",
        "summary": "Obtain IP enrichment data from GreyNoise Community API",
        "flags": ["apikey"],
        "useCases": ["Investigate", "Passive"],
        "categories": ["Reputation Systems"],
        "dataSource": {
            "website": "https://greynoise.io/",
            "model": "FREE_AUTH_LIMITED",
            "references": ["https://docs.greynoise.io/reference/get_v3-community-ip", "https://viz.greynoise.io/signup"],
            "apiKeyInstructions": [
                "Visit https://viz.greynoise.io/signup",
                "Sign up for a free account",
                "Navigate to https://viz.greynoise.io/account/",
                "The API key is listed under 'API Key'",
            ],
            "favIcon": "https://viz.greynoise.io/favicon.ico",
            "logo": "https://viz.greynoise.io/_nuxt/img/greynoise-logo.dccd59d.png",
            "description": "At GreyNoise, we collect and analyze untargeted, widespread, "
            "and opportunistic scan and attack activity that reaches every server directly connected to the Internet. "
            "Mass scanners (such as Shodan and Censys), search engines, bots, worms, "
            "and crawlers generate logs and events omnidirectionally on every IP address in the IPv4 space. "
            "GreyNoise gives you the ability to filter this useless noise out.",
        },
    }

    # Default options
    opts = {
        "api_key": "",
        "age_limit_days": 30,
    }

    # Option descriptions
    optdescs = {
        "api_key": "GreyNoise Community API Key.",
        "age_limit_days": "Ignore any records older than this many days. 0 = unlimited.",
    }

    # Be sure to completely clear any class variables in setup()
    # or you run the risk of data persisting between scan runs.

    results = None
    errorState = False

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()

        # Clear / reset any other class member variables here
        # or you risk them persisting between threads.

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    # What events is this module interested in for input
    def watchedEvents(self):
        return ["IP_ADDRESS", "AFFILIATE_IPADDR"]

    # What events this module produces
    def producedEvents(self):
        return [
            "MALICIOUS_IPADDR",
            "MALICIOUS_AFFILIATE_IPADDR",
            "COMPANY_NAME",
            "RAW_RIR_DATA",
        ]

    def queryIP(self, qry):
        self.debug(f"Querying GreyNoise Community API for IP: {qry}")
        response = self.sf.fetchUrl(
            "https://api.greynoise.io/v3/community/" + qry,
            timeout=self.opts["_fetchtimeout"],
            useragent="greynoise-spiderfoot-community-v1.2.0",
            headers={"key": self.opts["api_key"]},
        )

        if response["code"] in ["401", "403", "429"]:
            self.error("Greynoise API key seems to have been rejected or you have exceeded usage limits.")
            self.errorState = True
            return None

        if response["code"] == "404":
            self.debug(f"GreyNoise has not observed {qry}")
            return None

        if response["code"] != "200" or not response["content"]:
            self.error(f"Unexpected reply from GreyNoise for {qry}: HTTP status {response['code']}")
            return None

        try:
            return json.loads(response["content"])
        except Exception as e:
            self.error(f"Error processing JSON response from GreyNoise: {e}")
            return None

    def isFreshEnough(self, last_seen):
        """Check a record against the configured age limit.

        Args:
            last_seen (str): date on which GreyNoise last saw the IP address

        Returns:
            bool: record is recent enough
        """
        if self.opts["age_limit_days"] <= 0:
            return True

        try:
            seen = datetime.strptime(last_seen, "%Y-%m-%d")
        except (TypeError, ValueError):
            return False

        return time.mktime(seen.timetuple()) >= time.time() - 86400 * self.opts["age_limit_days"]

    # Handle events sent to this module
    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        if self.errorState:
            return

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if self.opts["api_key"] == "":
            self.error("You enabled sfp_greynoise_community but did not set an API key!")
            self.errorState = True
            return

        if eventData in self.results:
            self.debug(f"Skipping {eventData}, already checked.")
            return

        self.results[eventData] = True

        if eventName == "IP_ADDRESS":
            evtType = "MALICIOUS_IPADDR"
        if eventName == "AFFILIATE_IPADDR":
            evtType = "MALICIOUS_AFFILIATE_IPADDR"

        ret = self.queryIP(eventData)

        if not ret:
            return

        if "data" not in ret and "noise" not in ret:
            return

        if "noise" in ret:
            if ret.get("noise"):
                if not self.isFreshEnough(ret.get("last_seen")):
                    self.debug("Record found but too old, skipping.")
                    return
                e = SpiderFootEvent("RAW_RIR_DATA", str(ret), self.__name__, event)
                self.notifyListeners(e)

                # Only report meta data about the target, not affiliates
                if ret.get("name", "unknown") != "unknown":
                    e = SpiderFootEvent("COMPANY_NAME", ret.get("name"), self.__name__, event)
                    self.notifyListeners(e)

                if ret.get("classification"):
                    descr = (
                        "GreyNoise - Mass-Scanning IP Detected ["
                        + eventData
                        + "]\n - Classification: "
                        + ret.get("classification")
                    )
                    descr += "\n<SFURL>https://viz.greynoise.io/ip/" + eventData + "</SFURL>"
                    e = SpiderFootEvent(evtType, descr, self.__name__, event)
                    self.notifyListeners(e)

# End of sfp_greynoise_community class
