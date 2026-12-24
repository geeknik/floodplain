#  -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sflib
# Purpose:      Common functions used by Floodplain modules.
#
# Author:      Steve Micallef <steve@binarypool.com>
#
# Created:     26/03/2012
# Copyright:   (c) Steve Micallef 2012
# Licence:     MIT
# -------------------------------------------------------------------------------

import hashlib
import inspect
import io
import ipaddress
import json
import logging
import os
import random
import re
import socket
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from copy import deepcopy
from datetime import datetime

import cryptography
import dns.query
import dns.resolver
import netaddr
import OpenSSL
import requests
import socks
import urllib3
from publicsuffixlist import PublicSuffixList
from floodplain import SpiderFootHelpers, cve, proxydns

# For hiding the SSL warnings coming from the requests lib
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)  # noqa: DUO131


class SpiderFoot:
    """Floodplain

    Attributes:
        dbh (SpiderFootDb): database handle
        scanId (str): scan ID this instance of Floodplain is being used in
        socksProxy (str): SOCKS proxy
        opts (dict): configuration options
    """
    _dbh = None
    _scanId = None
    _socksProxy = None
    opts = dict()

    def __init__(self, options: dict) -> None:
        """Initialize Floodplain object.

        Args:
            options (dict): dictionary of configuration options.

        Raises:
            TypeError: options argument was invalid type
        """
        if not isinstance(options, dict):
            raise TypeError(f"options is {type(options)}; expected dict()")

        self.opts = deepcopy(options)
        self.log = logging.getLogger(f"floodplain.{__name__}")
        self._cveRetryAt = {}

        # This is ugly but we don't want any fetches to fail - we expect
        # to encounter unverified SSL certs!
        ssl._create_default_https_context = ssl._create_unverified_context  # noqa: DUO122

        if self.opts.get('_dnsserver', "") != "":
            dns.resolver.override_system_resolver(self.dnsResolver())

    @property
    def dbh(self):
        """Database handle

        Returns:
            SpiderFootDb: database handle
        """
        return self._dbh

    @property
    def scanId(self) -> str:
        """Scan instance ID

        Returns:
            str: scan instance ID
        """
        return self._scanId

    @property
    def socksProxy(self) -> str:
        """SOCKS proxy

        Returns:
            str: socks proxy
        """
        return self._socksProxy

    @dbh.setter
    def dbh(self, dbh):
        """Called usually some time after instantiation
        to set up a database handle and scan ID, used
        for logging events to the database about a scan.

        Args:
            dbh (SpiderFootDb): database handle
        """
        self._dbh = dbh

    @scanId.setter
    def scanId(self, scanId: str) -> str:
        """Set the scan ID this instance of Floodplain is being used in.

        Args:
            scanId (str): scan instance ID
        """
        self._scanId = scanId

    @socksProxy.setter
    def socksProxy(self, socksProxy: str) -> str:
        """Set the proxy, and send this process's DNS lookups through it.

        The lookups include those made by libraries, which use the functions
        of the socket module that this replaces.

        Args:
            socksProxy (str): proxy URL, whose host must be an IP address

        Raises:
            ValueError: the proxy's host is a name, so looking it up would need the proxy
        """
        host = urllib.parse.urlsplit(socksProxy or '').hostname
        if host and self._parseIp(host) is None:
            raise ValueError("The proxy's host must be an IP address")

        self._socksProxy = socksProxy
        if socksProxy or self.opts.get('_dnsserver'):
            self._resolver = self.dnsResolver()
            dns.resolver.override_system_resolver(self._resolver)
        else:
            dns.resolver.restore_system_resolver()

    def dnsResolver(self, nameservers: list = None) -> 'dns.resolver.Resolver':
        """Create a DNS resolver, which uses the proxy if one is configured.

        Args:
            nameservers (list): IP addresses of the DNS servers to ask, instead
                of the configured or default ones

        Returns:
            dns.resolver.Resolver: resolver
        """
        if not nameservers and self.opts.get('_dnsserver'):
            nameservers = [self.opts['_dnsserver']]
        if self.socksProxy:
            return proxydns.resolver(self, nameservers)
        res = dns.resolver.Resolver()
        if nameservers:
            res.nameservers = nameservers
        return res

    def dnsTransfer(self, address: str, zone: str, timeout: int):
        """Request a DNS zone transfer, through the proxy if one is configured.

        Args:
            address (str): IP address of the DNS server
            zone (str): zone name
            timeout (int): seconds allowed for the whole transfer

        Returns:
            generator: messages of the transfer
        """
        if self.socksProxy:
            return proxydns.transfer(self, address, zone, timeout)
        return dns.query.xfr(address, zone, timeout=timeout, lifetime=timeout)

    def toolEnvironment(self, name: str, *supported: str, login: bool = True) -> dict:
        """Create the environment for an external tool, so that it uses the proxy.

        Many tools accept a proxy but still look up names or connect directly.
        List only proxy types with which the tool was seen to do neither.

        Args:
            name (str): tool name
            *supported (str): proxy types the tool can use: http, socks4, socks5
            login (bool): the tool can log in to a proxy

        Returns:
            dict: environment, or None (the current one) if no proxy is configured

        Raises:
            ValueError: the tool cannot use the configured proxy and must not run
        """
        if not self.socksProxy:
            return None

        scheme, _, address = self.socksProxy.partition('://')
        kind = 'socks5' if scheme == 'socks5h' else scheme
        if not address or kind not in supported:
            raise ValueError(f"{name} would not send all of its traffic through the configured proxy, so it was not run")
        if '@' in address and not login:
            raise ValueError(f"{name} cannot log in to the configured proxy, so it was not run")

        # These variants also leave looking up names to the proxy.
        scheme = {'socks4': 'socks4a', 'socks5': 'socks5h'}.get(kind, kind)
        env = {key: value for key, value in os.environ.items() if not key.lower().endswith('_proxy')}
        for key in ('http_proxy', 'https_proxy', 'all_proxy'):
            env[key] = env[key.upper()] = f"{scheme}://{address}"
        return env

    def optValueToData(self, val: str) -> str:
        """Supplied an option value, return the data based on what the
        value is. If val is a URL, you'll get back the fetched content,
        if val is a file path it will be loaded and get back the contents,
        and if a string it will simply be returned back.

        Args:
            val (str): option name

        Returns:
            str: option data
        """
        if not isinstance(val, str):
            self.error(f"Invalid option value {val}")
            return None

        if val.startswith('@'):
            fname = val.split('@')[1]
            self.info(f"Loading configuration data from: {fname}")

            try:
                with open(fname, "r") as f:
                    return f.read()
            except Exception as e:
                self.error(f"Unable to open option file, {fname}: {e}")
                return None

        if val.lower().startswith('http://') or val.lower().startswith('https://'):
            try:
                self.info(f"Downloading configuration data from: {val}")
                session = self.getSession()
                res = session.get(val)

                return res.content.decode('utf-8')
            except Exception as e:
                self.error(f"Unable to open option URL, {val}: {e}")
                return None

        return val

    def error(self, message: str) -> None:
        """Print and log an error message

        Args:
            message (str): error message
        """
        if not self.opts['__logging']:
            return

        self.log.error(message, extra={'scanId': self._scanId})

    def fatal(self, error: str) -> None:
        """Print an error message and stacktrace then exit.

        Args:
            error (str): error message
        """
        self.log.critical(error, extra={'scanId': self._scanId})

        print(str(inspect.stack()))

        sys.exit(-1)

    def status(self, message: str) -> None:
        """Log and print a status message.

        Args:
            message (str): status message
        """
        if not self.opts['__logging']:
            return

        self.log.info(message, extra={'scanId': self._scanId})

    def info(self, message: str) -> None:
        """Log and print an info message.

        Args:
            message (str): info message
        """
        if not self.opts['__logging']:
            return

        self.log.info(f"{message}", extra={'scanId': self._scanId})

    def debug(self, message: str) -> None:
        """Log and print a debug message.

        Args:
            message (str): debug message
        """
        if not self.opts['_debug']:
            return
        if not self.opts['__logging']:
            return

        self.log.debug(f"{message}", extra={'scanId': self._scanId})

    def hashstring(self, string: str) -> str:
        """Returns a SHA256 hash of the specified input.

        Args:
            string (str): data to be hashed

        Returns:
            str: SHA256 hash
        """
        s = string
        if type(string) in [list, dict]:
            s = str(string)
        return hashlib.sha256(s.encode('raw_unicode_escape')).hexdigest()

    def cachePut(self, label: str, data: str) -> None:
        """Store data to the cache.

        Args:
            label (str): Name of the cached data to be used when retrieving the cached data.
            data (str): Data to cache
        """
        pathLabel = hashlib.sha224(label.encode('utf-8')).hexdigest()
        cacheFile = SpiderFootHelpers.cachePath() + "/" + pathLabel
        with io.open(cacheFile, "w", encoding="utf-8", errors="ignore") as fp:
            if isinstance(data, list):
                for line in data:
                    if isinstance(line, str):
                        fp.write(line)
                        fp.write("\n")
                    else:
                        fp.write(line.decode('utf-8') + '\n')
            elif isinstance(data, bytes):
                fp.write(data.decode('utf-8'))
            else:
                fp.write(data)

    def cacheGet(self, label: str, timeoutHrs: int) -> str:
        """Retreive data from the cache.

        Args:
            label (str): Name of the cached data to retrieve
            timeoutHrs (int): Age of the cached data (in hours)
                              for which the data is considered to be too old and ignored.

        Returns:
            str: cached data
        """
        if not label:
            return None

        pathLabel = hashlib.sha224(label.encode('utf-8')).hexdigest()
        cacheFile = SpiderFootHelpers.cachePath() + "/" + pathLabel
        try:
            cache_stat = os.stat(cacheFile)
        except OSError:
            return None

        if cache_stat.st_size == 0:
            return None

        if cache_stat.st_mtime > time.time() - timeoutHrs * 3600 or timeoutHrs == 0:
            with open(cacheFile, "r", encoding='utf-8') as fp:
                return fp.read()

        return None

    def configSerialize(self, opts: dict, filterSystem: bool = True):
        """Convert a Python dictionary to something storable in the database.

        Args:
            opts (dict): Dictionary of Floodplain configuration options
            filterSystem (bool): TBD

        Returns:
            dict: config options

        Raises:
            TypeError: arg type was invalid
        """
        if not isinstance(opts, dict):
            raise TypeError(f"opts is {type(opts)}; expected dict()")

        storeopts = dict()

        if not opts:
            return storeopts

        for opt in list(opts.keys()):
            # Filter out system temporary variables like GUID and others
            if opt.startswith('__') and filterSystem:
                continue

            if isinstance(opts[opt], (int, str)):
                storeopts[opt] = opts[opt]

            if isinstance(opts[opt], bool):
                if opts[opt]:
                    storeopts[opt] = 1
                else:
                    storeopts[opt] = 0
            if isinstance(opts[opt], list):
                storeopts[opt] = ','.join(opts[opt])

        if '__modules__' not in opts:
            return storeopts

        if not isinstance(opts['__modules__'], dict):
            raise TypeError(f"opts['__modules__'] is {type(opts['__modules__'])}; expected dict()")

        for mod in opts['__modules__']:
            for opt in opts['__modules__'][mod]['opts']:
                if opt.startswith('_') and filterSystem:
                    continue

                mod_opt = f"{mod}:{opt}"
                mod_opt_val = opts['__modules__'][mod]['opts'][opt]

                if isinstance(mod_opt_val, (int, str)):
                    storeopts[mod_opt] = mod_opt_val

                if isinstance(mod_opt_val, bool):
                    if mod_opt_val:
                        storeopts[mod_opt] = 1
                    else:
                        storeopts[mod_opt] = 0
                if isinstance(mod_opt_val, list):
                    storeopts[mod_opt] = ','.join(str(x) for x in mod_opt_val)

        return storeopts

    def configUnserialize(self, opts: dict, referencePoint: dict, filterSystem: bool = True):
        """Take strings, etc. from the database or UI and convert them
        to a dictionary for Python to process.

        Args:
            opts (dict): Floodplain configuration options
            referencePoint (dict): needed to know the actual types the options are supposed to be.
            filterSystem (bool): Ignore global "system" configuration options

        Returns:
            dict: TBD

        Raises:
            TypeError: arg type was invalid
        """

        if not isinstance(opts, dict):
            raise TypeError(f"opts is {type(opts)}; expected dict()")
        if not isinstance(referencePoint, dict):
            raise TypeError(f"referencePoint is {type(referencePoint)}; expected dict()")

        returnOpts = referencePoint

        # Global options
        for opt in list(referencePoint.keys()):
            if opt.startswith('__') and filterSystem:
                # Leave out system variables
                continue

            if opt not in opts:
                continue

            if isinstance(referencePoint[opt], bool):
                if opts[opt] == "1":
                    returnOpts[opt] = True
                else:
                    returnOpts[opt] = False
                continue

            if isinstance(referencePoint[opt], str):
                returnOpts[opt] = str(opts[opt])
                continue

            if isinstance(referencePoint[opt], int):
                returnOpts[opt] = int(opts[opt])
                continue

            if isinstance(referencePoint[opt], list):
                if isinstance(referencePoint[opt][0], int):
                    returnOpts[opt] = list()
                    for x in str(opts[opt]).split(","):
                        returnOpts[opt].append(int(x))
                else:
                    returnOpts[opt] = str(opts[opt]).split(",")

        if '__modules__' not in referencePoint:
            return returnOpts

        if not isinstance(referencePoint['__modules__'], dict):
            raise TypeError(f"referencePoint['__modules__'] is {type(referencePoint['__modules__'])}; expected dict()")

        # Module options
        # A lot of mess to handle typing..
        for modName in referencePoint['__modules__']:
            for opt in referencePoint['__modules__'][modName]['opts']:
                if opt.startswith('_') and filterSystem:
                    continue

                if modName + ":" + opt in opts:
                    ref_mod = referencePoint['__modules__'][modName]['opts'][opt]
                    if isinstance(ref_mod, bool):
                        if opts[modName + ":" + opt] == "1":
                            returnOpts['__modules__'][modName]['opts'][opt] = True
                        else:
                            returnOpts['__modules__'][modName]['opts'][opt] = False
                        continue

                    if isinstance(ref_mod, str):
                        returnOpts['__modules__'][modName]['opts'][opt] = str(opts[modName + ":" + opt])
                        continue

                    if isinstance(ref_mod, int):
                        returnOpts['__modules__'][modName]['opts'][opt] = int(opts[modName + ":" + opt])
                        continue

                    if isinstance(ref_mod, list):
                        if isinstance(ref_mod[0], int):
                            returnOpts['__modules__'][modName]['opts'][opt] = list()
                            for x in str(opts[modName + ":" + opt]).split(","):
                                returnOpts['__modules__'][modName]['opts'][opt].append(int(x))
                        else:
                            returnOpts['__modules__'][modName]['opts'][opt] = str(opts[modName + ":" + opt]).split(",")

        return returnOpts

    def modulesProducing(self, events: list) -> list:
        """Return an array of modules that produce the list of types supplied.

        Args:
            events (list): list of event types

        Returns:
            list: list of modules
        """
        modlist = list()

        if not events:
            return modlist

        loaded_modules = self.opts.get('__modules__')

        if not loaded_modules:
            return modlist

        for mod in list(loaded_modules.keys()):
            provides = loaded_modules[mod].get('provides')

            if not provides:
                continue

            if "*" in events:
                modlist.append(mod)

            for evtype in provides:
                if evtype in events:
                    modlist.append(mod)

        return list(set(modlist))

    def modulesConsuming(self, events: list) -> list:
        """Return an array of modules that consume the list of types supplied.

        Args:
            events (list): list of event types

        Returns:
            list: list of modules
        """
        modlist = list()

        if not events:
            return modlist

        loaded_modules = self.opts.get('__modules__')

        if not loaded_modules:
            return modlist

        for mod in list(loaded_modules.keys()):
            consumes = loaded_modules[mod].get('consumes')

            if not consumes:
                continue

            if "*" in consumes:
                modlist.append(mod)
                continue

            for evtype in consumes:
                if evtype in events:
                    modlist.append(mod)

        return list(set(modlist))

    def eventsFromModules(self, modules: list) -> list:
        """Return an array of types that are produced by the list of modules supplied.

        Args:
            modules (list): list of modules

        Returns:
            list: list of types
        """
        evtlist = list()

        if not modules:
            return evtlist

        loaded_modules = self.opts.get('__modules__')

        if not loaded_modules:
            return evtlist

        for mod in modules:
            if mod in list(loaded_modules.keys()):
                provides = loaded_modules[mod].get('provides')
                if provides:
                    for evt in provides:
                        evtlist.append(evt)

        return evtlist

    def eventsToModules(self, modules: list) -> list:
        """Return an array of types that are consumed by the list of modules supplied.

        Args:
            modules (list): list of modules

        Returns:
            list: list of types
        """
        evtlist = list()

        if not modules:
            return evtlist

        loaded_modules = self.opts.get('__modules__')

        if not loaded_modules:
            return evtlist

        for mod in modules:
            if mod in list(loaded_modules.keys()):
                consumes = loaded_modules[mod].get('consumes')
                if consumes:
                    for evt in consumes:
                        evtlist.append(evt)

        return evtlist

    def urlFQDN(self, url: str) -> str:
        """Extract the FQDN from a URL.

        Args:
            url (str): URL

        Returns:
            str: FQDN
        """
        if not url:
            self.error(f"Invalid URL: {url}")
            return None

        baseurl = SpiderFootHelpers.urlBaseUrl(url)
        if '://' in baseurl:
            count = 2
        else:
            count = 0

        # http://abc.com will split to ['http:', '', 'abc.com']
        return baseurl.split('/')[count].lower()

    def domainKeyword(self, domain: str, tldList: list) -> str:
        """Extract the keyword (the domain without the TLD or any subdomains) from a domain.

        Args:
            domain (str): The domain to check.
            tldList (list): The list of TLDs based on the Mozilla public list.

        Returns:
            str: The keyword
        """
        if not domain:
            self.error(f"Invalid domain: {domain}")
            return None

        # Strip off the TLD
        dom = self.hostDomain(domain.lower(), tldList)
        if not dom:
            return None

        tld = '.'.join(dom.split('.')[1:])
        ret = domain.lower().replace('.' + tld, '')

        # If the user supplied a domain with a sub-domain, return the second part
        if '.' in ret:
            return ret.split('.')[-1]

        return ret

    def domainKeywords(self, domainList: list, tldList: list) -> set:
        """Extract the keywords (the domains without the TLD or any subdomains) from a list of domains.

        Args:
            domainList (list): The list of domains to check.
            tldList (list): The list of TLDs based on the Mozilla public list.

        Returns:
            set: List of keywords
        """
        if not domainList:
            self.error(f"Invalid domain list: {domainList}")
            return set()

        keywords = list()
        for domain in domainList:
            keywords.append(self.domainKeyword(domain, tldList))

        self.debug(f"Keywords: {keywords}")
        return set([k for k in keywords if k])

    def hostDomain(self, hostname: str, tldList: list) -> str:
        """Obtain the domain name for a supplied hostname.

        Args:
            hostname (str): The hostname to check.
            tldList (list): The list of TLDs based on the Mozilla public list.

        Returns:
            str: The domain name.
        """
        if not tldList:
            return None
        if not hostname:
            return None

        ps = PublicSuffixList(tldList, only_icann=True)
        return ps.privatesuffix(hostname)

    def validHost(self, hostname: str, tldList: str) -> bool:
        """Check if the provided string is a valid hostname with a valid public suffix TLD.

        Args:
            hostname (str): The hostname to check.
            tldList (str): The list of TLDs based on the Mozilla public list.

        Returns:
            bool
        """
        if not tldList:
            return False
        if not hostname:
            return False

        if "." not in hostname:
            return False

        if not re.match(r"^[a-z0-9-\.]*$", hostname, re.IGNORECASE):
            return False

        ps = PublicSuffixList(tldList, only_icann=True, accept_unknown=False)
        sfx = ps.privatesuffix(hostname)
        return sfx is not None

    def isDomain(self, hostname: str, tldList: list) -> bool:
        """Check if the provided hostname string is a valid domain name.

        Given a possible hostname, check if it's a domain name
        By checking whether it rests atop a valid TLD.
        e.g. www.example.com = False because tld of hostname is com,
        and www.example has a . in it.

        Args:
            hostname (str): The hostname to check.
            tldList (list): The list of TLDs based on the Mozilla public list.

        Returns:
            bool
        """
        if not tldList:
            return False
        if not hostname:
            return False

        ps = PublicSuffixList(tldList, only_icann=True, accept_unknown=False)
        sfx = ps.privatesuffix(hostname)
        return sfx == hostname

    def validIP(self, address: str) -> bool:
        """Check if the provided string is a valid IPv4 address.

        Args:
            address (str): The IPv4 address to check.

        Returns:
            bool
        """
        if not address:
            return False
        return netaddr.valid_ipv4(address)

    def validIP6(self, address: str) -> bool:
        """Check if the provided string is a valid IPv6 address.

        Args:
            address (str): The IPv6 address to check.

        Returns:
            bool: string is a valid IPv6 address
        """
        if not address:
            return False
        return netaddr.valid_ipv6(address)

    def validIpNetwork(self, cidr: str) -> bool:
        """Check if the provided string is a valid CIDR netblock.

        Args:
            cidr (str): The netblock to check.

        Returns:
            bool: string is a valid CIDR netblock
        """
        if not isinstance(cidr, str):
            return False

        if '/' not in cidr:
            return False

        try:
            return netaddr.IPNetwork(str(cidr)).size > 0
        except Exception:
            return False

    # Not publicly routable, but not reported as such by the ipaddress module.
    _EXTRA_LOCAL_NETWORKS = tuple(ipaddress.ip_network(n) for n in (
        '100.64.0.0/10',    # carrier-grade NAT (RFC 6598)
        '192.88.99.0/24',   # deprecated 6to4 relay anycast (RFC 7526)
        'fec0::/10',        # deprecated IPv6 site-local (RFC 3879)
    ))

    @staticmethod
    def _parseIp(ip):
        """Parse an IP address, failing closed.

        Args:
            ip: IP address string (or netaddr.IPAddress)

        Returns:
            IPv4Address or IPv6Address: parsed address, or None if invalid
        """
        if not isinstance(ip, (str, netaddr.IPAddress)):
            return None
        try:
            return ipaddress.ip_address(str(ip))
        except ValueError:
            return None

    @classmethod
    def _isLocalAddress(cls, addr) -> bool:
        """Check if a parsed address is loopback, private or otherwise not publicly routable.

        Args:
            addr (IPv4Address or IPv6Address): parsed address

        Returns:
            bool: address is local
        """
        return addr.is_private or addr.is_loopback or addr.is_link_local or any(
            addr.version == net.version and addr in net for net in cls._EXTRA_LOCAL_NETWORKS)

    def isPublicIpAddress(self, ip: str) -> bool:
        """Check if an IP address is public.

        Args:
            ip (str): IP address

        Returns:
            bool: IP address is public
        """
        addr = self._parseIp(ip)
        if addr is None or self._isLocalAddress(addr):
            return False
        return addr.is_global and not addr.is_multicast and not addr.is_reserved

    def normalizeDNS(self, res: list) -> list:
        """Clean DNS results to be a simple list

        Args:
            res (list): List of DNS names

        Returns:
            list: list of domains
        """
        ret = list()

        if not res:
            return ret

        for addr in res:
            if isinstance(addr, list):
                for host in addr:
                    host = str(host).rstrip(".")
                    if host:
                        ret.append(host)
            else:
                host = str(addr).rstrip(".")
                if host:
                    ret.append(host)
        return ret

    def resolveHost(self, host: str) -> list:
        """Return a normalised IPv4 resolution of a hostname.

        Args:
            host (str): host to resolve

        Returns:
            list: IP addresses
        """
        if not host:
            self.error(f"Unable to resolve host: {host} (Invalid host)")
            return list()

        addrs = list()
        try:
            addrs = self.normalizeDNS(socket.gethostbyname_ex(host))
        except Exception as e:
            self.debug(f"Unable to resolve host: {host} ({e})")
            return addrs

        if not addrs:
            self.debug(f"Unable to resolve host: {host}")
            return addrs

        self.debug(f"Resolved {host} to IPv4: {addrs}")

        return list(set(addrs))

    def resolveIP(self, ipaddr: str) -> list:
        """Return a normalised resolution of an IPv4 or IPv6 address.

        Args:
            ipaddr (str): IP address to reverse resolve

        Returns:
            list: list of domain names
        """

        if not self.validIP(ipaddr) and not self.validIP6(ipaddr):
            self.error(f"Unable to reverse resolve {ipaddr} (Invalid IP address)")
            return list()

        self.debug(f"Performing reverse resolve of {ipaddr}")

        try:
            if self.socksProxy:
                # dnspython's gethostbyaddr() drops names that do not resolve back.
                names = [record.target.to_text() for record in self._resolver.resolve_address(ipaddr)]
                addrs = self.normalizeDNS([names, ipaddr])
            else:
                addrs = self.normalizeDNS(socket.gethostbyaddr(ipaddr))
        except Exception as e:
            self.debug(f"Unable to reverse resolve IP address: {ipaddr} ({e})")
            return list()

        if not addrs:
            self.debug(f"Unable to reverse resolve IP address: {ipaddr}")
            return list()

        self.debug(f"Reverse resolved {ipaddr} to: {addrs}")

        return list(set(addrs))

    def resolveHost6(self, hostname: str) -> list:
        """Return a normalised IPv6 resolution of a hostname.

        Args:
            hostname (str): hostname to resolve

        Returns:
            list
        """
        if not hostname:
            self.error(f"Unable to resolve host: {hostname} (Invalid host)")
            return list()

        addrs = list()
        try:
            res = socket.getaddrinfo(hostname, None, socket.AF_INET6)
            for addr in res:
                if addr[4][0] not in addrs:
                    addrs.append(addr[4][0])
        except Exception as e:
            self.debug(f"Unable to resolve host: {hostname} ({e})")
            return addrs

        if not addrs:
            self.debug(f"Unable to resolve host: {hostname}")
            return addrs

        self.debug(f"Resolved {hostname} to IPv6: {addrs}")

        return list(set(addrs))

    def validateIP(self, host: str, ip: str) -> bool:
        """Verify a host resolves to a given IP.

        Args:
            host (str): host
            ip (str): IP address

        Returns:
            bool: host resolves to the given IP address
        """
        if not host:
            self.error(f"Unable to resolve host: {host} (Invalid host)")
            return False

        if self.validIP(ip):
            addrs = self.resolveHost(host)
        elif self.validIP6(ip):
            addrs = self.resolveHost6(host)
        else:
            self.error(f"Unable to verify hostname {host} resolves to {ip} (Invalid IP address)")
            return False

        if not addrs:
            return False

        return any(str(addr) == ip for addr in addrs)

    def proxySocket(self) -> 'socks.socksocket':
        """Create an unconnected TCP socket that connects through the configured proxy.

        Returns:
            socks.socksocket: socket

        Raises:
            ValueError: no usable proxy is configured
        """
        proxy = urllib.parse.urlsplit(self.socksProxy or '')
        proxy_type = {
            'socks4': socks.SOCKS4,
            'socks5': socks.SOCKS5,
            'socks5h': socks.SOCKS5,
            'http': socks.HTTP,
        }.get(proxy.scheme)
        # Never fall back to a direct connection, which would reveal our address.
        if not proxy_type or not proxy.hostname:
            raise ValueError("No usable proxy is configured")

        families = {info[0] for info in socket.getaddrinfo(proxy.hostname, proxy.port, 0, socket.SOCK_STREAM)}
        sock = socks.socksocket(socket.AF_INET if socket.AF_INET in families else socket.AF_INET6)
        sock.set_proxy(
            proxy_type,
            proxy.hostname,
            proxy.port,
            rdns=proxy_type != socks.SOCKS4,  # plain SOCKS4 only takes IP addresses
            username=urllib.parse.unquote(proxy.username) if proxy.username else None,
            password=urllib.parse.unquote(proxy.password) if proxy.password else None,
        )
        return sock

    def safeSocket(self, host: str, port: int, timeout: int) -> 'socket.socket':
        """Connect to a TCP port, through the proxy if one is configured.

        Args:
            host (str): host
            port (int): port
            timeout (int): timeout

        Returns:
            socket.socket: connected socket

        Raises:
            Exception: connection failed; a direct one is never tried instead of the proxy
        """
        if not self.socksProxy:
            sock = socket.create_connection((host, int(port)), int(timeout))
            sock.settimeout(int(timeout))
            return sock

        sock = self.proxySocket()
        try:
            sock.settimeout(int(timeout))
            sock.connect((host, int(port)))
        except Exception:
            sock.close()
            raise
        return sock

    def safeSSLSocket(self, host: str, port: int, timeout: int) -> 'ssl.SSLSocket':
        """Connect to a TLS port, through the proxy if one is configured.

        Args:
            host (str): host
            port (int): port
            timeout (int): timeout

        Returns:
            ssl.SSLSocket: connected socket

        Raises:
            Exception: connection failed; a direct one is never tried instead of the proxy
        """
        # Use a modern TLS context. ssl.wrap_socket() uses an insecure default
        # protocol and was removed in Python 3.12. Certificate verification is
        # intentionally disabled here because this helper inspects the
        # certificates of arbitrary OSINT targets, many of which legitimately
        # present invalid or self-signed certificates.
        context = ssl.create_default_context()
        # Pin a modern TLS floor. create_default_context() otherwise negotiates
        # down to TLS 1.0/1.1, which are deprecated and insecure (AETHER doctrine
        # §4); TLS 1.2 is the lowest acceptable version for inspecting targets.
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE  # noqa: DUO122  (intentional: this helper inspects arbitrary targets' certs)
        s = self.safeSocket(host, port, timeout)
        try:
            return context.wrap_socket(s, server_hostname=host)
        except Exception:
            s.close()
            raise

    def parseCert(self, rawcert: str, fqdn: str = None, expiringdays: int = 30) -> dict:
        """Parse a PEM-format SSL certificate.

        Args:
            rawcert (str): PEM-format SSL certificate
            fqdn (str): expected FQDN for certificate
            expiringdays (int): The certificate will be considered as "expiring" if within this number of days of expiry.

        Returns:
            dict: certificate details
        """
        if not rawcert:
            self.error(f"Invalid certificate: {rawcert}")
            return None

        ret = dict()
        if '\r' in rawcert:
            rawcert = rawcert.replace('\r', '')
        if isinstance(rawcert, str):
            rawcert = rawcert.encode('utf-8')

        cert = cryptography.x509.load_pem_x509_certificate(rawcert)
        sslcert = OpenSSL.crypto.load_certificate(OpenSSL.crypto.FILETYPE_PEM, rawcert)
        sslcert_dump = OpenSSL.crypto.dump_certificate(OpenSSL.crypto.FILETYPE_TEXT, sslcert)

        ret['text'] = sslcert_dump.decode('utf-8', errors='replace')
        ret['issuer'] = str(cert.issuer)
        ret['altnames'] = list()
        ret['expired'] = False
        ret['expiring'] = False
        ret['mismatch'] = False
        ret['certerror'] = False
        ret['issued'] = str(cert.subject)

        # Expiry info
        try:
            notafter = datetime.strptime(sslcert.get_notAfter().decode('utf-8'), "%Y%m%d%H%M%SZ")
            ret['expiry'] = int(notafter.strftime("%s"))
            ret['expirystr'] = notafter.strftime("%Y-%m-%d %H:%M:%S")
            now = int(time.time())
            warnexp = now + (expiringdays * 86400)
            if ret['expiry'] <= warnexp:
                ret['expiring'] = True
            if ret['expiry'] <= now:
                ret['expired'] = True
        except Exception as e:
            self.error(f"Error processing date in certificate: {e}")
            ret['certerror'] = True
            return ret

        # SANs
        try:
            ext = cert.extensions.get_extension_for_class(cryptography.x509.SubjectAlternativeName)
            for x in ext.value:
                if isinstance(x, cryptography.x509.DNSName):
                    ret['altnames'].append(x.value.lower().encode('raw_unicode_escape').decode("ascii", errors='replace'))
        except Exception as e:
            self.debug(f"Problem processing certificate: {e}")

        certhosts = list()
        try:
            attrs = cert.subject.get_attributes_for_oid(cryptography.x509.oid.NameOID.COMMON_NAME)

            if len(attrs) == 1:
                name = attrs[0].value.lower()
                # CN often duplicates one of the SANs, don't add it then
                if name not in ret['altnames']:
                    certhosts.append(name)
        except Exception as e:
            self.debug(f"Problem processing certificate: {e}")

        # Check for mismatch
        if fqdn and ret['issued']:
            fqdn = fqdn.lower()

            try:
                # Extract the CN from the issued section
                if "cn=" + fqdn in ret['issued'].lower():
                    certhosts.append(fqdn)

                # Extract subject alternative names
                for host in ret['altnames']:
                    certhosts.append(host.replace("dns:", ""))

                ret['hosts'] = certhosts

                self.debug(f"Checking for {fqdn} in certificate subject")
                fqdn_tld = ".".join(fqdn.split(".")[1:]).lower()

                found = False
                for chost in certhosts:
                    if chost == fqdn:
                        found = True
                    if chost == "*." + fqdn_tld:
                        found = True
                    if chost == fqdn_tld:
                        found = True

                if not found:
                    ret['mismatch'] = True
            except Exception as e:
                self.error(f"Error processing certificate: {e}")
                ret['certerror'] = True

        return ret

    def getSession(self) -> 'requests.sessions.Session':
        """Return requests session object.

        Returns:
            requests.sessions.Session: requests session
        """
        session = requests.session()
        if self.socksProxy:
            session.proxies = {
                'http': self.socksProxy,
                'https': self.socksProxy,
            }
        return session

    # name=value pairs, matched only at a name boundary so scanning is linear.
    _PARAM_RE = re.compile(r'(?i)(?<![a-z0-9_.-])([a-z0-9_.-]+)=([^&#\s]*)')
    # Parameter names whose values are treated as secrets in logs, e.g. key,
    # apiKey, api_key, access_key, api_token, auth, password, sig, session_id.
    # Over-redaction is acceptable; leaks are not.
    _SECRET_NAME_RE = re.compile(r'(?i)(?:key|token|secret|pass|password|passwd|auth|authorization|sig|signature|session|sessionid|session_id|sid|cred|creds|credential|credentials|user|username)$')
    _URL_USERINFO_RE = re.compile(r'(?i)(?<![a-z0-9+.-])([a-z][a-z0-9+.-]{0,31}://)[^/@\s]{1,512}@')

    def removeUrlCreds(self, url: str) -> str:
        """Remove potentially sensitive values (API keys, tokens, passwords) from a string.

        Used to remove potential credentials from URLs, and from exception
        messages that embed URLs, prior to logging. Parameter names are
        matched case-insensitively and only the value is replaced, so the
        rest of the URL remains useful for debugging.

        Args:
            url (str): URL or any log text

        Returns:
            str: Sanitized text
        """
        if not isinstance(url, str):
            url = str(url)

        def redact(m):
            if self._SECRET_NAME_RE.search(m.group(1)):
                return f"{m.group(1)}=XXX"
            return m.group(0)

        ret = self._URL_USERINFO_RE.sub(r'\1XXX@', url)
        return self._PARAM_RE.sub(redact, ret)

    def isValidLocalOrLoopbackIp(self, ip: str) -> bool:
        """Check if the specified IPv4 or IPv6 address is a loopback or local network IP address (IPv4 RFC1918 / IPv6 RFC4192 ULA).

        Args:
            ip (str): IPv4 or IPv6 address

        Returns:
            bool: IP address is local or loopback
        """
        addr = self._parseIp(ip)
        return addr is not None and self._isLocalAddress(addr)

    def useProxyForUrl(self, url: str) -> bool:
        """Check if the configured proxy should be used to connect to a specified URL.

        Args:
            url (str): The URL to check

        Returns:
            bool: should the configured proxy be used?

        Todo:
            Allow using TOR only for .onion addresses
        """
        host = self.urlFQDN(url).lower()

        if not self.opts['_socks1type']:
            return False

        proxy_host = self.opts['_socks2addr']

        if not proxy_host:
            return False

        proxy_port = self.opts['_socks3port']

        if not proxy_port:
            return False

        # Never proxy requests to the proxy host
        if host == proxy_host.lower():
            return False

        # Never proxy RFC1918 addresses on the LAN or the local network interface
        if self.validIP(host):
            if self.isValidLocalOrLoopbackIp(host):
                return False

        # Never proxy local hostnames
        else:
            neverProxyNames = ['local', 'localhost']
            if host in neverProxyNames:
                return False

            for s in neverProxyNames:
                if host.endswith(s):
                    return False

        return True

    def fetchUrl(
        self,
        url: str,
        cookies: str = None,
        timeout: int = 30,
        useragent: str = "Floodplain",
        headers: dict = None,
        noLog: bool = False,
        postData: str = None,
        disableContentEncoding: bool = False,
        sizeLimit: int = None,
        headOnly: bool = False,
        verify: bool = True
    ) -> dict:
        """Fetch a URL and return the HTTP response as a dictionary.

        Args:
            url (str): URL to fetch
            cookies (str): cookies
            timeout (int): timeout
            useragent (str): user agent header
            headers (dict): headers
            noLog (bool): do not log request
            postData (str): HTTP POST data
            disableContentEncoding (bool): do not UTF-8 encode response body
            sizeLimit (int): size threshold
            headOnly (bool): use HTTP HEAD method
            verify (bool): use HTTPS SSL/TLS verification

        Returns:
            dict: HTTP response
        """
        if not url:
            return None

        result = {
            'code': None,
            'status': None,
            'content': None,
            'headers': None,
            'realurl': url
        }

        url = url.strip()

        try:
            parsed_url = urllib.parse.urlparse(url)
        except Exception:
            self.debug(f"Could not parse URL: {self.removeUrlCreds(url)}")
            return None

        if parsed_url.scheme != 'http' and parsed_url.scheme != 'https':
            self.debug(f"Invalid URL scheme for URL: {self.removeUrlCreds(url)}")
            return None

        request_log = []

        proxies = dict()
        if self.useProxyForUrl(url):
            proxies = {
                'http': self.socksProxy,
                'https': self.socksProxy,
            }

        header = dict()
        btime = time.time()

        if isinstance(useragent, list):
            header['User-Agent'] = random.SystemRandom().choice(useragent)
        else:
            header['User-Agent'] = useragent

        # Add custom headers
        if isinstance(headers, dict):
            for k in list(headers.keys()):
                header[k] = str(headers[k])

        # Without credentials, which may contain any character.
        proxy_scheme, _, proxy_address = (self.socksProxy or '').partition('://')
        request_log.append(f"proxy={proxy_scheme}://{proxy_address.rpartition('@')[2]}" if proxy_address else "proxy=None")
        request_log.append(f"user-agent={header['User-Agent']}")
        request_log.append(f"timeout={timeout}")
        request_log.append(f"cookies={cookies}")

        if sizeLimit or headOnly:
            if noLog:
                self.debug(f"Fetching (HEAD): {self.removeUrlCreds(url)} ({', '.join(request_log)})")
            else:
                self.info(f"Fetching (HEAD): {self.removeUrlCreds(url)} ({', '.join(request_log)})")

            try:
                hdr = self.getSession().head(
                    url,
                    headers=header,
                    proxies=proxies,
                    verify=verify,
                    timeout=timeout
                )
            except Exception as e:
                if noLog:
                    self.debug(f"Unexpected exception ({type(e).__name__}: {self.removeUrlCreds(e)}) occurred fetching (HEAD only) URL: {self.removeUrlCreds(url)}")
                else:
                    self.error(f"Unexpected exception ({type(e).__name__}: {self.removeUrlCreds(e)}) occurred fetching (HEAD only) URL: {self.removeUrlCreds(url)}")

                return result

            size = int(hdr.headers.get('content-length', 0))
            newloc = hdr.headers.get('location', url).strip()

            # Relative re-direct
            if newloc.startswith("/") or newloc.startswith("../"):
                newloc = SpiderFootHelpers.urlBaseUrl(url) + newloc
            result['realurl'] = newloc
            result['code'] = str(hdr.status_code)

            if headOnly:
                return result

            if size > sizeLimit:
                return result

            if result['realurl'] != url:
                if noLog:
                    self.debug(f"Fetching (HEAD): {self.removeUrlCreds(result['realurl'])} ({', '.join(request_log)})")
                else:
                    self.info(f"Fetching (HEAD): {self.removeUrlCreds(result['realurl'])} ({', '.join(request_log)})")

                try:
                    hdr = self.getSession().head(
                        result['realurl'],
                        headers=header,
                        proxies=proxies,
                        verify=verify,
                        timeout=timeout
                    )
                    size = int(hdr.headers.get('content-length', 0))
                    result['realurl'] = hdr.headers.get('location', result['realurl'])
                    result['code'] = str(hdr.status_code)

                    if size > sizeLimit:
                        return result

                except Exception as e:
                    if noLog:
                        self.debug(f"Unexpected exception ({type(e).__name__}: {self.removeUrlCreds(e)}) occurred fetching (HEAD only) URL: {self.removeUrlCreds(result['realurl'])}")
                    else:
                        self.error(f"Unexpected exception ({type(e).__name__}: {self.removeUrlCreds(e)}) occurred fetching (HEAD only) URL: {self.removeUrlCreds(result['realurl'])}")

                    return result

        try:
            if postData:
                if noLog:
                    self.debug(f"Fetching (POST): {self.removeUrlCreds(url)} ({', '.join(request_log)})")
                else:
                    self.info(f"Fetching (POST): {self.removeUrlCreds(url)} ({', '.join(request_log)})")
                res = self.getSession().post(
                    url,
                    data=postData,
                    headers=header,
                    proxies=proxies,
                    allow_redirects=True,
                    cookies=cookies,
                    timeout=timeout,
                    verify=verify
                )
            else:
                if noLog:
                    self.debug(f"Fetching (GET): {self.removeUrlCreds(url)} ({', '.join(request_log)})")
                else:
                    self.info(f"Fetching (GET): {self.removeUrlCreds(url)} ({', '.join(request_log)})")
                res = self.getSession().get(
                    url,
                    headers=header,
                    proxies=proxies,
                    allow_redirects=True,
                    cookies=cookies,
                    timeout=timeout,
                    verify=verify
                )
        except requests.exceptions.RequestException as e:
            self.error(f"Failed to connect to {self.removeUrlCreds(url)}: {self.removeUrlCreds(e)}")
            return result
        except Exception as e:
            if noLog:
                self.debug(f"Unexpected exception ({type(e).__name__}: {self.removeUrlCreds(e)}) occurred fetching URL: {self.removeUrlCreds(url)}")
            else:
                self.error(f"Unexpected exception ({type(e).__name__}: {self.removeUrlCreds(e)}) occurred fetching URL: {self.removeUrlCreds(url)}")

            return result

        try:
            result['headers'] = dict()
            result['realurl'] = res.url
            result['code'] = str(res.status_code)

            for header, value in res.headers.items():
                result['headers'][str(header).lower()] = str(value)

            # Sometimes content exceeds the size limit after decompression
            if sizeLimit and len(res.content) > sizeLimit:
                self.debug(f"Content exceeded size limit ({sizeLimit}), so returning no data just headers")
                return result

            refresh_header = result['headers'].get('refresh')
            if refresh_header:
                try:
                    newurl = refresh_header.split(";url=")[1]
                except Exception as e:
                    self.debug(f"Refresh header '{refresh_header}' found, but not parsable: {e}")
                    return result

                self.debug(f"Refresh header '{refresh_header}' found, re-directing to {self.removeUrlCreds(newurl)}")

                return self.fetchUrl(
                    newurl,
                    cookies,
                    timeout,
                    useragent,
                    headers,
                    noLog,
                    postData,
                    disableContentEncoding,
                    sizeLimit,
                    headOnly
                )

            if disableContentEncoding:
                result['content'] = res.content
            else:
                for encoding in ("utf-8", "ascii"):
                    try:
                        result["content"] = res.content.decode(encoding)
                    except UnicodeDecodeError:
                        pass
                    else:
                        break
                else:
                    result["content"] = res.content

        except Exception as e:
            self.error(f"Unexpected exception ({type(e).__name__}: {self.removeUrlCreds(e)}) occurred parsing response for URL: {self.removeUrlCreds(url)}")
            result['content'] = None
            result['status'] = str(e)

        atime = time.time()
        t = str(atime - btime)
        self.info(f"Fetched {self.removeUrlCreds(url)} ({len(result['content'] or '')} bytes in {t}s)")
        return result

    def checkDnsWildcard(self, target: str) -> bool:
        """Check if wildcard DNS is enabled for a domain by looking up a random subdomain.

        Args:
            target (str): domain

        Returns:
            bool: Domain returns DNS records for any subdomains
        """
        if not target:
            return False

        randpool = 'bcdfghjklmnpqrstvwxyz3456789'
        randhost = ''.join([random.SystemRandom().choice(randpool) for x in range(10)])

        if not self.resolveHost(randhost + "." + target):
            return False

        return True

    def _cveFetch(self, source: str, cveIds: list) -> dict:
        """Fetch CVE records from one source and cache them.

        A source that fails or limits our rate is left alone for a minute, so
        an outage cannot stall a scan for one timeout per CVE.

        Args:
            source (str): circl (up to 100 IDs) or nist (one ID)
            cveIds (list): valid CVE IDs

        Returns:
            dict: CVE ID to cve.CveRecord, without the CVEs the source lacks
        """
        if time.monotonic() < self._cveRetryAt.get(source, 0):
            return {}

        if source == "circl":
            # "fkie_" selects CIRCL's copy of the NVD record, which has the scores.
            ret = self.fetchUrl("https://vulnerability.circl.lu/api/vulnerability/bulk", timeout=30,
                                headers={"Content-Type": "application/json"},
                                postData=json.dumps({"ids": [f"fkie_{cveId.lower()}" for cveId in cveIds]}))
        else:
            ret = self.fetchUrl(f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cveIds[0]}", timeout=10)

        records = cve.parseResponse(ret['content']) if ret and ret['code'] == "200" else None
        if records is None:
            self.debug(f"CVE lookup with {source} failed (HTTP {ret['code'] if ret else None}); pausing it")
            self._cveRetryAt[source] = time.monotonic() + 60
            return {}

        records = {cveId: records[cveId] for cveId in cveIds if cveId in records}
        for cveId, record in records.items():
            self.cachePut(f"cverecord-{cveId}", cve.toCache(record))
        return records

    def _cveCached(self, cveId: str) -> cve.CveRecord:
        text = self.cacheGet(f"cverecord-{cveId}", 24)
        return cve.fromCache(text) if text else None

    def cvePrefetch(self, cveIds: list) -> None:
        """Load many CVEs into the cache with few requests.

        Call this before calling cveInfo() for a list of CVEs. Sources allow so
        few requests per minute that one per CVE leaves most of them unrated.

        Args:
            cveIds (list): CVE IDs; malformed ones are ignored
        """
        wanted = sorted({cveId for cveId in cveIds if cve.isCveId(cveId)})
        missing = [cveId for cveId in wanted if not self._cveCached(cveId)]
        for i in range(0, len(missing), 100):
            self._cveFetch("circl", missing[i:i + 100])

    def cveInfo(self, cveId: str, sources: str = "circl,nist") -> (str, str):
        """Look up the severity and description of a CVE.

        CIRCL comes first because NVD allows only 5 requests per 30 seconds.

        Args:
            cveId (str): CVE ID, e.g. CVE-2018-15473
            sources (str): Comma-separated list of sources to query. Options available are circl and nist

        Returns:
            (str, str): Appropriate event type and descriptive text
        """
        # The ID can come from a third party and is used in URLs.
        if not cve.isCveId(cveId):
            self.debug("Not looking up a malformed CVE ID")
            return ("VULNERABILITY_GENERAL", f"{str(cveId)[:100]}\nScore: Unknown\nDescription: Unknown")

        record = self._cveCached(cveId)
        for source in sources.split(","):
            if not record and source in ("circl", "nist"):
                record = self._cveFetch(source, [cveId]).get(cveId)

        if not record:
            self.error(f"No CVE record available for {cveId}; reporting it without a severity")
            record = cve.CveRecord([], None, None)

        # VULNERABILITY_GENERAL is the generic type for a CVE without a rating.
        score = cve.pickScore(record.scores)
        eventType = "VULNERABILITY_GENERAL" if score is None else f"VULNERABILITY_CVE_{cve.severity(score)}"
        # correlations/vulnerability_known_exploited.yaml matches this layout.
        exploited = f"Known exploited: listed in CISA KEV since {record.exploitedSince}\n" if record.exploitedSince else ""
        return (eventType, f"{cveId}\n<SFURL>https://nvd.nist.gov/vuln/detail/{cveId}</SFURL>\n"
                f"Score: {'Unknown' if score is None else score}\n{exploited}Description: {record.description or 'Unknown'}")

# end of SpiderFoot class
