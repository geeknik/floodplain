# -*- coding: utf-8 -*-
"""DNS through the user's proxy.

Everything here connects through the proxy or fails. Asking a DNS server
directly would tell its operator which names are being investigated.

DNS normally uses UDP, which proxies do not carry, so lookups use DNS over
HTTPS or over TCP. The user's own DNS server is usually a private address the
proxy cannot reach, so public servers are asked unless one is configured.
"""

import math
import socket
import time

import dns.exception
import dns.inet
import dns.message
import dns.name
import dns.nameserver
import dns.query
import dns.rcode
import dns.rdatatype
import dns.resolver
import dns.xfr
import requests

# Unfiltered public servers: ones that block malicious names would hide findings.
SERVERS = ("1.1.1.1", "8.8.8.8")
# Seconds for one attempt and for a whole lookup. Proxies such as TOR are slow.
TIMEOUT = 5
LIFETIME = 20
CACHE_SIZE = 10000


def _connect(sf, address: str, port: int, timeout: float) -> socket.socket:
    """Connect to a DNS server the way dnspython expects.

    Args:
        sf (SpiderFoot): SpiderFoot instance with a proxy set
        address (str): server
        port (int): port
        timeout (float): seconds

    Returns:
        socket.socket: connected, non-blocking socket
    """
    sock = sf.safeSocket(address, port, max(1, math.ceil(timeout)))
    sock.setblocking(False)
    return sock


# These two do not inherit from dnspython's own classes for the same protocols,
# whose other methods would connect directly.
class TcpNameserver(dns.nameserver.AddressAndPortNameserver):
    """DNS over TCP through the proxy."""

    def __init__(self, sf, address: str) -> None:
        """Initialize the server.

        Args:
            sf (SpiderFoot): SpiderFoot instance with a proxy set
            address (str): IP address
        """
        dns.inet.af_for_address(address)  # rejects anything but an IP address
        super().__init__(address, 53)
        self._sf = sf

    def kind(self) -> str:
        return "Do53"

    def is_always_max_size(self) -> bool:
        return True

    def query(self, request, timeout, source, source_port, max_size, one_rr_per_rrset=False, ignore_trailing=False):
        deadline = time.monotonic() + timeout
        with _connect(self._sf, self.address, self.port, timeout) as sock:
            return dns.query.tcp(request, self.address, timeout=max(0, deadline - time.monotonic()), sock=sock,
                                 one_rr_per_rrset=one_rr_per_rrset, ignore_trailing=ignore_trailing)


class HttpsNameserver(dns.nameserver.Nameserver):
    """DNS over HTTPS through the proxy."""

    MAX_RESPONSE_BYTES = 65535

    def __init__(self, url: str, session: 'requests.Session', proxy: str) -> None:
        """Initialize the server.

        Args:
            url (str): lookup URL
            session (requests.Session): session, reused so lookups share connections
            proxy (str): proxy URL
        """
        super().__init__()
        self.url = url
        self._session = session
        self._proxies = {'http': proxy, 'https': proxy}

    def __str__(self) -> str:
        return self.url

    def kind(self) -> str:
        return "DoH"

    def is_always_max_size(self) -> bool:
        return True

    def answer_nameserver(self) -> str:
        return self.url

    def answer_port(self) -> int:
        return 443

    def query(self, request, timeout, source, source_port, max_size, one_rr_per_rrset=False, ignore_trailing=False):
        headers = {'Accept': 'application/dns-message', 'Content-Type': 'application/dns-message'}
        with self._session.post(self.url, data=request.to_wire(), headers=headers, timeout=timeout,
                                proxies=self._proxies, allow_redirects=False, stream=True) as res:
            if res.status_code != 200:
                raise OSError(f"{self.url} returned status {res.status_code}")
            wire = res.raw.read(self.MAX_RESPONSE_BYTES + 1, decode_content=True)
        if len(wire) > self.MAX_RESPONSE_BYTES:
            raise OSError(f"{self.url} returned too much data")
        response = dns.message.from_wire(wire, one_rr_per_rrset=one_rr_per_rrset, ignore_trailing=ignore_trailing)
        if not request.is_response(response):
            raise dns.query.BadResponse
        return response


def resolver(sf, nameservers: list = None) -> 'dns.resolver.Resolver':
    """Create a resolver that sends every lookup through the proxy.

    Args:
        sf (SpiderFoot): SpiderFoot instance with a proxy set
        nameservers (list): IP addresses of the DNS servers to ask

    Returns:
        dns.resolver.Resolver: resolver
    """
    # Unconfigured, because the system's servers and search domains are local.
    res = dns.resolver.Resolver(configure=False)
    res.domain = dns.name.root
    res.timeout = TIMEOUT
    res.lifetime = LIFETIME
    res.cache = dns.resolver.LRUCache(CACHE_SIZE)
    servers = [TcpNameserver(sf, address) for address in nameservers or SERVERS]
    if not nameservers:
        # HTTPS first: HTTP proxies often allow only port 443, and whoever runs
        # the proxy can neither read nor change the answers. TCP is the fallback.
        session = requests.Session()
        session.mount('https://', requests.adapters.HTTPAdapter(pool_maxsize=100))
        servers = [HttpsNameserver(f"https://{address}/dns-query", session, sf.socksProxy)
                   for address in SERVERS] + servers
    res.nameservers = servers
    return res


def transfer(sf, address: str, zone: str, lifetime: int):
    """Request a zone transfer through the proxy.

    Args:
        sf (SpiderFoot): SpiderFoot instance with a proxy set
        address (str): IP address of the DNS server
        zone (str): zone name
        lifetime (int): seconds allowed for the whole transfer

    Yields:
        dns.message.Message: each message of the transfer

    Raises:
        TransferError: the server refused
        FormError: the server's answer is not a zone transfer
    """
    expiration = time.time() + lifetime
    query = dns.message.make_query(zone, dns.rdatatype.AXFR)
    with _connect(sf, address, 53, lifetime) as sock:
        dns.query.send_tcp(sock, query, expiration)
        # The zone's SOA record comes both first and last.
        markers = 0
        while markers < 2:
            response, _ = dns.query.receive_tcp(sock, expiration, one_rr_per_rrset=True)
            if response.id != query.id:
                raise dns.exception.FormError("unexpected message")
            if response.rcode() != dns.rcode.NOERROR:
                raise dns.xfr.TransferError(response.rcode())
            if not response.answer or (not markers and response.answer[0].rdtype != dns.rdatatype.SOA):
                raise dns.exception.FormError("not a zone transfer")
            markers += sum(rrset.rdtype == dns.rdatatype.SOA for rrset in response.answer)
            yield response
