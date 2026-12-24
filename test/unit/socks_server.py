"""A local SOCKS5 proxy for testing that connections really use the proxy."""
import socket
import socketserver
import threading
from unittest.mock import patch

import dns.message
import dns.rcode
import dns.rdatatype
import dns.rrset


class SocksServer(socketserver.ThreadingTCPServer):
    """Records requested destinations and answers them itself, without network access."""

    daemon_threads = True

    def __init__(self):
        super().__init__(('127.0.0.1', 0), _Handler)
        self.url = f'socks5h://127.0.0.1:{self.server_address[1]}'
        self.destinations = []  # "host:port" requested through the proxy
        self.queries = []       # first line sent to each WHOIS server
        self.direct = []        # addresses contacted without the proxy
        self.answers = {}       # host to WHOIS answer
        self.default_answer = ''
        self.banners = {}       # port to data sent on connecting
        self.refused = set()    # ports the proxy cannot connect to
        self.records = {}       # (name, type) to DNS record data; (name, 'AXFR') to (name, type, data) tuples
        self.lookups = []       # (DNS server, name, type) requested through the proxy

    @classmethod
    def start(cls, test):
        """Start a proxy for one test, and refuse and record direct connections.

        Args:
            test (unittest.TestCase): test to clean up after

        Returns:
            SocksServer: running server
        """
        server = cls()
        threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
        test.addCleanup(server.server_close)
        test.addCleanup(server.shutdown)
        connect = socket.socket.connect

        def guard(sock, address):
            if address[0] != '127.0.0.1':
                server.direct.append(address)
                raise OSError('direct connection')
            return connect(sock, address)

        def refuse(sock, data, *args):
            server.direct.append(args[-1])
            raise OSError('direct connection')

        for name, function in (('connect', guard), ('sendto', refuse)):
            patcher = patch.object(socket.socket, name, function)
            patcher.start()
            test.addCleanup(patcher.stop)
        return server

    def lookup(self, host, wire):
        """Answer a DNS query from the configured records.

        Args:
            host (str): DNS server that was asked
            wire (bytes): query

        Returns:
            bytes: response
        """
        query = dns.message.from_wire(wire)
        name = query.question[0].name
        record_type = dns.rdatatype.to_text(query.question[0].rdtype)
        key = name.to_text(omit_final_dot=True)
        self.lookups.append((host, key, record_type))
        response = dns.message.make_response(query)
        records = self.records.get((key, record_type), [])
        if record_type == 'AXFR':
            response.answer = [dns.rrset.from_text(owner, 300, 'IN', *record) for owner, *record in records]
        elif records:
            response.answer = [dns.rrset.from_text(name, 300, 'IN', record_type, *records)]
        elif key not in {known for known, _ in self.records}:
            response.set_rcode(dns.rcode.NXDOMAIN)
        return response.to_wire()


class _Handler(socketserver.StreamRequestHandler):

    def handle(self):
        self.rfile.read(self.rfile.read(2)[1])
        self.wfile.write(b'\x05\x00')
        address_type = self.rfile.read(4)[3]
        if address_type == 1:
            host = socket.inet_ntoa(self.rfile.read(4))
        else:
            host = self.rfile.read(self.rfile.read(1)[0]).decode()
        port = int.from_bytes(self.rfile.read(2), 'big')
        self.server.destinations.append(f'{host}:{port}')
        if port in self.server.refused:
            self.wfile.write(b'\x05\x05\x00\x01' + bytes(6))
            return
        self.wfile.write(b'\x05\x00\x00\x01' + bytes(6))
        self.wfile.write(self.server.banners.get(port, b''))
        if port == 43:
            self.server.queries.append(self.rfile.readline().decode().strip())
            self.wfile.write(self.server.answers.get(host, self.server.default_answer).encode())
        elif port == 53:
            while size := int.from_bytes(self.rfile.read(2), 'big'):
                answer = self.server.lookup(host, self.rfile.read(size))
                self.wfile.write(len(answer).to_bytes(2, 'big') + answer)
        elif port == 80:
            size = 0
            while line := self.rfile.readline().strip().lower():
                if line.startswith(b'content-length:'):
                    size = int(line.split(b':')[1])
            answer = self.server.lookup(host, self.rfile.read(size))
            self.wfile.write(f'HTTP/1.1 200 OK\r\nContent-Length: {len(answer)}\r\n\r\n'.encode() + answer)
