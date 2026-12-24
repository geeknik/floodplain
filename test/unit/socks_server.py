"""A local SOCKS5 proxy for testing that connections really use the proxy."""
import socket
import socketserver
import threading
from unittest.mock import patch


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
