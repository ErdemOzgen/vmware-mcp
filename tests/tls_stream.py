"""Socket-free TLS test transport shared by the console and guest channel suites."""

import ssl
from contextlib import AbstractContextManager


class TLSStream(AbstractContextManager):
    """Drive real TLS records over queues on hosts that forbid all sockets."""

    def __init__(self, ctx, incoming, outgoing, **kwargs):
        self.incoming, self.outgoing = incoming, outgoing
        self.reader, self.writer = ssl.MemoryBIO(), ssl.MemoryBIO()
        self.ssl = ctx.wrap_bio(self.reader, self.writer, **kwargs)
        self.getpeercert = self.ssl.getpeercert
        self.version = self.ssl.version
        self.timeout = 3
        try:
            self.run(self.ssl.do_handshake)
        except (ssl.SSLError, ConnectionError):
            self.close()
            raise

    def settimeout(self, seconds):
        self.timeout = seconds

    def run(self, action):
        while True:
            try:
                result = action()
            except ssl.SSLWantReadError:
                self.flush()
                src = self.incoming.get(timeout=self.timeout)
                if src is None:
                    raise ConnectionError
                self.reader.write(src)
            else:
                self.flush()
                return result

    def flush(self):
        if self.writer.pending:
            self.outgoing.put(self.writer.read())

    def sendall(self, data):
        assert self.run(lambda: self.ssl.write(data)) == len(data)

    def recv(self, n):
        return self.run(lambda: self.ssl.read(n))

    def close(self):
        self.outgoing.put(None)

    def __exit__(self, *exc):
        self.close()
