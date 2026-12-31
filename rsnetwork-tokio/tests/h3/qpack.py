"""Delay QPACK inserts across two cancellations on a verified HTTP/3 connection."""

import asyncio
import sys

import pylsqpack
from aioquic.asyncio import QuicConnectionProtocol, connect
from aioquic.h3.connection import H3Connection, Setting
from aioquic.h3.events import DataReceived, HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import ConnectionTerminated, ProtocolNegotiated, StreamDataReceived


class Delayed(H3Connection):
    """Keep the encoder bytes from ls-qpack until the test releases them."""

    def __init__(self, quic):
        super().__init__(quic)
        self.inserts = bytearray()
        self.required = {}

    def _encode_headers(self, stream_id, headers):
        # An encoder with no dynamic table makes the independent request.
        encoder = pylsqpack.Encoder() if (b":path", b"/") in headers else self._encoder
        inserts, block = encoder.encode(stream_id, headers)
        self.inserts.extend(inserts)
        self.required[stream_id] = block[0] != 0
        return block

    def release(self):
        self._quic.send_stream_data(self._local_encoder_stream_id, bytes(self.inserts))
        self.inserts.clear()


class Peer(QuicConnectionProtocol):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.changed = asyncio.Event()
        self.feedback = bytearray()
        self.headers = {}
        self.bodies = {}
        self.ended = set()
        self.closed = None

    def quic_event_received(self, event):
        if isinstance(event, ConnectionTerminated):
            self.closed = event.error_code
            self.changed.set()
            return
        if isinstance(event, ProtocolNegotiated):
            self.http = Delayed(self._quic)
        for item in self.http.handle_event(event):
            if isinstance(item, HeadersReceived):
                self.headers[item.stream_id] = dict(item.headers)
            elif isinstance(item, DataReceived):
                self.bodies.setdefault(item.stream_id, bytearray()).extend(item.data)
            else:
                continue
            if item.stream_ended:
                self.ended.add(item.stream_id)
        if isinstance(event, StreamDataReceived) and event.stream_id == self.http._peer_decoder_stream_id:
            self.feedback.extend(event.data)
        self.changed.set()

    async def until(self, ready):
        self.transmit()
        while not ready():
            if self.closed is not None:
                raise RuntimeError(f"connection closed with code {self.closed:#x}")
            self.changed.clear()
            await self.changed.wait()

    def request(self, path=b"/1024", *, finish=True):
        stream = self._quic.get_next_available_stream_id()
        self.http.send_headers(stream, [
            (b":method", b"GET"), (b":scheme", b"https"),
            (b":authority", b"server.test"), (b":path", path),
        ], end_stream=finish)
        return stream

    async def response(self, stream, expected=b"k" * 1024):
        await self.until(lambda: stream in self.ended)
        assert self.headers[stream][b":status"] == b"200"
        assert self.bodies[stream] == expected

    async def check(self):
        await self.until(lambda: self.http.received_settings is not None)
        settings = self.http.received_settings
        assert settings[Setting.QPACK_MAX_TABLE_CAPACITY] > 0
        assert settings[Setting.QPACK_BLOCKED_STREAMS] >= 3
        await self.response(self.request())
        assert not self.http.inserts

        cancelled = [self.request(finish=False) for _ in range(2)]
        live = self.request()
        assert self.http.inserts and all(self.http.required[s] for s in [*cancelled, live])
        # A complete static response proves progress before the encoder stream advances.
        await self.response(self.request(b"/"), b"rsnetwork h2spec")
        assert self.headers.keys().isdisjoint([*cancelled, live])
        for stream in cancelled:
            self.http.terminate_request(stream)
        # RFC 9204 section 4.4. All stream numbers and insert counts here fit one octet.
        await self.until(lambda: all(0x40 | s in self.feedback for s in cancelled))
        assert live not in self.headers
        self.http.release()
        await self.response(live)
        await self.until(lambda: 0x80 | live in self.feedback)
        reuse = self.request()
        assert self.http.required[reuse] and not self.http.inserts
        await self.response(reuse)
        await self.until(lambda: 0x80 | reuse in self.feedback)
        assert self.headers.keys().isdisjoint(cancelled)
        print(f"CELL aioquic qpack PASS cancelled={cancelled} resumed={live} reused={reuse} decoder={self.feedback.hex()}")


async def main(port, ca):
    config = QuicConfiguration(alpn_protocols=["h3"], server_name="server.test", cafile=ca)
    async with asyncio.timeout(15):
        async with connect("127.0.0.1", port, configuration=config, create_protocol=Peer) as peer:
            await peer.check()


if __name__ == "__main__":
    asyncio.run(main(int(sys.argv[1]), sys.argv[2]))
