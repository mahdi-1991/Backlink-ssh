"""Asyncio TLS-encrypted, HMAC-authenticated, multiplexed reverse tunnel client."""

from __future__ import annotations

import asyncio
import logging
import random
import secrets
import signal
from dataclasses import dataclass, field
from typing import Dict, Optional

from backlink.protocol import (
    HANDSHAKE_TIMEOUT,
    HEARTBEAT_INTERVAL,
    HEARTBEAT_TIMEOUT,
    MAX_PAYLOAD_SIZE,
    MAX_STREAMS_PER_SESSION,
    FrameType,
    ProtocolError,
    decode_json_payload,
    read_frame,
    safe_close_writer,
    write_frame,
    write_json_frame,
)
from backlink.security import (
    SecurityError,
    compute_auth_hmac,
    create_client_ssl_context,
    verify_peer_pin,
)
from backlink.server import configure_socket
from backlink.storage import StatusStore, get_or_create_client_uuid

logger = logging.getLogger("backlink.client")


@dataclass
class ClientStream:
    """State for a single multiplexed tunnel stream connected to local target port."""

    stream_id: int
    writer: Optional[asyncio.StreamWriter] = None
    closed: bool = False
    remote_eof: bool = False
    queue: asyncio.Queue[Optional[bytes]] = field(default_factory=lambda: asyncio.Queue(maxsize=64))


class TunnelClient:
    """Maintains an outbound TLS control connection and multiplexes local target streams."""

    def __init__(
        self,
        vps_ip: str,
        control_port: int,
        secret: str,
        client_id_file: str,
        status_file: str,
        target_host: str = "127.0.0.1",
        target_port: int = 22,
        cert_pin: Optional[str] = None,
    ) -> None:
        self.vps_ip = vps_ip
        self.control_port = control_port
        self.secret = secret
        self.target_host = target_host
        self.target_port = target_port
        self.cert_pin = cert_pin
        self.client_uuid = get_or_create_client_uuid(client_id_file)
        self.status_store = StatusStore(status_file)

        self.assigned_port: Optional[int] = None
        self.connected = False
        self.last_error = ""
        self.streams: Dict[int, ClientStream] = {}
        self._control_writer: Optional[asyncio.StreamWriter] = None
        self._write_lock = asyncio.Lock()
        self._stop_event: Optional[asyncio.Event] = None

    def _sync_status(self) -> None:
        self.status_store.write_client_status(
            vps_ip=self.vps_ip,
            control_port=self.control_port,
            client_uuid=self.client_uuid,
            connected=self.connected,
            assigned_port=self.assigned_port,
            active_streams=len(self.streams),
            last_error=self.last_error,
        )

    async def run_once(self) -> None:
        """Connect once, authenticate, and process multiplexed streams until disconnect."""
        ssl_ctx = create_client_ssl_context()
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(self.vps_ip, self.control_port, ssl=ssl_ctx),
            timeout=10.0,
        )
        self._control_writer = writer

        try:
            if self.cert_pin:
                ssl_obj = writer.get_extra_info("ssl_object")
                verify_peer_pin(ssl_obj, self.cert_pin)

            configure_socket(writer)

            assigned_port = await asyncio.wait_for(
                self._authenticate(reader, writer),
                timeout=HANDSHAKE_TIMEOUT,
            )
            self.assigned_port = assigned_port
            self.connected = True
            self.last_error = ""
            self._sync_status()
            logger.info(
                "Connected to %s:%d (uuid=%s, remote_port=%d)",
                self.vps_ip,
                self.control_port,
                self.client_uuid[:8],
                assigned_port,
            )

            reader_task = asyncio.create_task(self._control_reader_loop(reader, writer))
            hb_task = asyncio.create_task(self._heartbeat_loop(writer))
            stop_task = (
                asyncio.create_task(self._stop_event.wait())
                if self._stop_event is not None
                else None
            )
            tasks = {reader_task, hb_task}
            if stop_task is not None:
                tasks.add(stop_task)

            try:
                done, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
                for t in pending:
                    t.cancel()
                await asyncio.gather(*pending, return_exceptions=True)
                for t in done:
                    exc = t.exception()
                    if exc and not isinstance(
                        exc, (asyncio.CancelledError, EOFError, ConnectionError)
                    ):
                        raise exc
            finally:
                await safe_close_writer(writer)
                for t in tasks:
                    if not t.done():
                        t.cancel()
                await asyncio.gather(*tasks, return_exceptions=True)
        finally:
            await self._cleanup_connection()

    async def _authenticate(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> int:
        frame_type, stream_id, payload = await read_frame(reader)
        if frame_type != FrameType.AUTH_CHALLENGE or stream_id != 0:
            raise ProtocolError("Expected AUTH_CHALLENGE from server")

        challenge = decode_json_payload(payload)
        server_nonce = str(challenge.get("nonce", "")).lower()
        if len(server_nonce) != 64:
            raise ProtocolError("Invalid server challenge nonce")

        client_nonce = secrets.token_bytes(32).hex()
        mac = compute_auth_hmac(self.secret, self.client_uuid, server_nonce, client_nonce)
        await write_json_frame(
            writer,
            self._write_lock,
            FrameType.AUTH_RESPONSE,
            {
                "uuid": self.client_uuid,
                "client_nonce": client_nonce,
                "hmac": mac,
            },
        )

        resp_type, _, resp_payload = await read_frame(reader)
        if resp_type == FrameType.AUTH_ERR:
            msg = resp_payload.decode("utf-8", errors="replace")
            raise SecurityError(f"Server rejected authentication: {msg}")
        if resp_type != FrameType.AUTH_OK:
            raise ProtocolError(f"Unexpected auth response frame: {resp_type.name}")

        ok_data = decode_json_payload(resp_payload)
        port = int(ok_data.get("port", 0))
        if not (1 <= port <= 65535):
            raise ProtocolError(f"Server returned invalid assigned port: {port}")
        return port

    async def _heartbeat_loop(self, writer: asyncio.StreamWriter) -> None:
        while self.connected and not (self._stop_event and self._stop_event.is_set()):
            await asyncio.sleep(HEARTBEAT_INTERVAL)
            await write_frame(writer, self._write_lock, FrameType.PING, payload=b"c")

    async def _control_reader_loop(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        read_timeout = HEARTBEAT_INTERVAL + HEARTBEAT_TIMEOUT
        while True:
            frame_type, stream_id, payload = await asyncio.wait_for(
                read_frame(reader),
                timeout=read_timeout,
            )
            if frame_type == FrameType.PING:
                await write_frame(writer, self._write_lock, FrameType.PONG, payload=payload)
            elif frame_type == FrameType.PONG:
                continue
            elif frame_type == FrameType.STREAM_OPEN:
                if len(self.streams) >= MAX_STREAMS_PER_SESSION or stream_id in self.streams:
                    await write_frame(writer, self._write_lock, FrameType.STREAM_CLOSE, stream_id)
                    continue
                stream = ClientStream(stream_id=stream_id)
                self.streams[stream_id] = stream
                self._sync_status()
                asyncio.create_task(self._handle_stream(stream, writer))
            elif frame_type == FrameType.STREAM_DATA:
                stream = self.streams.get(stream_id)
                if stream is not None and not stream.closed:
                    try:
                        await asyncio.wait_for(stream.queue.put(payload), timeout=10.0)
                    except asyncio.TimeoutError:
                        logger.warning("Local stream %d backpressure timeout", stream_id)
                        await self._close_stream(stream_id, notify_server=True)
            elif frame_type == FrameType.STREAM_CLOSE:
                await self._close_stream(stream_id, notify_server=False)
            else:
                raise ProtocolError(f"Unexpected frame {frame_type.name} on client")

    async def _handle_stream(
        self,
        stream: ClientStream,
        control_writer: asyncio.StreamWriter,
    ) -> None:
        try:
            local_reader, local_writer = await asyncio.wait_for(
                asyncio.open_connection(self.target_host, self.target_port),
                timeout=5.0,
            )
            stream.writer = local_writer
            configure_socket(local_writer)
        except Exception as exc:
            logger.warning(
                "Failed to connect to local target %s:%d for stream %d: %s",
                self.target_host,
                self.target_port,
                stream.stream_id,
                exc,
            )
            await self._close_stream(stream.stream_id, notify_server=True)
            return

        if stream.closed:
            await safe_close_writer(local_writer)
            return

        try:
            await write_frame(
                control_writer,
                self._write_lock,
                FrameType.STREAM_OPEN_OK,
                stream_id=stream.stream_id,
            )
            writer_task = asyncio.create_task(self._local_writer_loop(stream))
            reader_task = asyncio.create_task(
                self._local_reader_loop(stream, local_reader, control_writer)
            )
            await asyncio.wait({writer_task, reader_task}, return_when=asyncio.FIRST_COMPLETED)
            for t in (writer_task, reader_task):
                if not t.done():
                    t.cancel()
            await asyncio.gather(writer_task, reader_task, return_exceptions=True)
        except Exception as exc:
            logger.debug("Client stream %d ended: %s", stream.stream_id, exc)
        finally:
            await self._close_stream(stream.stream_id, notify_server=True)

    async def _local_writer_loop(self, stream: ClientStream) -> None:
        assert stream.writer is not None
        while True:
            if stream.remote_eof and stream.queue.empty():
                return
            chunk = await stream.queue.get()
            if chunk is None:
                return
            stream.writer.write(chunk)
            await stream.writer.drain()

    async def _local_reader_loop(
        self,
        stream: ClientStream,
        local_reader: asyncio.StreamReader,
        control_writer: asyncio.StreamWriter,
    ) -> None:
        while not stream.closed:
            data = await local_reader.read(MAX_PAYLOAD_SIZE)
            if not data:
                return
            await write_frame(
                control_writer,
                self._write_lock,
                FrameType.STREAM_DATA,
                stream_id=stream.stream_id,
                payload=data,
            )

    async def _close_stream(self, stream_id: int, notify_server: bool, force: bool = False) -> None:
        if not notify_server and not force:
            stream = self.streams.get(stream_id)
            if stream is None:
                return
            stream.closed = True
            stream.remote_eof = True
            if stream.writer is not None:
                try:
                    stream.queue.put_nowait(None)
                except asyncio.QueueFull:
                    pass
                return
            self.streams.pop(stream_id, None)
            self._sync_status()
            return

        stream = self.streams.pop(stream_id, None)
        if stream is None:
            return
        already_closed = stream.closed
        stream.closed = True
        try:
            stream.queue.put_nowait(None)
        except asyncio.QueueFull:
            pass
        if stream.writer is not None:
            await safe_close_writer(stream.writer)
        if notify_server and not already_closed and self._control_writer is not None:
            try:
                await write_frame(
                    self._control_writer,
                    self._write_lock,
                    FrameType.STREAM_CLOSE,
                    stream_id=stream_id,
                )
            except Exception:
                pass
        self._sync_status()

    async def _cleanup_connection(self) -> None:
        self.connected = False
        for sid in list(self.streams.keys()):
            await self._close_stream(sid, notify_server=False, force=True)
        if self._control_writer is not None:
            await safe_close_writer(self._control_writer)
            self._control_writer = None
        self._sync_status()

    async def serve_forever(self) -> None:
        """Reconnect loop with bounded exponential backoff + jitter."""
        self._stop_event = asyncio.Event()
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                loop.add_signal_handler(sig, self.request_stop)
            except NotImplementedError:
                pass

        backoff = 2.0
        self._sync_status()
        while not self._stop_event.is_set():
            started = loop.time()
            try:
                await self.run_once()
                backoff = 2.0
            except SecurityError as exc:
                self.last_error = str(exc)
                self._sync_status()
                logger.error("Security error: %s", exc)
                backoff = min(backoff * 2, 30.0)
            except Exception as exc:
                self.last_error = str(exc)
                self._sync_status()
                logger.warning("Tunnel disconnected (%s); retrying in %.1fs", exc, backoff)
                if loop.time() - started > 30.0:
                    backoff = 2.0
                else:
                    backoff = min(backoff * 1.5, 30.0)

            if self._stop_event.is_set():
                break
            delay = backoff + random.uniform(0, 1.0)
            try:
                await asyncio.wait_for(self._stop_event.wait(), timeout=delay)
            except asyncio.TimeoutError:
                pass

        await self._cleanup_connection()
        logger.info("Backlink-SSH Client stopped")

    def request_stop(self) -> None:
        if self._stop_event is not None:
            self._stop_event.set()
