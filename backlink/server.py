"""Asyncio TLS-encrypted, HMAC-authenticated, multiplexed reverse tunnel server."""

from __future__ import annotations

import asyncio
import logging
import os
import secrets
import signal
import socket
import time
from dataclasses import dataclass, field
from typing import Any, Dict, Optional

from backlink.protocol import (
    HANDSHAKE_TIMEOUT,
    HEARTBEAT_INTERVAL,
    HEARTBEAT_TIMEOUT,
    MAX_PAYLOAD_SIZE,
    MAX_STREAMS_PER_SESSION,
    PROTOCOL_VERSION,
    STREAM_OPEN_TIMEOUT,
    STREAM_QUEUE_SIZE,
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
    create_server_ssl_context,
    ensure_tls_cert,
    validate_uuid,
    verify_auth_hmac,
)
from backlink.storage import PortRegistry, StatusStore

logger = logging.getLogger("backlink.server")


def configure_socket(writer: asyncio.StreamWriter) -> None:
    """Enable TCP_NODELAY and TCP keepalives on an asyncio StreamWriter."""
    sock = writer.get_extra_info("socket")
    if sock is None:
        return
    try:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    except OSError:
        pass
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        if hasattr(socket, "TCP_KEEPIDLE"):
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPIDLE, 20)
        if hasattr(socket, "TCP_KEEPINTVL"):
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPINTVL, 10)
        if hasattr(socket, "TCP_KEEPCNT"):
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPCNT, 3)
    except OSError:
        pass


@dataclass
class ServerStream:
    """State for a single multiplexed admin TCP stream."""

    stream_id: int
    reader: asyncio.StreamReader
    writer: asyncio.StreamWriter
    open_event: asyncio.Event = field(default_factory=asyncio.Event)
    open_ok: bool = False
    closed: bool = False
    remote_eof: bool = False
    queue: asyncio.Queue[Optional[bytes]] = field(
        default_factory=lambda: asyncio.Queue(maxsize=STREAM_QUEUE_SIZE)
    )


class AgentSession:
    """Handles one authenticated agent connection and its multiplexed admin streams."""

    def __init__(
        self,
        server: "TunnelServer",
        agent_reader: asyncio.StreamReader,
        agent_writer: asyncio.StreamWriter,
    ) -> None:
        self.server = server
        self.agent_reader = agent_reader
        self.agent_writer = agent_writer
        self.write_lock = asyncio.Lock()
        peer = agent_writer.get_extra_info("peername")
        self.peer_ip: str = peer[0] if peer else "unknown"
        self.client_uuid: Optional[str] = None
        self.assigned_port: Optional[int] = None
        self.admin_server: Optional[asyncio.AbstractServer] = None
        self.streams: Dict[int, ServerStream] = {}
        self._next_stream_id = 0
        self._closing = False
        self._closed_event = asyncio.Event()
        self.connected_at = time.time()
        self.last_seen = time.time()

    async def run(self) -> None:
        """Authenticate the agent, bind its tunnel port, and pump multiplexed traffic."""
        try:
            configure_socket(self.agent_writer)
            client_uuid = await asyncio.wait_for(self._authenticate(), timeout=HANDSHAKE_TIMEOUT)
            self.client_uuid = client_uuid

            # If this UUID already has a stale/active session, close the old one cleanly first.
            previous = self.server.sessions.get(client_uuid)
            if previous is not None and previous is not self:
                logger.info(
                    "Agent %s reconnected from %s; closing previous session",
                    client_uuid[:8],
                    self.peer_ip,
                )
                await previous.close()

            active_ports = {
                s.assigned_port
                for uid, s in self.server.sessions.items()
                if uid != client_uuid and s.assigned_port is not None
            }
            assigned_port = self.server.registry.get_or_assign_port(
                client_uuid,
                bind_host=self.server.bind_host,
                active_ports=active_ports,
            )
            self.assigned_port = assigned_port

            try:
                self.admin_server = await asyncio.start_server(
                    self._on_admin_connect,
                    host=self.server.bind_host,
                    port=assigned_port,
                    reuse_address=True,
                )
            except OSError as exc:
                logger.error(
                    "Cannot bind %s:%d for agent %s: %s",
                    self.server.bind_host,
                    assigned_port,
                    client_uuid[:8],
                    exc,
                )
                await self._send_auth_err(f"Assigned port {assigned_port} unavailable")
                return

            self.server.sessions[client_uuid] = self
            self.server.sync_status()

            await write_json_frame(
                self.agent_writer,
                self.write_lock,
                FrameType.AUTH_OK,
                {"port": assigned_port, "bind_host": self.server.bind_host},
            )
            logger.info(
                "Agent %s (%s) authenticated; listening on %s:%d",
                client_uuid[:8],
                self.peer_ip,
                self.server.bind_host,
                assigned_port,
            )

            reader_task = asyncio.create_task(self._control_reader_loop())
            hb_task = asyncio.create_task(self._heartbeat_loop())
            tasks = {reader_task, hb_task}
            try:
                done, pending = await asyncio.wait(
                    tasks,
                    return_when=asyncio.FIRST_COMPLETED,
                )
                for task in pending:
                    task.cancel()
                await asyncio.gather(*pending, return_exceptions=True)
                for task in done:
                    exc = task.exception()
                    if exc and not isinstance(exc, (asyncio.CancelledError, EOFError, ConnectionError)):
                        logger.debug("Session task ended for %s: %s", client_uuid[:8], exc)
            finally:
                await safe_close_writer(self.agent_writer)
                for task in tasks:
                    if not task.done():
                        task.cancel()
                await asyncio.gather(*tasks, return_exceptions=True)

        except asyncio.TimeoutError:
            logger.warning("Handshake timeout from %s", self.peer_ip)
            await self._send_auth_err("Handshake timeout")
        except (SecurityError, ProtocolError) as exc:
            logger.warning("Rejected agent %s: %s", self.peer_ip, exc)
            await self._send_auth_err(str(exc))
        except (EOFError, ConnectionError):
            logger.info("Agent %s disconnected", (self.client_uuid or self.peer_ip)[:8])
        except Exception as exc:
            logger.exception("Unexpected error in session %s: %s", self.peer_ip, exc)
        finally:
            await self.close()

    async def _send_auth_err(self, message: str) -> None:
        try:
            await write_frame(
                self.agent_writer,
                self.write_lock,
                FrameType.AUTH_ERR,
                payload=message.encode("utf-8")[:512],
            )
        except Exception:
            pass

    async def _authenticate(self) -> str:
        server_nonce = secrets.token_bytes(32).hex()
        await write_json_frame(
            self.agent_writer,
            self.write_lock,
            FrameType.AUTH_CHALLENGE,
            {"v": PROTOCOL_VERSION, "nonce": server_nonce},
        )

        frame_type, stream_id, payload = await read_frame(self.agent_reader)
        if frame_type != FrameType.AUTH_RESPONSE or stream_id != 0:
            raise ProtocolError("Expected AUTH_RESPONSE frame")

        data = decode_json_payload(payload)
        client_uuid = validate_uuid(str(data.get("uuid", "")))
        client_nonce = str(data.get("client_nonce", "")).lower()
        provided_hmac = str(data.get("hmac", ""))

        if len(client_nonce) != 64:
            raise SecurityError("Invalid client nonce")
        try:
            bytes.fromhex(client_nonce)
        except ValueError as exc:
            raise SecurityError("Client nonce is not valid hex") from exc

        if not verify_auth_hmac(
            self.server.secret,
            client_uuid,
            server_nonce,
            client_nonce,
            provided_hmac,
        ):
            raise SecurityError("Invalid authentication signature")

        return client_uuid

    async def _heartbeat_loop(self) -> None:
        while not self._closing:
            await asyncio.sleep(HEARTBEAT_INTERVAL)
            if self._closing:
                return
            await write_frame(
                self.agent_writer,
                self.write_lock,
                FrameType.PING,
                payload=str(int(time.time())).encode("ascii"),
            )

    async def _control_reader_loop(self) -> None:
        read_timeout = HEARTBEAT_INTERVAL + HEARTBEAT_TIMEOUT
        while not self._closing:
            frame_type, stream_id, payload = await asyncio.wait_for(
                read_frame(self.agent_reader),
                timeout=read_timeout,
            )
            self.last_seen = time.time()

            if frame_type == FrameType.PING:
                await write_frame(self.agent_writer, self.write_lock, FrameType.PONG, payload=payload)
            elif frame_type == FrameType.PONG:
                continue
            elif frame_type == FrameType.STREAM_OPEN_OK:
                stream = self.streams.get(stream_id)
                if stream is not None:
                    stream.open_ok = True
                    stream.open_event.set()
            elif frame_type == FrameType.STREAM_DATA:
                stream = self.streams.get(stream_id)
                if stream is not None and not stream.closed:
                    try:
                        await asyncio.wait_for(stream.queue.put(payload), timeout=10.0)
                    except asyncio.TimeoutError:
                        logger.warning("Stream %d backpressure timeout; closing stream", stream_id)
                        await self._close_stream(stream_id, notify_agent=True)
            elif frame_type == FrameType.STREAM_CLOSE:
                await self._close_stream(stream_id, notify_agent=False)
            else:
                raise ProtocolError(f"Unexpected frame {frame_type.name} on server")

    async def _on_admin_connect(
        self,
        admin_reader: asyncio.StreamReader,
        admin_writer: asyncio.StreamWriter,
    ) -> None:
        if self._closing or len(self.streams) >= MAX_STREAMS_PER_SESSION:
            await safe_close_writer(admin_writer)
            return

        configure_socket(admin_writer)
        self._next_stream_id += 1
        stream_id = self._next_stream_id
        stream = ServerStream(stream_id=stream_id, reader=admin_reader, writer=admin_writer)
        self.streams[stream_id] = stream

        try:
            await write_frame(self.agent_writer, self.write_lock, FrameType.STREAM_OPEN, stream_id)
            await asyncio.wait_for(stream.open_event.wait(), timeout=STREAM_OPEN_TIMEOUT)
            if not stream.open_ok or stream.closed:
                return

            writer_task = asyncio.create_task(self._stream_writer_loop(stream))
            reader_task = asyncio.create_task(self._stream_reader_loop(stream))
            await asyncio.wait({writer_task, reader_task}, return_when=asyncio.FIRST_COMPLETED)
            for t in (writer_task, reader_task):
                if not t.done():
                    t.cancel()
            await asyncio.gather(writer_task, reader_task, return_exceptions=True)
        except asyncio.TimeoutError:
            logger.warning("Timed out waiting for agent stream %d open", stream_id)
        except Exception as exc:
            logger.debug("Admin stream %d ended: %s", stream_id, exc)
        finally:
            await self._close_stream(stream_id, notify_agent=True)

    async def _stream_writer_loop(self, stream: ServerStream) -> None:
        while True:
            if stream.remote_eof and stream.queue.empty():
                return
            chunk = await stream.queue.get()
            if chunk is None:
                return
            stream.writer.write(chunk)
            await stream.writer.drain()

    async def _stream_reader_loop(self, stream: ServerStream) -> None:
        while not stream.closed and not self._closing:
            data = await stream.reader.read(MAX_PAYLOAD_SIZE)
            if not data:
                return
            await write_frame(
                self.agent_writer,
                self.write_lock,
                FrameType.STREAM_DATA,
                stream_id=stream.stream_id,
                payload=data,
            )

    async def _close_stream(self, stream_id: int, notify_agent: bool, force: bool = False) -> None:
        if not notify_agent and not force:
            # Remote peer sent STREAM_CLOSE: signal EOF after queued data drains.
            stream = self.streams.get(stream_id)
            if stream is None:
                return
            stream.closed = True
            stream.remote_eof = True
            stream.open_event.set()
            if stream.open_ok:
                try:
                    stream.queue.put_nowait(None)
                except asyncio.QueueFull:
                    pass
                return
            self.streams.pop(stream_id, None)
            await safe_close_writer(stream.writer)
            return

        stream = self.streams.pop(stream_id, None)
        if stream is None:
            return
        already_closed = stream.closed
        stream.closed = True
        stream.open_event.set()
        try:
            stream.queue.put_nowait(None)
        except asyncio.QueueFull:
            pass
        await safe_close_writer(stream.writer)
        if notify_agent and not already_closed and not self._closing:
            try:
                await write_frame(
                    self.agent_writer,
                    self.write_lock,
                    FrameType.STREAM_CLOSE,
                    stream_id=stream_id,
                )
            except Exception:
                pass

    async def close(self) -> None:
        """Close the admin listener, all active streams, and the agent control socket."""
        if self._closing:
            await self._closed_event.wait()
            return
        self._closing = True
        try:
            if self.admin_server is not None:
                self.admin_server.close()
                try:
                    await asyncio.wait_for(self.admin_server.wait_closed(), timeout=3.0)
                except Exception:
                    pass
                self.admin_server = None

            for sid in list(self.streams.keys()):
                await self._close_stream(sid, notify_agent=False, force=True)

            await safe_close_writer(self.agent_writer)

            if self.client_uuid and self.server.sessions.get(self.client_uuid) is self:
                del self.server.sessions[self.client_uuid]
                self.server.sync_status()
        finally:
            self._closed_event.set()


class TunnelServer:
    """Main TLS tunnel server accepting agents and managing persistent port mappings."""

    def __init__(
        self,
        control_host: str,
        control_port: int,
        bind_host: str,
        secret: str,
        cert_path: str,
        key_path: str,
        ports_file: str,
        status_file: str,
        min_port: int = 10000,
        max_port: int = 60000,
        max_unauth_concurrent: int = 64,
    ) -> None:
        self.control_host = control_host
        self.control_port = control_port
        self.bind_host = bind_host
        self.secret = secret
        self.cert_path = cert_path
        self.key_path = key_path
        self.registry = PortRegistry(ports_file, min_port=min_port, max_port=max_port)
        self.status_store = StatusStore(status_file)
        self.sessions: Dict[str, AgentSession] = {}
        self.cert_pin: str = ""
        self._control_server: Optional[asyncio.AbstractServer] = None
        self._unauth_sem = asyncio.Semaphore(max_unauth_concurrent)
        self._tasks: set[asyncio.Task[Any]] = set()
        self._stop_event: Optional[asyncio.Event] = None

    def sync_status(self) -> None:
        session_list = [
            {
                "uuid": uid,
                "ip": s.peer_ip,
                "port": s.assigned_port,
                "bind_host": self.bind_host,
                "streams": len(s.streams),
                "connected_at": s.connected_at,
                "last_seen": s.last_seen,
            }
            for uid, s in self.sessions.items()
        ]
        self.status_store.write_server_status(
            sessions=session_list,
            control_port=self.control_port,
            bind_host=self.bind_host,
            cert_pin=self.cert_pin,
        )

    async def _on_agent_connect(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        if self._unauth_sem.locked():
            await safe_close_writer(writer)
            return
        async with self._unauth_sem:
            session = AgentSession(self, reader, writer)
            task = asyncio.current_task()
            if task is not None:
                self._tasks.add(task)
            try:
                await session.run()
            finally:
                if task is not None:
                    self._tasks.discard(task)

    async def start(self) -> None:
        """Initialize TLS context, bind control port, and publish initial status."""
        self.cert_pin = ensure_tls_cert(self.cert_path, self.key_path)
        ssl_ctx = create_server_ssl_context(self.cert_path, self.key_path)
        self._stop_event = asyncio.Event()

        self._control_server = await asyncio.start_server(
            self._on_agent_connect,
            host=self.control_host,
            port=self.control_port,
            ssl=ssl_ctx,
            reuse_address=True,
        )
        self.sync_status()
        logger.info(
            "Backlink-SSH Server listening on %s:%d (admin bind=%s, cert_pin=%s)",
            self.control_host,
            self.control_port,
            self.bind_host,
            self.cert_pin,
        )

    @property
    def bound_control_port(self) -> int:
        if self._control_server and self._control_server.sockets:
            return int(self._control_server.sockets[0].getsockname()[1])
        return self.control_port

    async def serve_forever(self) -> None:
        """Start server and run until stop() or shutdown signal."""
        await self.start()
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                loop.add_signal_handler(sig, self.request_stop)
            except NotImplementedError:
                pass
        assert self._stop_event is not None
        await self._stop_event.wait()
        await self.stop()

    def request_stop(self) -> None:
        if self._stop_event is not None:
            self._stop_event.set()

    async def stop(self) -> None:
        """Gracefully close control listener and all active sessions."""
        if self._control_server is not None:
            self._control_server.close()
            try:
                await asyncio.wait_for(self._control_server.wait_closed(), timeout=3.0)
            except Exception:
                pass
            self._control_server = None

        for session in list(self.sessions.values()):
            await session.close()

        for task in list(self._tasks):
            task.cancel()
        if self._tasks:
            await asyncio.gather(*self._tasks, return_exceptions=True)

        self.sync_status()
        logger.info("Backlink-SSH Server stopped")
