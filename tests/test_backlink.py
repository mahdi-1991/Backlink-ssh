"""Unit and end-to-end integration tests for Backlink-SSH."""

from __future__ import annotations

import asyncio
import os
import tempfile
import unittest
import uuid

from backlink.client import TunnelClient
from backlink.protocol import (
    MAX_PAYLOAD_SIZE,
    FrameType,
    ProtocolError,
    read_frame,
    write_frame,
)
from backlink.security import (
    SecurityError,
    compute_auth_hmac,
    decode_join_token,
    encode_join_token,
    ensure_tls_cert,
    generate_secret,
    normalize_pin,
    validate_secret,
    validate_uuid,
    verify_auth_hmac,
)
from backlink.server import TunnelServer
from backlink.storage import PortRegistry, StatusStore, get_or_create_client_uuid


class SecurityUnitTests(unittest.TestCase):
    def test_secret_and_uuid_validation(self) -> None:
        sec = generate_secret()
        self.assertGreaterEqual(len(sec), 32)
        self.assertEqual(validate_secret(f"  {sec}\n"), sec)
        with self.assertRaises(SecurityError):
            validate_secret("short")

        uid = str(uuid.uuid4())
        self.assertEqual(validate_uuid(uid.upper()), uid)
        with self.assertRaises(SecurityError):
            validate_uuid("not-a-uuid")

    def test_hmac_challenge_response(self) -> None:
        secret = generate_secret()
        uid = str(uuid.uuid4())
        s_nonce = "aa" * 32
        c_nonce = "bb" * 32
        mac = compute_auth_hmac(secret, uid, s_nonce, c_nonce)
        self.assertTrue(verify_auth_hmac(secret, uid, s_nonce, c_nonce, mac))
        self.assertFalse(verify_auth_hmac(secret, uid, s_nonce, c_nonce, "00" * 32))
        self.assertFalse(verify_auth_hmac("wrong-secret-000000", uid, s_nonce, c_nonce, mac))

    def test_join_token_roundtrip_and_pin(self) -> None:
        secret = generate_secret()
        pin = "AB:" * 31 + "CD"
        normalized = normalize_pin(pin)
        self.assertEqual(len(normalized), 64)

        token = encode_join_token("203.0.113.10", 8443, secret, pin)
        self.assertTrue(token.startswith("bl1_"))
        decoded = decode_join_token(token)
        self.assertEqual(decoded["ip"], "203.0.113.10")
        self.assertEqual(decoded["port"], 8443)
        self.assertEqual(decoded["secret"], secret)
        self.assertEqual(decoded["pin"], normalized)

        with self.assertRaises(SecurityError):
            decode_join_token("invalid_token")


class StorageUnitTests(unittest.TestCase):
    def test_port_registry_persistence_and_uniqueness(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ports_file = os.path.join(tmp, "ports.json")
            reg = PortRegistry(ports_file, min_port=20000, max_port=20020)

            u1 = str(uuid.uuid4())
            u2 = str(uuid.uuid4())
            p1 = reg.get_or_assign_port(u1, bind_host="127.0.0.1")
            p2 = reg.get_or_assign_port(u2, bind_host="127.0.0.1")
            self.assertNotEqual(p1, p2)
            self.assertEqual(reg.get_or_assign_port(u1, bind_host="127.0.0.1"), p1)

            # Reload from disk and verify persistence
            reg2 = PortRegistry(ports_file, min_port=20000, max_port=20020)
            self.assertEqual(reg2.get_or_assign_port(u1, bind_host="127.0.0.1"), p1)
            self.assertEqual(reg2.get_or_assign_port(u2, bind_host="127.0.0.1"), p2)

    def test_client_uuid_and_status_store(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            id_file = os.path.join(tmp, "client_id.txt")
            uid1 = get_or_create_client_uuid(id_file)
            uid2 = get_or_create_client_uuid(id_file)
            self.assertEqual(uid1, uid2)

            status_file = os.path.join(tmp, "status.json")
            store = StatusStore(status_file)
            store.write_client_status("1.2.3.4", 8000, uid1, True, assigned_port=12345)
            self.assertTrue(os.path.exists(status_file))


class ProtocolUnitTests(unittest.IsolatedAsyncioTestCase):
    async def test_frame_oversize_rejected(self) -> None:
        reader = asyncio.StreamReader()
        writer_lock = asyncio.Lock()

        class DummyWriter:
            def __init__(self) -> None:
                self.buf = bytearray()

            def write(self, data: bytes) -> None:
                self.buf.extend(data)

            async def drain(self) -> None:
                pass

        dw = DummyWriter()
        with self.assertRaises(ProtocolError):
            await write_frame(dw, writer_lock, FrameType.STREAM_DATA, 1, b"x" * (MAX_PAYLOAD_SIZE + 1))

        await write_frame(dw, writer_lock, FrameType.PING, 0, b"hello")
        reader.feed_data(bytes(dw.buf))
        reader.feed_eof()
        ftype, sid, payload = await read_frame(reader)
        self.assertEqual(ftype, FrameType.PING)
        self.assertEqual(sid, 0)
        self.assertEqual(payload, b"hello")


class EndToEndTunnelTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.server_dir = os.path.join(self.tmp.name, "server")
        self.client_dir = os.path.join(self.tmp.name, "client")
        os.makedirs(self.server_dir)
        os.makedirs(self.client_dir)

        self.secret = generate_secret()
        self.cert_path = os.path.join(self.server_dir, "server.crt")
        self.key_path = os.path.join(self.server_dir, "server.key")
        self.pin = ensure_tls_cert(self.cert_path, self.key_path)

        # Mock local SSH server that counts connections and echoes data after banner
        self.target_connections = 0

        async def handle_target(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            self.target_connections += 1
            try:
                writer.write(b"SSH-2.0-MockTarget\r\n")
                await writer.drain()
                while True:
                    data = await reader.read(65536)
                    if not data:
                        break
                    writer.write(data)
                    await writer.drain()
            finally:
                writer.close()

        self.target_server = await asyncio.start_server(handle_target, "127.0.0.1", 0)
        self.target_port = self.target_server.sockets[0].getsockname()[1]

        self.tunnel_server = TunnelServer(
            control_host="127.0.0.1",
            control_port=0,
            bind_host="127.0.0.1",
            secret=self.secret,
            cert_path=self.cert_path,
            key_path=self.key_path,
            ports_file=os.path.join(self.server_dir, "ports.json"),
            status_file=os.path.join(self.server_dir, "status.json"),
            min_port=30000,
            max_port=40000,
        )
        await self.tunnel_server.start()
        self.control_port = self.tunnel_server.bound_control_port

    async def asyncTearDown(self) -> None:
        await self.tunnel_server.stop()
        self.target_server.close()
        await self.target_server.wait_closed()
        self.tmp.cleanup()

    async def test_multiplexed_streams_and_no_premature_target_connect(self) -> None:
        client = TunnelClient(
            vps_ip="127.0.0.1",
            control_port=self.control_port,
            secret=self.secret,
            client_id_file=os.path.join(self.client_dir, "client_id.txt"),
            status_file=os.path.join(self.client_dir, "status.json"),
            target_host="127.0.0.1",
            target_port=self.target_port,
            cert_pin=self.pin,
        )

        client_task = asyncio.create_task(client.run_once())
        try:
            for _ in range(50):
                if client.connected and client.assigned_port:
                    break
                await asyncio.sleep(0.05)

            self.assertTrue(client.connected)
            self.assertIsNotNone(client.assigned_port)
            # Crucial check: target SSH must NOT be connected while tunnel is idle!
            self.assertEqual(self.target_connections, 0)

            assigned_port = client.assigned_port
            assert assigned_port is not None

            async def run_one_admin(idx: int) -> None:
                r, w = await asyncio.open_connection("127.0.0.1", assigned_port)
                banner = await r.readexactly(len(b"SSH-2.0-MockTarget\r\n"))
                self.assertEqual(banner, b"SSH-2.0-MockTarget\r\n")
                # Payload > MAX_PAYLOAD_SIZE to exercise multi-frame chunking
                payload = (f"stream-{idx}-".encode() * 10000)[:100000]
                w.write(payload)
                await w.drain()
                echoed = await r.readexactly(len(payload))
                self.assertEqual(echoed, payload)
                w.close()
                await w.wait_closed()

            # Run 5 concurrent multiplexed sessions simultaneously
            await asyncio.gather(*(run_one_admin(i) for i in range(5)))
            self.assertEqual(self.target_connections, 5)
            # Control connection must still be alive after streams closed
            self.assertTrue(client.connected)
        finally:
            client_task.cancel()
            await asyncio.gather(client_task, return_exceptions=True)

    async def test_wrong_secret_and_wrong_pin_rejected(self) -> None:
        bad_pin_client = TunnelClient(
            vps_ip="127.0.0.1",
            control_port=self.control_port,
            secret=self.secret,
            client_id_file=os.path.join(self.client_dir, "id_bad_pin.txt"),
            status_file=os.path.join(self.client_dir, "status1.json"),
            target_host="127.0.0.1",
            target_port=self.target_port,
            cert_pin="00" * 32,
        )
        with self.assertRaises(SecurityError):
            await bad_pin_client.run_once()

        bad_sec_client = TunnelClient(
            vps_ip="127.0.0.1",
            control_port=self.control_port,
            secret="completely-wrong-secret-value",
            client_id_file=os.path.join(self.client_dir, "id_bad_sec.txt"),
            status_file=os.path.join(self.client_dir, "status2.json"),
            target_host="127.0.0.1",
            target_port=self.target_port,
            cert_pin=self.pin,
        )
        with self.assertRaises(SecurityError):
            await bad_sec_client.run_once()

    async def test_same_uuid_reconnect_reuses_port_cleanly(self) -> None:
        id_file = os.path.join(self.client_dir, "client_id.txt")
        c1 = TunnelClient(
            vps_ip="127.0.0.1",
            control_port=self.control_port,
            secret=self.secret,
            client_id_file=id_file,
            status_file=os.path.join(self.client_dir, "s1.json"),
            target_host="127.0.0.1",
            target_port=self.target_port,
            cert_pin=self.pin,
        )
        t1 = asyncio.create_task(c1.run_once())
        for _ in range(50):
            if c1.connected:
                break
            await asyncio.sleep(0.05)
        self.assertTrue(c1.connected)
        first_port = c1.assigned_port

        # Connect second client with same UUID while first is still open
        c2 = TunnelClient(
            vps_ip="127.0.0.1",
            control_port=self.control_port,
            secret=self.secret,
            client_id_file=id_file,
            status_file=os.path.join(self.client_dir, "s2.json"),
            target_host="127.0.0.1",
            target_port=self.target_port,
            cert_pin=self.pin,
        )
        t2 = asyncio.create_task(c2.run_once())
        try:
            for _ in range(50):
                if c2.connected:
                    break
                await asyncio.sleep(0.05)
            self.assertTrue(c2.connected)
            self.assertEqual(c2.assigned_port, first_port)

            # Verify tunnel works on c2
            r, w = await asyncio.open_connection("127.0.0.1", first_port)
            banner = await r.readexactly(len(b"SSH-2.0-MockTarget\r\n"))
            self.assertEqual(banner, b"SSH-2.0-MockTarget\r\n")
            w.close()
            await w.wait_closed()
        finally:
            t1.cancel()
            t2.cancel()
            await asyncio.gather(t1, t2, return_exceptions=True)

    async def test_target_refused_does_not_drop_control_tunnel(self) -> None:
        # Allocate a closed local port
        import socket as _sock

        s = _sock.socket(_sock.AF_INET, _sock.SOCK_STREAM)
        s.bind(("127.0.0.1", 0))
        closed_port = s.getsockname()[1]
        s.close()

        client = TunnelClient(
            vps_ip="127.0.0.1",
            control_port=self.control_port,
            secret=self.secret,
            client_id_file=os.path.join(self.client_dir, "id_refused.txt"),
            status_file=os.path.join(self.client_dir, "status_refused.json"),
            target_host="127.0.0.1",
            target_port=closed_port,
            cert_pin=self.pin,
        )
        t = asyncio.create_task(client.run_once())
        try:
            for _ in range(50):
                if client.connected and client.assigned_port:
                    break
                await asyncio.sleep(0.05)
            self.assertTrue(client.connected)
            assert client.assigned_port is not None

            # Admin connects when local target is down -> stream closes cleanly, control stays up
            r, w = await asyncio.open_connection("127.0.0.1", client.assigned_port)
            eof = await r.read(1024)
            self.assertEqual(eof, b"")
            w.close()
            await w.wait_closed()
            await asyncio.sleep(0.05)
            self.assertTrue(client.connected)
        finally:
            t.cancel()
            await asyncio.gather(t, return_exceptions=True)


if __name__ == "__main__":
    unittest.main()
