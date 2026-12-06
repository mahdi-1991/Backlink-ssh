"""Atomic, concurrency-safe persistence for UUID, port mappings, and live status."""

from __future__ import annotations

import json
import os
import random
import socket
import tempfile
import threading
import time
import uuid
from typing import Any, Dict, Iterable, Optional

from backlink.security import validate_uuid


def atomic_write_json(path: str, data: Any, mode: int = 0o600) -> None:
    """Atomically write JSON data to disk using temp file + fsync + os.replace."""
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, mode=0o700, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".tmp_", dir=parent)
    try:
        os.chmod(tmp_path, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, sort_keys=True)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, path)
    except Exception:
        if os.path.exists(tmp_path):
            os.unlink(tmp_path)
        raise


def get_or_create_client_uuid(client_id_file: str) -> str:
    """Read existing valid client UUID or generate and persist a new UUIDv4."""
    if os.path.exists(client_id_file):
        with open(client_id_file, "r", encoding="utf-8") as fh:
            raw = fh.read().strip()
        if raw:
            return validate_uuid(raw)

    new_id = str(uuid.uuid4())
    parent = os.path.dirname(os.path.abspath(client_id_file))
    os.makedirs(parent, mode=0o700, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".id_", dir=parent)
    try:
        os.chmod(tmp_path, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(new_id + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, client_id_file)
    except Exception:
        if os.path.exists(tmp_path):
            os.unlink(tmp_path)
        raise
    return new_id


class PortRegistry:
    """Concurrency-safe persistent UUID -> TCP port registry."""

    def __init__(self, ports_file: str, min_port: int = 10000, max_port: int = 60000) -> None:
        if not (1024 <= min_port <= max_port <= 65535):
            raise ValueError(f"Invalid port range: {min_port}-{max_port}")
        self.ports_file = ports_file
        self.min_port = min_port
        self.max_port = max_port
        self._lock = threading.Lock()
        self._ports: Dict[str, int] = {}
        self.load()

    def load(self) -> None:
        with self._lock:
            if not os.path.exists(self.ports_file):
                self._ports = {}
                return
            with open(self.ports_file, "r", encoding="utf-8") as fh:
                raw = json.load(fh)
            if not isinstance(raw, dict):
                raise ValueError("ports.json must contain a JSON object")
            cleaned: Dict[str, int] = {}
            for k, v in raw.items():
                uid = validate_uuid(str(k))
                port = int(v)
                if 1 <= port <= 65535:
                    cleaned[uid] = port
            self._ports = cleaned

    def _is_port_bindable(self, bind_host: str, port: int) -> bool:
        family = socket.AF_INET6 if ":" in bind_host else socket.AF_INET
        sock = socket.socket(family, socket.SOCK_STREAM)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind((bind_host, port))
            return True
        except OSError:
            return False
        finally:
            sock.close()

    def get_or_assign_port(
        self,
        client_uuid: str,
        bind_host: str = "127.0.0.1",
        active_ports: Optional[Iterable[int]] = None,
    ) -> int:
        """Return an existing port for client_uuid or allocate a new collision-free port."""
        uid = validate_uuid(client_uuid)
        busy = set(active_ports or ())

        with self._lock:
            if uid in self._ports:
                return self._ports[uid]

            reserved = set(self._ports.values()) | busy
            span = self.max_port - self.min_port + 1
            attempts = min(span, 1000)

            for _ in range(attempts):
                candidate = random.randint(self.min_port, self.max_port)
                if candidate in reserved:
                    continue
                if self._is_port_bindable(bind_host, candidate):
                    self._ports[uid] = candidate
                    atomic_write_json(self.ports_file, self._ports, mode=0o600)
                    return candidate

            # Deterministic fallback scan if random sampling was unlucky
            for candidate in range(self.min_port, self.max_port + 1):
                if candidate in reserved:
                    continue
                if self._is_port_bindable(bind_host, candidate):
                    self._ports[uid] = candidate
                    atomic_write_json(self.ports_file, self._ports, mode=0o600)
                    return candidate

        raise RuntimeError(f"No free ports available in range {self.min_port}-{self.max_port}")


class StatusStore:
    """Writes runtime status snapshots atomically for CLI inspection."""

    def __init__(self, status_file: str) -> None:
        self.status_file = status_file
        self._lock = threading.Lock()

    def write_server_status(
        self,
        sessions: list[Dict[str, Any]],
        control_port: int,
        bind_host: str,
        cert_pin: str,
    ) -> None:
        payload = {
            "mode": "server",
            "pid": os.getpid(),
            "timestamp": time.time(),
            "control_port": control_port,
            "bind_host": bind_host,
            "cert_pin": cert_pin,
            "sessions": sessions,
        }
        with self._lock:
            atomic_write_json(self.status_file, payload, mode=0o640)

    def write_client_status(
        self,
        vps_ip: str,
        control_port: int,
        client_uuid: str,
        connected: bool,
        assigned_port: Optional[int] = None,
        active_streams: int = 0,
        last_error: str = "",
    ) -> None:
        payload = {
            "mode": "client",
            "pid": os.getpid(),
            "timestamp": time.time(),
            "vps_ip": vps_ip,
            "control_port": control_port,
            "uuid": client_uuid,
            "connected": connected,
            "assigned_port": assigned_port,
            "active_streams": active_streams,
            "last_error": last_error,
        }
        with self._lock:
            atomic_write_json(self.status_file, payload, mode=0o640)
