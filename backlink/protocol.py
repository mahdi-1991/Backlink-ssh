"""Binary multiplexed framing protocol over asyncio streams."""

from __future__ import annotations

import asyncio
import json
import struct
from enum import IntEnum
from typing import Any, Dict, Tuple

# Header: frame_type (1B), stream_id (4B), payload_length (4B)
HEADER_STRUCT = struct.Struct(">BII")
HEADER_SIZE = HEADER_STRUCT.size
MAX_PAYLOAD_SIZE = 64 * 1024  # 64 KiB cap per frame
PROTOCOL_VERSION = 1

HEARTBEAT_INTERVAL = 20.0
HEARTBEAT_TIMEOUT = 15.0
HANDSHAKE_TIMEOUT = 10.0
STREAM_OPEN_TIMEOUT = 10.0
MAX_STREAMS_PER_SESSION = 64
STREAM_QUEUE_SIZE = 64


class FrameType(IntEnum):
    AUTH_CHALLENGE = 0x01
    AUTH_RESPONSE = 0x02
    AUTH_OK = 0x03
    AUTH_ERR = 0x04
    PING = 0x05
    PONG = 0x06

    STREAM_OPEN = 0x10
    STREAM_OPEN_OK = 0x11
    STREAM_DATA = 0x12
    STREAM_CLOSE = 0x13


class ProtocolError(Exception):
    """Raised when malformed or oversized protocol frames are received."""


async def write_frame(
    writer: asyncio.StreamWriter,
    write_lock: asyncio.Lock,
    frame_type: FrameType,
    stream_id: int = 0,
    payload: bytes = b"",
) -> None:
    """Serialize and send a single protocol frame safely under a lock."""
    if len(payload) > MAX_PAYLOAD_SIZE:
        raise ProtocolError(f"Payload too large: {len(payload)} bytes")

    header = HEADER_STRUCT.pack(int(frame_type), stream_id, len(payload))
    async with write_lock:
        writer.write(header + payload)
        await writer.drain()


async def write_json_frame(
    writer: asyncio.StreamWriter,
    write_lock: asyncio.Lock,
    frame_type: FrameType,
    data: Dict[str, Any],
    stream_id: int = 0,
) -> None:
    """Serialize a JSON object and send it as a protocol frame."""
    payload = json.dumps(data, separators=(",", ":")).encode("utf-8")
    await write_frame(writer, write_lock, frame_type, stream_id=stream_id, payload=payload)


async def read_frame(reader: asyncio.StreamReader) -> Tuple[FrameType, int, bytes]:
    """Read and validate a single protocol frame from an asyncio StreamReader."""
    header_bytes = await reader.readexactly(HEADER_SIZE)
    raw_type, stream_id, length = HEADER_STRUCT.unpack(header_bytes)

    try:
        frame_type = FrameType(raw_type)
    except ValueError as exc:
        raise ProtocolError(f"Unknown frame type: {raw_type:#x}") from exc

    if length > MAX_PAYLOAD_SIZE:
        raise ProtocolError(f"Frame payload exceeds limit: {length} > {MAX_PAYLOAD_SIZE}")

    payload = await reader.readexactly(length) if length > 0 else b""
    return frame_type, stream_id, payload


def decode_json_payload(payload: bytes) -> Dict[str, Any]:
    """Decode UTF-8 JSON object payload safely."""
    try:
        obj = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ProtocolError("Invalid JSON payload") from exc
    if not isinstance(obj, dict):
        raise ProtocolError("Expected JSON object payload")
    return obj


async def safe_close_writer(writer: asyncio.StreamWriter) -> None:
    """Close an asyncio StreamWriter without raising connection errors."""
    if writer.is_closing():
        return
    writer.close()
    try:
        await asyncio.wait_for(writer.wait_closed(), timeout=2.0)
    except Exception:
        pass
