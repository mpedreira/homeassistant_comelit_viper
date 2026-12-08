"""
Comelit VIPER asyncio client.
Port of madchicken/comelit-client (TypeScript) icona-bridge-client.ts

Protocol overview (TCP port 64100):
  Frame header: 00 06 [body_len LE2] [req_id LE2] 00 00   (8 bytes)
  Channel open/close frames: req_id=0 in header; req_id is embedded inside body
  JSON/binary frames: req_id != 0 in header

Channel open (createBinaryPacketFromStrings):
  body = [COMMAND LE2][seq LE2] | [info LE4][channel_bytes][req_id LE2][0x00][0x00] | optional([info2 LE4][extra_data][0x00][0x00])

Channel close (createBinaryPacketFromStrings with no strings):
  body = [END LE2][seq LE2]

Binary door packets (createBinaryPacketFromBuffers):
  req_id in header; body = raw buffers concatenated
"""

import asyncio
import json
import logging
import random
import struct
from dataclasses import dataclass
from typing import Optional

_LOGGER = logging.getLogger(__name__)

ICONA_BRIDGE_PORT = 64100
_HEADER_MAGIC = bytes([0x00, 0x06])
_NULL = bytes([0x00])
_MSG_COMMAND = 0xabcd
_MSG_END = 0x01ef
_CSP_RELEASE = 0x0E  # CSP message type byte (payload[1]); payload[2] = cause
# Other CSP message types (libvipcomelit.so csp_send_*)
_CSP_START = 0x01
_CSP_CAPAB = 0x03
_CSP_CONNECT = 0x0C
_CSP_MEDIAREQ = 0x11
# Video channel id used by the app on the tunnel ("RTPC" + "26").
# RTP video frames arrive with this value as req_id.
_VIDEO_CHANNEL_ID = struct.unpack("<H", b"26")[0]
_UNIT_CAPAB = 0x07  # AUDIO_DST | AUDIO_SRC | VIDEO_DST, as the app


def _logaddr(address: str) -> bytes:
    """10-byte CSP logical address: ASCII, zero padded."""
    raw = address.encode("ascii")[:10]
    return raw + bytes(10 - len(raw))


class _CtpConn:
    """Sequence state of one CTP connection we send data frames on."""

    def __init__(self, conn_id: int) -> None:
        rnd = random.SystemRandom()
        self.conn_id = conn_id
        self.seq = rnd.randint(0x01, 0xFD)
        self.ack = rnd.randint(0x01, 0xFD)
        self.first = True

    def matches(self, conn: int) -> bool:
        return conn in (self.conn_id, self.conn_id ^ 0x8000)


class ComelitError(Exception):
    """Base error for the Comelit VIPER client."""


class ComelitConnectionError(ComelitError):
    """The intercom could not be reached or the connection dropped."""


class ComelitAuthError(ComelitError):
    """The intercom rejected the user token."""


class ComelitProtocolError(ComelitError):
    """The intercom answered something unexpected."""


def _str_buf(s: str, null_terminated: bool = False) -> bytes:
    """Convert ASCII string to bytes, optionally null-terminated."""
    b = s.encode("ascii")
    return b + _NULL if null_terminated else b


def extract_door_config(config: dict) -> Optional[dict]:
    """
    Extract door parameters from a get-configuration response.

    Returns a dict with keys:
        vip_apt, vip_sub, door_apt, output_index
    or None if no door found.

    Tries opendoor-address-book first; falls back to
    entrance-address-book + opendoor-actions (e.g. Comelit MnWi).
    """
    vip = config.get("vip", {})
    vip_apt: str = vip.get("apt-address", "")
    vip_sub: int = vip.get("apt-subaddress", 0)
    params: dict = vip.get("user-parameters", {})

    # Primary source
    opendoor_book: list = params.get("opendoor-address-book", [])
    if opendoor_book:
        door = opendoor_book[0]
        return {
            "vip_apt": vip_apt,
            "vip_sub": vip_sub,
            "door_apt": door["apt-address"],
            "output_index": door["output-index"],
            "name": door.get("name", "Door"),
        }

    # Fallback: entrance-address-book + opendoor-actions
    entrance_book: list = params.get("entrance-address-book", [])
    opendoor_actions: list = params.get("opendoor-actions", [])
    if entrance_book and opendoor_actions:
        return {
            "vip_apt": vip_apt,
            "vip_sub": vip_sub,
            "door_apt": entrance_book[0]["apt-address"],
            "output_index": opendoor_actions[0].get("output-index", 1),
            "name": entrance_book[0].get("name", "Door"),
        }

    _LOGGER.error("No door configuration found in response")
    return None


@dataclass(frozen=True)
class CtpIds:
    """
    Identifiers used in the CTP frame header of one door-open session.

    CTP header (from libvipcomelit.so, Comelit app 7.5.2):
        [flags][0x18][conn_id BE2][our_seq][peer_seq][payload_len BE2]

    conn_a is the "registration" connection, conn_b the connection that
    carries the open-door command. Acks are derived from the intercom's
    own frames (see _ctp_ack_msg), not from these values.
    """

    conn_a: int
    seq_a: tuple[int, int]
    conn_b: int
    seq_b: tuple[int, int]

    @classmethod
    def fixed(cls) -> "CtpIds":
        """Values captured by comelit-client (used before v0.3)."""
        return cls(0x5C8B, (0x2B, 0x73), 0x70AB, (0x29, 0x9F))

    @classmethod
    def random(cls) -> "CtpIds":
        """Fresh identifiers per session, like the official app does."""
        rnd = random.SystemRandom()

        def conn(avoid: int = -1) -> int:
            while True:
                value = rnd.randint(0x0101, 0xFEFE)
                if value != avoid:
                    return value

        def seq() -> tuple[int, int]:
            return (rnd.randint(0x01, 0xFD), rnd.randint(0x01, 0xFD))

        conn_a = conn()
        return cls(conn_a, seq(), conn(avoid=conn_a), seq())


class IconaBridgeClient:
    """
    Async TCP client for the Comelit VIPER / ICONA bridge protocol.

    Typical usage:
        client = IconaBridgeClient("192.168.1.X")
        await client.connect()
        code = await client.authenticate("your-token")
        if code == 200:
            cfg = await client.get_config()
            door = extract_door_config(cfg)
            await client.open_door(**door)
        await client.disconnect()
    """

    def __init__(
        self,
        host: str,
        port: int = ICONA_BRIDGE_PORT,
        random_ctp_ids: bool = True,
    ) -> None:
        self._host = host
        self._port = port
        self._reader: Optional[asyncio.StreamReader] = None
        self._writer: Optional[asyncio.StreamWriter] = None
        self._req_id: int = 8000  # start at 8000 like the TypeScript reference
        # Random CTP connection ids / sequence numbers per session, like the
        # official app. Set False to use the fixed values from comelit-client.
        self._random_ctp_ids = random_ctp_ids

    # ------------------------------------------------------------------
    # Connection
    # ------------------------------------------------------------------

    async def connect(self) -> None:
        try:
            self._reader, self._writer = await asyncio.wait_for(
                asyncio.open_connection(self._host, self._port),
                timeout=5.0,
            )
        except asyncio.TimeoutError as exc:
            raise ComelitConnectionError(
                f"Intercom not reachable at {self._host}:{self._port} "
                "(timed out after 5 s). Check that it is powered on and "
                "connected to the network."
            ) from exc
        except OSError as exc:
            raise ComelitConnectionError(
                f"Intercom not reachable at {self._host}:{self._port}: {exc}"
            ) from exc
        _LOGGER.debug("Connected to %s:%d", self._host, self._port)

    async def disconnect(self) -> None:
        if self._writer:
            try:
                self._writer.close()
                await self._writer.wait_closed()
            except OSError:
                pass
        self._reader = None
        self._writer = None
        _LOGGER.debug("Disconnected")

    # ------------------------------------------------------------------
    # Low-level framing helpers
    # ------------------------------------------------------------------

    def _next_req_id(self) -> int:
        self._req_id += 1
        return self._req_id

    def _frame_header(self, body_len: int, req_id: int) -> bytes:
        """8-byte frame header: 00 06 [body_len LE2] [req_id LE2] 00 00"""
        return (
            _HEADER_MAGIC
            + struct.pack("<H", body_len)
            + struct.pack("<H", req_id)
            + bytes([0x00, 0x00])
        )

    def _make_channel_open_packet(
        self, req_id: int, channel: str, additional_data: Optional[str] = None
    ) -> bytes:
        """
        Build a channel-OPEN (COMMAND) packet.

        Mirrors createBinaryPacketFromStrings(req_id, seq=1, COMMAND, channel, additional_data).
        req_id is NOT placed in the header; it is embedded inside the channel-name message.
        """
        # magicNumber: [COMMAND LE2][seq=1 LE2]
        magic = struct.pack("<HH", _MSG_COMMAND, 1)

        # First string message (channel name) embeds req_id
        ch = channel.encode("ascii")
        id_bytes = struct.pack("<H", req_id)
        # content = channel_bytes + req_id(2) + null(1)
        content1 = ch + id_bytes + _NULL
        info1 = struct.pack("<I", len(ch) + 2 + 1)  # len + id(2) + null(1)

        if additional_data is not None:
            # When a second message follows, msg1 needs a trailing null as separator
            msg1 = info1 + content1 + _NULL
            ad = additional_data.encode("ascii")
            info2 = struct.pack("<I", len(ad) + 1)
            msg2 = info2 + ad + _NULL  # info + data + null terminator (no extra null)
            body = magic + msg1 + msg2
        else:
            # No additional message: no trailing null after content1
            msg1 = info1 + content1
            body = magic + msg1

        # Header: req_id = 0 (createBinaryPacketFromStrings does not set it)
        return (
            _HEADER_MAGIC
            + struct.pack("<H", len(body))
            + bytes([0x00, 0x00, 0x00, 0x00])
            + body
        )

    def _make_channel_close_packet(self, seq: int) -> bytes:
        """
        Build a channel-CLOSE (END) packet with given sequence number.

        Mirrors createBinaryPacketFromStrings(id, seq, END) with no string messages.
        """
        body = struct.pack("<HH", _MSG_END, seq)
        return (
            _HEADER_MAGIC
            + struct.pack("<H", len(body))
            + bytes([0x00, 0x00, 0x00, 0x00])
            + body
        )

    def _make_json_packet(self, req_id: int, data: dict) -> bytes:
        """Build a JSON packet. Mirrors createJSONPacket."""
        body = json.dumps(data, separators=(",", ":")).encode("ascii")
        return self._frame_header(len(body), req_id) + body

    def _make_binary_packet(self, req_id: int, *buffers: bytes) -> bytes:
        """Build a binary door packet. Mirrors createBinaryPacketFromBuffers."""
        body = b"".join(buffers)
        return self._frame_header(len(body), req_id) + body

    # ------------------------------------------------------------------
    # I/O
    # ------------------------------------------------------------------

    async def _write(self, data: bytes) -> None:
        if self._writer is None:
            raise ComelitConnectionError("Not connected to the intercom")
        try:
            self._writer.write(data)
            await self._writer.drain()
        except OSError as exc:
            raise ComelitConnectionError(
                f"Connection to {self._host}:{self._port} lost: {exc}"
            ) from exc

    async def _read_response(
        self, timeout: float = 5.0, silent: bool = False
    ) -> Optional[dict]:
        """Read one frame from the server and decode it."""
        if self._reader is None:
            raise ComelitConnectionError("Not connected to the intercom")
        try:
            header = await asyncio.wait_for(
                self._reader.readexactly(8), timeout=timeout
            )
        except (asyncio.TimeoutError, asyncio.IncompleteReadError, OSError) as exc:
            if silent:
                _LOGGER.debug("Read header (optional): %s", exc)
            else:
                _LOGGER.warning("Read header error: %s", exc)
            return None

        body_len = struct.unpack_from("<H", header, 2)[0]
        # bytes 4-7: req_id (read as 4 bytes LE; high 2 bytes are usually 0)
        req_id = struct.unpack_from("<I", header, 4)[0]

        body = b""
        if body_len > 0:
            try:
                body = await asyncio.wait_for(
                    self._reader.readexactly(body_len), timeout=max(timeout, 5.0)
                )
            except (asyncio.TimeoutError, asyncio.IncompleteReadError, OSError) as exc:
                _LOGGER.warning("Read body error: %s", exc)
                return None

        return self._decode_response(req_id, body)

    def _decode_response(self, req_id: int, body: bytes) -> dict:
        """
        Decode a server frame.

        req_id == 0  → binary channel response (COMMAND/END); body starts with [type LE2][seq LE2]
        req_id != 0 and body[0] == '{' → JSON response
        req_id != 0 otherwise → binary door ack
        """
        if req_id == 0:
            if len(body) < 4:
                return {"type": "binary", "msg_type": 0, "seq": 0}
            msg_type = struct.unpack_from("<H", body, 0)[0]
            seq = struct.unpack_from("<H", body, 2)[0]
            return {"type": "binary", "msg_type": msg_type, "seq": seq}

        if body and body[0] == 0x7B:  # ASCII '{'
            try:
                return {
                    "type": "json",
                    "req_id": req_id,
                    "data": json.loads(body.decode("utf-8")),
                }
            except json.JSONDecodeError as exc:
                _LOGGER.warning("JSON decode error: %s", exc)

        # Binary door ack (type byte at body[1])
        return {"type": "binary_ack", "req_id": req_id, "body": body}

    # ------------------------------------------------------------------
    # Channel management
    # ------------------------------------------------------------------

    async def _open_channel(
        self, channel: str, additional_data: Optional[str] = None
    ) -> int:
        """
        Open a protocol channel.

        Returns the req_id assigned to this channel.
        Raises ComelitConnectionError / ComelitProtocolError if the server doesn't confirm.
        """
        req_id = self._next_req_id()
        pkt = self._make_channel_open_packet(req_id, channel, additional_data)
        await self._write(pkt)
        resp = await self._read_response()
        if resp and resp.get("type") == "binary" and resp.get("seq") == 2:
            _LOGGER.debug("Channel %s opened (req_id=%d)", channel, req_id)
            return req_id
        if resp is None:
            raise ComelitConnectionError(
                f"Intercom at {self._host}:{self._port} did not answer when "
                f"opening channel {channel}"
            )
        raise ComelitProtocolError(
            f"Failed to open channel {channel}: unexpected response {resp}"
        )

    async def _close_channel(self, current_seq: int) -> None:
        """
        Close the currently active channel.

        current_seq is 2 after a fresh channel open.
        Sends END with seq=current_seq+1 and expects seq=current_seq+2 back.
        """
        close_seq = current_seq + 1
        pkt = self._make_channel_close_packet(close_seq)
        await self._write(pkt)
        resp = await self._read_response()
        expected = close_seq + 1
        if resp and resp.get("seq") == expected:
            _LOGGER.debug("Channel closed (seq=%d)", close_seq)
        else:
            _LOGGER.warning(
                "Unexpected close response: %s (expected seq=%d)", resp, expected
            )

    # ------------------------------------------------------------------
    # High-level operations
    # ------------------------------------------------------------------

    async def authenticate(self, token: str) -> int:
        """
        Authenticate with the device using a user token.

        Returns response-code (200 = success).
        Raises ComelitConnectionError / ComelitProtocolError on transport errors.
        """
        req_id = await self._open_channel("UAUT")
        msg = {
            "message": "access",
            "user-token": token,
            "message-type": "request",
            "message-id": 2,  # ViperChannelType.UAUT
        }
        await self._write(self._make_json_packet(req_id, msg))
        resp = await self._read_response()
        if resp and resp.get("type") == "json":
            code: int = resp["data"].get("response-code", 500)
            await self._close_channel(current_seq=2)
            _LOGGER.debug("Auth response code: %d", code)
            return code
        raise ComelitProtocolError(f"Auth: unexpected response: {resp}")

    async def get_config(self) -> Optional[dict]:
        """
        Request full device configuration (addressbooks=all).

        Returns the parsed JSON response dict.
        Raises ComelitProtocolError if the answer is not a JSON configuration.
        """
        req_id = await self._open_channel("UCFG")
        msg = {
            "message": "get-configuration",
            "addressbooks": "all",
            "message-type": "request",
            "message-id": 3,  # ViperChannelType.UCFG
        }
        await self._write(self._make_json_packet(req_id, msg))
        resp = await self._read_response()
        if resp and resp.get("type") == "json":
            await self._close_channel(current_seq=2)
            return resp["data"]
        raise ComelitProtocolError(f"get_config: unexpected response: {resp}")

    # ------------------------------------------------------------------
    # Binary door message builders
    # ------------------------------------------------------------------

    def _unknown_open_door_msg(
        self, req_id: int, vip_apt: str, vip_sub: int, ids: CtpIds
    ) -> bytes:
        """
        CTPP channel init message (getUnknownOpenDoorMessage in TypeScript).
        Sent once after opening the CTPP channel.
        """
        apt_sub = f"{vip_apt}{vip_sub}"
        return self._make_binary_packet(
            req_id,
            bytes([0xC0, 0x18]) + struct.pack(">H", ids.conn_a),
            bytes([ids.seq_a[0], ids.seq_a[1], 0x00, 0x11]),
            bytes([0x00, 0x40, 0xAC, 0x23]),
            _str_buf(apt_sub, null_terminated=True),
            bytes([0x10, 0x0E]),
            bytes([0x00, 0x00, 0x00, 0x00]),
            bytes([0xFF, 0xFF, 0xFF, 0xFF]),
            _str_buf(apt_sub, null_terminated=True),
            _str_buf(vip_apt, null_terminated=True),
            _NULL,
        )

    @staticmethod
    def _parse_ctp(body: bytes) -> Optional[dict]:
        """
        Parse a CTP frame carried on the CTPP channel.

        Layout (libvipcomelit.so, Comelit app 7.5.2):
          [flags][0x18][conn BE2][seq][ack][len BE2][payload][pad to 4]
          [FF FF FF FF][addr1 (10)][addr2 (10)]

        flags 0x40 = frame carries data (must be acknowledged),
        0x80 = first frame of a connection. The intercom answers on our
        connection id with bit 15 toggled.
        """
        if len(body) < 8 or body[1] != 0x18:
            return None
        length = struct.unpack_from(">H", body, 6)[0]
        tail = 8 + length + (-length % 4)
        if len(body) < tail + 4 + 20 or body[tail:tail + 4] != b"\xff\xff\xff\xff":
            return None
        return {
            "flags": body[0],
            "conn": struct.unpack_from(">H", body, 2)[0],
            "seq": body[4],
            "ack": body[5],
            "payload": body[8:8 + length],
            "addr1": body[tail + 4:tail + 14],
            "addr2": body[tail + 14:tail + 24],
        }

    def _ctp_ack_msg(self, req_id: int, our_conn: int, rx: dict) -> bytes:
        """
        Acknowledge a CTP data frame, the way the official app does:
        flags 0x00, our connection id, seq = what the peer expects next
        from us, ack = peer seq + 1, no payload, addresses swapped.
        """
        return self._make_binary_packet(
            req_id,
            bytes([0x00, 0x18]),
            struct.pack(">H", our_conn),
            bytes([rx["ack"], (rx["seq"] + 1) & 0xFF, 0x00, 0x00]),
            b"\xff\xff\xff\xff",
            rx["addr2"],
            rx["addr1"],
        )

    def _init_open_door_msg(
        self,
        req_id: int,
        vip_apt: str,
        door_apt: str,
        output_index: int,
        ids: CtpIds,
    ) -> bytes:
        """
        Door-open init message (getInitOpenDoorMessage in TypeScript).
        """
        return self._make_binary_packet(
            req_id,
            bytes([0xC0, 0x18]) + struct.pack(">H", ids.conn_b),
            bytes([ids.seq_b[0], ids.seq_b[1], 0x00, 0x0D]),
            bytes([0x00, 0x2D]),
            _str_buf(door_apt, null_terminated=True),
            _NULL,
            bytes([output_index, 0x00, 0x00, 0x00]),
            bytes([0xFF, 0xFF, 0xFF, 0xFF]),
            _str_buf(f"{vip_apt}{output_index}", null_terminated=True),
            _str_buf(door_apt, null_terminated=True),
            _NULL,
        )

    # ------------------------------------------------------------------
    # Door open
    # ------------------------------------------------------------------

    async def _ctp_exchange(
        self,
        req_id: int,
        our_conns: tuple[int, ...],
        step: str,
        deadline: float,
        quiet: float,
        data_frames: Optional[list] = None,
    ) -> int:
        """
        Read CTP frames until `deadline` seconds pass, or until a data frame
        has been acknowledged and nothing else arrives for `quiet` seconds.
        Every data frame addressed to one of our connections is acknowledged
        and, if data_frames is given, appended to it as (our_conn, frame).
        Returns the number of frames received.
        """
        loop = asyncio.get_running_loop()
        end = loop.time() + deadline
        received = 0
        acked = False
        while True:
            remaining = end - loop.time()
            if remaining <= 0:
                break
            timeout = min(remaining, quiet) if acked else remaining
            resp = await self._read_response(timeout=timeout, silent=True)
            if resp is None:
                break
            received += 1
            rx = self._parse_ctp(resp.get("body", b""))
            _LOGGER.debug("open_door %s frame: %s", step, rx or resp)
            if rx is None or not rx["flags"] & 0x40:
                continue
            conn = next(
                (c for c in our_conns if rx["conn"] in (c, c ^ 0x8000)), None
            )
            if conn is None:
                _LOGGER.debug("Ignoring data frame for unknown conn %04x", rx["conn"])
                continue
            await self._write(self._ctp_ack_msg(req_id, conn, rx))
            acked = True
            if data_frames is not None:
                data_frames.append((conn, rx))
        return received

    async def open_door(
        self,
        vip_apt: str,
        vip_sub: int,
        door_apt: str,
        output_index: int,
        **_kwargs,
    ) -> int:
        """
        Open a door using the CTPP binary protocol.

        Returns the number of frames the intercom sent back during the
        sequence.

        The intercom closes the open-door command with a CSP RELEASE
        (payload 00 0E <cause>), as handled by opendoor_run() in the official
        app. cause 0 means the command was accepted; any other cause raises
        ComelitProtocolError. If no RELEASE arrives, a warning is logged.

        Sequence (matches the official app's CTP handling):
          1. Open CTPP channel with additionalData = vip_apt + str(vip_sub)
          2. Register on connection A; ack the intercom's data reply
          3. Send the open-door command (CSP 0x2D) on connection B
          4. Ack whatever the intercom answers on A or B
          5. Disconnect (channel not explicitly closed, like the TS reference)
        """
        additional = f"{vip_apt}{vip_sub}"
        ids = CtpIds.random() if self._random_ctp_ids else CtpIds.fixed()
        _LOGGER.debug("CTP ids for this session: %s", ids)
        ctpp_id = await self._open_channel("CTPP", additional)
        conns = (ids.conn_a, ids.conn_b)

        # Step 2: registration on connection A
        await self._write(self._unknown_open_door_msg(ctpp_id, vip_apt, vip_sub, ids))
        received = await self._ctp_exchange(
            ctpp_id, conns, "register", deadline=2.0, quiet=0.0
        )

        # Step 3: open-door command on connection B
        await self._write(
            self._init_open_door_msg(ctpp_id, vip_apt, door_apt, output_index, ids)
        )
        # Step 4
        door_frames: list = []
        received += await self._ctp_exchange(
            ctpp_id, conns, "open", deadline=3.0, quiet=0.5, data_frames=door_frames
        )
        release_cause = next(
            (
                rx["payload"][2]
                for conn, rx in door_frames
                if conn == ids.conn_b
                and len(rx["payload"]) >= 3
                and rx["payload"][1] == _CSP_RELEASE
            ),
            None,
        )

        if release_cause is not None and release_cause != 0:
            raise ComelitProtocolError(
                f"Intercom refused to open door {door_apt} output "
                f"{output_index} (release cause 0x{release_cause:02x})"
            )
        if release_cause == 0:
            _LOGGER.info(
                "Door opened: intercom confirmed (door_apt=%s output_index=%d)",
                door_apt,
                output_index,
            )
        else:
            _LOGGER.warning(
                "Door open command sent (door_apt=%s output_index=%d) but the "
                "intercom did not confirm it (%d frame(s) received); the door "
                "may not have opened",
                door_apt,
                output_index,
                received,
            )
        # Do NOT close CTPP channel explicitly (matches TypeScript reference behaviour)
        return received

    # ------------------------------------------------------------------
    # Video capture
    # ------------------------------------------------------------------

    def _ctp_data_msg(
        self, req_id: int, conn: _CtpConn, payload: bytes, src: bytes, dst: bytes
    ) -> bytes:
        """CTP data frame (flags 0xC0 for the first frame, 0x40 afterwards)."""
        flags = 0xC0 if conn.first else 0x40
        conn.first = False
        frame = (
            bytes([flags, 0x18])
            + struct.pack(">H", conn.conn_id)
            + bytes([conn.seq, conn.ack])
            + struct.pack(">H", len(payload))
            + payload
            + bytes(-len(payload) % 4)
            + b"\xff\xff\xff\xff"
            + src
            + dst
        )
        conn.seq = (conn.seq + 1) & 0xFF
        return self._make_binary_packet(req_id, frame)

    @staticmethod
    def _video_mediareq(width: int, height: int, fps: int) -> bytes:
        """CSP MEDIAREQ for video on channel "26" (csp_send_mediareq26)."""
        return (
            bytes([0x00, _CSP_MEDIAREQ, 0x14, 0x32])
            + bytes(4)
            + b"26"
            + b"\xff\xff"
            + bytes(4)
            + struct.pack("<HHHH", width, height, width, height)
            + bytes([fps, 0x00])
        )

    async def capture_video(
        self,
        vip_apt: str,
        vip_sub: int,
        door_apt: str,
        mode: str = "self",
        duration: float = 3.0,
        wait_call: float = 20.0,
        width: int = 800,
        height: int = 480,
        fps: int = 16,
        **_kwargs,
    ) -> list[bytes]:
        """
        Receive RTP/H.264 video from the entrance panel and return the packets.

        mode="self": self-ignition. Place a camera call to the panel
            (CSP START40, as the official app's "view camera"), wait for
            CONNECT, request video, then RELEASE. Works when nobody is calling.
        mode="ring" (experimental, not yet verified with a real call):
            wait up to `wait_call` seconds for the panel's incoming
            call (CSP START on a new connection) and request video on it
            without answering, so the other monitors/phones keep ringing.

        Raises ComelitProtocolError if the panel refuses or sends no video.
        """
        if mode not in ("self", "ring"):
            raise ValueError(f"unknown capture mode {mode!r}")

        me = _logaddr(f"{vip_apt}{vip_sub}")
        panel = _logaddr(door_apt)
        ids = CtpIds.random() if self._random_ctp_ids else CtpIds.fixed()
        ctpp_id = await self._open_channel("CTPP", f"{vip_apt}{vip_sub}")

        # Register on connection A (same as open_door)
        await self._write(self._unknown_open_door_msg(ctpp_id, vip_apt, vip_sub, ids))
        await self._ctp_exchange(
            ctpp_id, (ids.conn_a,), "register", deadline=2.0, quiet=0.0
        )

        loop = asyncio.get_running_loop()
        call: Optional[_CtpConn] = None
        if mode == "self":
            call = _CtpConn(ids.conn_b & 0x7FFF)
            start = (
                bytes([0x00, _CSP_START])
                + me
                + panel
                + bytes([0x01, 0x20])
                + struct.pack("<I", random.getrandbits(32))
                + me
                + bytes([_UNIT_CAPAB, 0x00])
            )
            await self._write(self._ctp_data_msg(ctpp_id, call, start, me, panel))
            connect_deadline = loop.time() + 6.0
        else:
            connect_deadline = loop.time() + wait_call

        packets: list[bytes] = []
        video_requested = False
        video_deadline: Optional[float] = None
        released: Optional[int] = None

        async def request_video() -> None:
            nonlocal video_requested, video_deadline
            video_requested = True
            await self._write(self._make_channel_open_packet(_VIDEO_CHANNEL_ID, "RTPC"))
            await self._write(
                self._ctp_data_msg(
                    ctpp_id, call, self._video_mediareq(width, height, fps), me, panel
                )
            )
            video_deadline = loop.time() + duration + 1.0

        try:
            while True:
                end = video_deadline if video_deadline else connect_deadline
                remaining = end - loop.time()
                if remaining <= 0:
                    break
                resp = await self._read_response(timeout=min(remaining, 1.0), silent=True)
                if resp is None:
                    continue
                if resp.get("req_id") == _VIDEO_CHANNEL_ID and resp.get("body"):
                    packets.append(resp["body"])
                    continue
                rx = self._parse_ctp(resp.get("body", b""))
                if rx is None:
                    continue
                payload = rx["payload"]
                if not rx["flags"] & 0x40:
                    continue  # pure ack

                if call is None and len(payload) > 1 and payload[1] == _CSP_START:
                    # Incoming call from the panel (ring mode): reply on its conn
                    call = _CtpConn(rx["conn"])
                    call.first = False
                    panel = rx["addr1"]  # the calling panel
                    _LOGGER.debug("Incoming call on conn %04x: %s", rx["conn"], payload.hex())

                target = None
                if call is not None and call.matches(rx["conn"]):
                    target = call
                    call.ack = (rx["seq"] + 1) & 0xFF
                    call.seq = rx["ack"]
                    await self._write(self._ctp_ack_msg(ctpp_id, call.conn_id, rx))
                elif rx["conn"] in (ids.conn_a, ids.conn_a ^ 0x8000):
                    await self._write(self._ctp_ack_msg(ctpp_id, ids.conn_a, rx))
                    continue
                else:
                    continue

                kind = payload[1] if len(payload) > 1 else None
                _LOGGER.debug("capture %s: CSP %s %s", mode, kind, payload.hex())
                if kind == _CSP_RELEASE:
                    released = payload[2] if len(payload) > 2 else 0
                    break
                if target is not None and not video_requested:
                    if mode == "self" and kind == _CSP_CONNECT:
                        await request_video()
                    elif mode == "ring" and kind == _CSP_START:
                        capab = bytes([0x00, _CSP_CAPAB, _UNIT_CAPAB, 0x00]) + bytes(4)
                        await self._write(
                            self._ctp_data_msg(ctpp_id, call, capab, me, panel)
                        )
                        await request_video()
        finally:
            if call is not None and released is None and mode == "self":
                try:
                    await self._write(
                        self._ctp_data_msg(
                            ctpp_id, call, bytes([0x00, _CSP_RELEASE, 0x00]), me, panel
                        )
                    )
                    await self._ctp_exchange(
                        ctpp_id, (call.conn_id,), "release", deadline=1.0, quiet=0.3
                    )
                except ComelitError:
                    pass

        if not packets:
            if call is None:
                raise ComelitProtocolError(
                    "No incoming call from the entrance panel "
                    f"within {wait_call:.0f} s"
                )
            if released is not None:
                raise ComelitProtocolError(
                    f"Entrance panel ended the call (release cause 0x{released:02x}) "
                    "before sending video"
                )
            raise ComelitProtocolError("Entrance panel sent no video")
        _LOGGER.info("Captured %d video packets (%s mode)", len(packets), mode)
        return packets
