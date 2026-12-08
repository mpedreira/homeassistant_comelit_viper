"""RTP/H.264 helpers for Comelit VIPER video (stdlib + ffmpeg binary)."""
from __future__ import annotations

import asyncio
import logging
import struct

_LOGGER = logging.getLogger(__name__)

_START = b"\x00\x00\x00\x01"


def rtp_to_h264(packets: list[bytes]) -> bytes:
    """Depacketize RTP H.264 (RFC 6184: single NAL, STAP-A, FU-A) to Annex-B."""
    out = bytearray()
    for rtp in packets:
        if len(rtp) < 13 or (rtp[0] & 0xC0) != 0x80:
            continue
        header = 12 + (rtp[0] & 0x0F) * 4
        if rtp[0] & 0x10 and len(rtp) >= header + 4:  # header extension
            header += 4 + 4 * struct.unpack_from(">H", rtp, header + 2)[0]
        payload = rtp[header:]
        if rtp[0] & 0x20 and payload:  # padding
            payload = payload[: -payload[-1]]
        if not payload:
            continue
        nal_type = payload[0] & 0x1F
        if 1 <= nal_type <= 23:
            out += _START + payload
        elif nal_type == 24:  # STAP-A
            i = 1
            while i + 2 <= len(payload):
                size = struct.unpack_from(">H", payload, i)[0]
                i += 2
                out += _START + payload[i : i + size]
                i += size
        elif nal_type == 28 and len(payload) > 2:  # FU-A
            fu = payload[1]
            if fu & 0x80:
                out += _START + bytes([(payload[0] & 0xE0) | (fu & 0x1F)])
            out += payload[2:]
    return bytes(out)


async def _ffmpeg(binary: str, args: list[str], data: bytes) -> None:
    proc = await asyncio.create_subprocess_exec(
        binary,
        "-hide_banner",
        "-loglevel",
        "error",
        "-y",
        *args,
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.DEVNULL,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        _, err = await asyncio.wait_for(proc.communicate(data), timeout=30)
    except asyncio.TimeoutError:
        proc.kill()
        raise RuntimeError("ffmpeg timed out") from None
    if proc.returncode != 0:
        raise RuntimeError(f"ffmpeg failed: {err.decode(errors='replace')[-500:]}")
    if err:
        _LOGGER.debug("ffmpeg: %s", err.decode(errors="replace")[-500:])


async def h264_to_jpeg(binary: str, h264: bytes, path: str, skip_frames: int = 10) -> None:
    """Write one JPEG. The first frames often arrive damaged, so skip a few."""
    await _ffmpeg(
        binary,
        [
            "-f", "h264", "-i", "pipe:0",
            "-vf", f"select=gte(n\\,{skip_frames})",
            "-frames:v", "1", "-update", "1", "-q:v", "2", path,
        ],
        h264,
    )


async def h264_to_mp4(binary: str, h264: bytes, path: str, fps: int) -> None:
    """Wrap the raw stream in an MP4 (no re-encoding)."""
    await _ffmpeg(
        binary,
        ["-f", "h264", "-framerate", str(fps), "-i", "pipe:0", "-c", "copy",
         "-movflags", "+faststart", path],
        h264,
    )
