"""Coordinator for Comelit VIPER."""
from __future__ import annotations

import asyncio
import logging
import os
from dataclasses import dataclass
from datetime import datetime
from typing import Callable, Optional

from homeassistant.config_entries import ConfigEntry
from homeassistant.const import CONF_HOST, CONF_PORT
from homeassistant.core import HomeAssistant, callback
from homeassistant.util import dt as dt_util

from .client import (
    ComelitAuthError,
    ComelitError,
    ComelitProtocolError,
    IconaBridgeClient,
    extract_door_config,
)
from .const import (
    CONF_TOKEN,
    EVENT_SNAPSHOT_FAILED,
    EVENT_SNAPSHOT_READY,
    MODE_AUTO,
    MODE_RING,
    MODE_SELF,
)
from .media import h264_to_jpeg, h264_to_mp4, rtp_to_h264

_LOGGER = logging.getLogger(__name__)

VIDEO_FPS = 16


@dataclass
class Snapshot:
    """Result of one capture."""

    media_path: str
    clip_path: Optional[str]
    mode: str
    door: str
    image: bytes
    taken_at: datetime


class ComelitViperCoordinator:
    """
    Manages connection state and exposes the intercom actions.

    The coordinator reconnects on every action (matches the TypeScript CLI
    behaviour). The door configuration is fetched once and cached.
    A lock serialises actions so two of them never run two sessions against
    the intercom at the same time.
    """

    def __init__(self, hass: HomeAssistant, entry: ConfigEntry) -> None:
        self.hass = hass
        self.entry_id = entry.entry_id
        self.host: str = entry.data[CONF_HOST]
        self.port: int = entry.data[CONF_PORT]
        self.token: str = entry.data[CONF_TOKEN]
        self._door_config: Optional[dict] = None
        self._lock = asyncio.Lock()
        self.last_snapshot: Optional[Snapshot] = None
        self._listeners: list[Callable[[], None]] = []

    # ------------------------------------------------------------------
    # Listeners (image entity)
    # ------------------------------------------------------------------

    @callback
    def async_add_listener(self, update: Callable[[], None]) -> Callable[[], None]:
        self._listeners.append(update)

        @callback
        def remove() -> None:
            self._listeners.remove(update)

        return remove

    # ------------------------------------------------------------------
    # Session helper
    # ------------------------------------------------------------------

    async def _session(self, action):
        """Connect, authenticate, load door config and run `action(client, door)`."""
        async with self._lock:
            client = IconaBridgeClient(self.host, self.port)
            try:
                await client.connect()

                code = await client.authenticate(self.token)
                if code != 200:
                    raise ComelitAuthError(
                        f"Intercom rejected the user token (code={code})"
                    )

                if self._door_config is None:
                    cfg = await client.get_config()
                    self._door_config = extract_door_config(cfg)
                    if self._door_config is None:
                        raise ComelitProtocolError(
                            "No door found in device configuration. "
                            "Check that the intercom has entrance or opendoor entries."
                        )
                    _LOGGER.info("Door config cached: %s", self._door_config)

                return await action(client, self._door_config)

            except ComelitError:
                # Invalidate cached config so next action re-fetches it
                self._door_config = None
                raise
            except Exception as exc:
                self._door_config = None
                raise ComelitProtocolError(f"Unexpected error: {exc!r}") from exc
            finally:
                await client.disconnect()

    # ------------------------------------------------------------------
    # Actions
    # ------------------------------------------------------------------

    async def async_open_door(self) -> None:
        """Connect, authenticate, and open the door.

        Raises ComelitError subclasses with a human-readable message.
        """

        async def action(client: IconaBridgeClient, door: dict) -> None:
            await client.open_door(**door)

        await self._session(action)

    async def async_snapshot(
        self,
        mode: str = MODE_AUTO,
        duration: float = 3.0,
        clip: bool = False,
        wait_call: float = 20.0,
    ) -> Snapshot:
        """Capture a JPEG (and optionally an MP4 clip) from the entrance panel.

        mode "self": turn the panel camera on (nobody needs to ring).
        mode "ring": take the video of the call that is ringing, without
            answering it.
        mode "auto": "self" first; if the panel refuses (for example because
            it is busy with a call), fall back to "ring".

        Fires EVENT_SNAPSHOT_READY on success and EVENT_SNAPSHOT_FAILED on error.
        """
        modes = [MODE_SELF, MODE_RING] if mode == MODE_AUTO else [mode]
        try:
            packets, used = await self._capture(modes, duration, wait_call)
            snapshot = await self._store(packets, used, clip)
        except ComelitError as exc:
            self.hass.bus.async_fire(
                EVENT_SNAPSHOT_FAILED,
                {"entry_id": self.entry_id, "mode": mode, "error": str(exc)},
            )
            raise

        self.last_snapshot = snapshot
        for update in list(self._listeners):
            update()
        self.hass.bus.async_fire(
            EVENT_SNAPSHOT_READY,
            {
                "entry_id": self.entry_id,
                "mode": snapshot.mode,
                "door": snapshot.door,
                "media_path": snapshot.media_path,
                "clip_path": snapshot.clip_path,
                "taken_at": snapshot.taken_at.isoformat(),
            },
        )
        return snapshot

    async def _capture(
        self, modes: list[str], duration: float, wait_call: float
    ) -> tuple[list[bytes], str]:
        last_error: Optional[ComelitError] = None
        for current in modes:

            async def action(client: IconaBridgeClient, door: dict, m=current):
                return await client.capture_video(
                    **door, mode=m, duration=duration, wait_call=wait_call
                )

            try:
                packets = await self._session(action)
                return packets, current
            except ComelitProtocolError as exc:
                _LOGGER.info("Capture in %s mode failed: %s", current, exc)
                last_error = exc
        assert last_error is not None
        raise last_error

    async def _store(self, packets: list[bytes], mode: str, clip: bool) -> Snapshot:
        h264 = rtp_to_h264(packets)
        if not h264:
            raise ComelitProtocolError("Received video could not be decoded")

        folder = os.path.join(
            self.hass.config.media_dirs.get("local", self.hass.config.path("media")),
            "comelit",
        )
        taken_at = dt_util.now()
        stamp = taken_at.strftime("%Y%m%d_%H%M%S")
        jpg = os.path.join(folder, f"comelit_{stamp}.jpg")
        mp4 = os.path.join(folder, f"comelit_{stamp}.mp4") if clip else None

        await self.hass.async_add_executor_job(
            lambda: os.makedirs(folder, exist_ok=True)
        )
        binary = _ffmpeg_binary(self.hass)
        try:
            await h264_to_jpeg(binary, h264, jpg)
            if mp4:
                await h264_to_mp4(binary, h264, mp4, VIDEO_FPS)
        except (OSError, RuntimeError) as exc:
            raise ComelitProtocolError(f"Could not convert video: {exc}") from exc

        image = await self.hass.async_add_executor_job(_read_and_link, jpg, folder)
        door = (self._door_config or {}).get("name", "Door")
        _LOGGER.info("Snapshot saved to %s (%s mode)", jpg, mode)
        return Snapshot(jpg, mp4, mode, door, image, taken_at)


def _ffmpeg_binary(hass: HomeAssistant) -> str:
    try:
        from homeassistant.components.ffmpeg import get_ffmpeg_manager

        return get_ffmpeg_manager(hass).binary
    except Exception:  # noqa: BLE001 - ffmpeg integration not loaded
        return "ffmpeg"


def _read_and_link(jpg: str, folder: str) -> bytes:
    """Read the JPEG and keep a copy as last.jpg for dashboards."""
    with open(jpg, "rb") as fh:
        data = fh.read()
    with open(os.path.join(folder, "last.jpg"), "wb") as fh:
        fh.write(data)
    return data
