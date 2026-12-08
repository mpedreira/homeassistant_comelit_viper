"""Coordinator for Comelit VIPER."""
from __future__ import annotations

import asyncio
import logging
from typing import Optional

from homeassistant.config_entries import ConfigEntry
from homeassistant.const import CONF_HOST, CONF_PORT
from homeassistant.core import HomeAssistant

from .client import (
    ComelitAuthError,
    ComelitError,
    ComelitProtocolError,
    IconaBridgeClient,
    extract_door_config,
)
from .const import CONF_TOKEN

_LOGGER = logging.getLogger(__name__)


class ComelitViperCoordinator:
    """
    Manages connection state and exposes the open_door action.

    The coordinator reconnects on every door-open call (matches the
    TypeScript CLI behaviour). The door configuration is fetched once
    and cached so subsequent presses skip the get-configuration step.
    A lock serialises presses so two quick taps never run two sessions
    against the intercom at the same time.
    """

    def __init__(self, hass: HomeAssistant, entry: ConfigEntry) -> None:
        self.hass = hass
        self.host: str = entry.data[CONF_HOST]
        self.port: int = entry.data[CONF_PORT]
        self.token: str = entry.data[CONF_TOKEN]
        self._door_config: Optional[dict] = None
        self._lock = asyncio.Lock()

    async def async_open_door(self) -> None:
        """Connect, authenticate, and open the door.

        Raises ComelitError subclasses with a human-readable message.
        """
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

                await client.open_door(**self._door_config)

            except ComelitError:
                # Invalidate cached config so next press re-fetches it
                self._door_config = None
                raise
            except Exception as exc:
                self._door_config = None
                raise ComelitProtocolError(f"Unexpected error: {exc!r}") from exc
            finally:
                await client.disconnect()
