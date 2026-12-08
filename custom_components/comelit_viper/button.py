"""Button platform for Comelit VIPER — door unlock and camera snapshot."""
from __future__ import annotations

import logging

from homeassistant.components.button import ButtonEntity
from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers.entity_platform import AddEntitiesCallback

from .client import ComelitError
from .const import MODE_SELF
from .coordinator import ComelitViperCoordinator
from .entity import device_info

_LOGGER = logging.getLogger(__name__)


async def async_setup_entry(
    _hass: HomeAssistant,
    entry: ConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    """Set up Comelit VIPER button entities."""
    coordinator: ComelitViperCoordinator = entry.runtime_data
    async_add_entities(
        [
            ComelitDoorButton(coordinator, entry),
            ComelitSnapshotButton(coordinator, entry),
        ]
    )


class ComelitDoorButton(ButtonEntity):
    """Button that triggers the door-open sequence on the Comelit intercom."""

    _attr_has_entity_name = True
    _attr_translation_key = "open_door"
    _attr_icon = "mdi:door-open"

    def __init__(
        self, coordinator: ComelitViperCoordinator, entry: ConfigEntry
    ) -> None:
        self._coordinator = coordinator
        self._attr_unique_id = f"{entry.entry_id}_open_door"
        self._attr_device_info = device_info(coordinator, entry)

    async def async_press(self) -> None:
        """Handle button press — open the door."""
        try:
            await self._coordinator.async_open_door()
        except ComelitError as exc:
            raise HomeAssistantError(f"Failed to open door: {exc}") from exc


class ComelitSnapshotButton(ButtonEntity):
    """Button that turns the panel camera on and stores a snapshot."""

    _attr_has_entity_name = True
    _attr_translation_key = "snapshot"
    _attr_icon = "mdi:camera"

    def __init__(
        self, coordinator: ComelitViperCoordinator, entry: ConfigEntry
    ) -> None:
        self._coordinator = coordinator
        self._attr_unique_id = f"{entry.entry_id}_snapshot"
        self._attr_device_info = device_info(coordinator, entry)

    async def async_press(self) -> None:
        """Capture a snapshot with the panel camera (self-ignition)."""
        try:
            await self._coordinator.async_snapshot(mode=MODE_SELF)
        except ComelitError as exc:
            raise HomeAssistantError(f"Snapshot failed: {exc}") from exc
