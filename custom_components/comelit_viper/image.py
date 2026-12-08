"""Image platform for Comelit VIPER — last camera snapshot."""
from __future__ import annotations

from homeassistant.components.image import ImageEntity
from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers.entity_platform import AddEntitiesCallback

from .coordinator import ComelitViperCoordinator
from .entity import device_info


async def async_setup_entry(
    hass: HomeAssistant,
    entry: ConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    coordinator: ComelitViperCoordinator = entry.runtime_data
    async_add_entities([ComelitSnapshotImage(hass, coordinator, entry)])


class ComelitSnapshotImage(ImageEntity):
    """Last JPEG captured from the entrance panel."""

    _attr_has_entity_name = True
    _attr_translation_key = "last_snapshot"
    _attr_content_type = "image/jpeg"

    def __init__(
        self, hass: HomeAssistant, coordinator: ComelitViperCoordinator, entry: ConfigEntry
    ) -> None:
        super().__init__(hass)
        self._coordinator = coordinator
        self._attr_unique_id = f"{entry.entry_id}_last_snapshot"
        self._attr_device_info = device_info(coordinator, entry)

    async def async_added_to_hass(self) -> None:
        self.async_on_remove(self._coordinator.async_add_listener(self._updated))

    @callback
    def _updated(self) -> None:
        snap = self._coordinator.last_snapshot
        if snap is not None:
            self._attr_image_last_updated = snap.taken_at
            self._attr_extra_state_attributes = {
                "media_path": snap.media_path,
                "clip_path": snap.clip_path,
                "mode": snap.mode,
                "door": snap.door,
            }
        self.async_write_ha_state()

    async def async_image(self) -> bytes | None:
        snap = self._coordinator.last_snapshot
        return snap.image if snap else None
