"""Comelit VIPER custom integration for Home Assistant."""
from __future__ import annotations

import voluptuous as vol

from homeassistant.config_entries import ConfigEntry, ConfigEntryState
from homeassistant.const import Platform
from homeassistant.core import (
    HomeAssistant,
    ServiceCall,
    ServiceResponse,
    SupportsResponse,
)
from homeassistant.exceptions import HomeAssistantError, ServiceValidationError
from homeassistant.helpers import config_validation as cv
from homeassistant.helpers.typing import ConfigType

from .client import ComelitError
from .const import DOMAIN, MODE_AUTO, MODES, SERVICE_SNAPSHOT
from .coordinator import ComelitViperCoordinator

PLATFORMS: list[Platform] = [Platform.BUTTON, Platform.IMAGE]

CONFIG_SCHEMA = cv.config_entry_only_config_schema(DOMAIN)

SNAPSHOT_SCHEMA = vol.Schema(
    {
        vol.Optional("config_entry_id"): cv.string,
        vol.Optional("mode", default=MODE_AUTO): vol.In(MODES),
        vol.Optional("duration_seconds", default=3): vol.All(
            vol.Coerce(float), vol.Range(min=1, max=30)
        ),
        vol.Optional("clip", default=False): cv.boolean,
        vol.Optional("wait_call_seconds", default=20): vol.All(
            vol.Coerce(float), vol.Range(min=1, max=60)
        ),
    }
)


async def async_setup(hass: HomeAssistant, config: ConfigType) -> bool:
    """Register the integration services."""

    async def snapshot(call: ServiceCall) -> ServiceResponse:
        entries = [
            e
            for e in hass.config_entries.async_entries(DOMAIN)
            if e.state is ConfigEntryState.LOADED
        ]
        entry_id = call.data.get("config_entry_id")
        if entry_id:
            entries = [e for e in entries if e.entry_id == entry_id]
        if len(entries) != 1:
            raise ServiceValidationError(
                "Specify config_entry_id: found "
                f"{len(entries)} matching Comelit VIPER entries"
            )
        coordinator: ComelitViperCoordinator = entries[0].runtime_data
        try:
            result = await coordinator.async_snapshot(
                mode=call.data["mode"],
                duration=call.data["duration_seconds"],
                clip=call.data["clip"],
                wait_call=call.data["wait_call_seconds"],
            )
        except ComelitError as exc:
            raise HomeAssistantError(f"Snapshot failed: {exc}") from exc
        return {
            "media_path": result.media_path,
            "clip_path": result.clip_path,
            "mode": result.mode,
            "door": result.door,
        }

    hass.services.async_register(
        DOMAIN,
        SERVICE_SNAPSHOT,
        snapshot,
        schema=SNAPSHOT_SCHEMA,
        supports_response=SupportsResponse.OPTIONAL,
    )
    return True


async def async_setup_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    """Set up Comelit VIPER from a config entry."""
    coordinator = ComelitViperCoordinator(hass, entry)
    entry.runtime_data = coordinator
    await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)
    return True


async def async_unload_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    """Unload a config entry."""
    return await hass.config_entries.async_unload_platforms(entry, PLATFORMS)
