"""Shared entity helpers for Comelit VIPER."""
from __future__ import annotations

from homeassistant.config_entries import ConfigEntry
from homeassistant.helpers.device_registry import DeviceInfo

from .const import DOMAIN


def device_info(coordinator, entry: ConfigEntry) -> DeviceInfo:
    return DeviceInfo(
        identifiers={(DOMAIN, entry.entry_id)},
        name=f"Comelit {coordinator.host}",
        manufacturer="Comelit",
        model="VIPER Video Intercom",
    )
