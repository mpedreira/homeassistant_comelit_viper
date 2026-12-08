"""Config flow for Comelit VIPER."""
from __future__ import annotations

import logging
from typing import Any

import voluptuous as vol

from homeassistant.config_entries import ConfigFlow, ConfigFlowResult
from homeassistant.const import CONF_HOST, CONF_PORT

from .client import (
    ComelitConnectionError,
    ComelitError,
    IconaBridgeClient,
)
from .const import CONF_TOKEN, DEFAULT_PORT, DOMAIN

_LOGGER = logging.getLogger(__name__)


def _schema(defaults: dict[str, Any] | None = None) -> vol.Schema:
    d = defaults or {}
    return vol.Schema(
        {
            vol.Required(CONF_HOST, default=d.get(CONF_HOST, vol.UNDEFINED)): str,
            vol.Optional(CONF_PORT, default=d.get(CONF_PORT, DEFAULT_PORT)): int,
            vol.Required(CONF_TOKEN, default=d.get(CONF_TOKEN, vol.UNDEFINED)): str,
        }
    )


class InvalidAuth(Exception):
    """The intercom rejected the token."""


async def _validate(host: str, port: int, token: str) -> str:
    """Connect, authenticate and return a stable unique id for the intercom.

    The unique id is the apartment address + subaddress from the device
    configuration, so it survives IP changes.
    """
    client = IconaBridgeClient(host, port)
    try:
        await client.connect()
        code = await client.authenticate(token)
        if code != 200:
            raise InvalidAuth(f"code={code}")
        cfg = await client.get_config()
        vip = cfg.get("vip", {})
        apt = vip.get("apt-address")
        sub = vip.get("apt-subaddress")
        if apt:
            return f"{apt}-{sub}"
        # Older firmware without apt-address: fall back to host:port
        return f"{host}:{port}"
    finally:
        await client.disconnect()


class ComelitViperConfigFlow(ConfigFlow, domain=DOMAIN):
    """Handle a config flow for Comelit VIPER."""

    VERSION = 1

    async def _async_try(
        self, user_input: dict[str, Any], errors: dict[str, str]
    ) -> str | None:
        """Validate input; fill errors and return None on failure."""
        try:
            return await _validate(
                user_input[CONF_HOST], user_input[CONF_PORT], user_input[CONF_TOKEN]
            )
        except InvalidAuth:
            errors["base"] = "invalid_auth"
        except ComelitConnectionError as exc:
            _LOGGER.warning("Cannot connect: %s", exc)
            errors["base"] = "cannot_connect"
        except ComelitError:
            _LOGGER.exception("Unexpected answer from the intercom")
            errors["base"] = "unknown"
        except Exception:  # noqa: BLE001
            _LOGGER.exception("Unexpected error validating the intercom")
            errors["base"] = "unknown"
        return None

    async def async_step_user(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        errors: dict[str, str] = {}

        if user_input is not None:
            unique_id = await self._async_try(user_input, errors)
            if unique_id is not None:
                await self.async_set_unique_id(unique_id)
                self._abort_if_unique_id_configured(updates=user_input)
                return self.async_create_entry(
                    title=f"Comelit {user_input[CONF_HOST]}",
                    data=user_input,
                )

        return self.async_show_form(
            step_id="user",
            data_schema=_schema(user_input),
            errors=errors,
        )

    async def async_step_reconfigure(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Change IP, port or token of an existing entry."""
        entry = self._get_reconfigure_entry()
        errors: dict[str, str] = {}

        if user_input is not None:
            unique_id = await self._async_try(user_input, errors)
            if unique_id is not None:
                # Entries created by v0.1 used host:port as unique id; adopt
                # the new device-based id instead of rejecting the change.
                legacy = entry.unique_id is None or ":" in entry.unique_id
                if not legacy and entry.unique_id != unique_id:
                    return self.async_abort(reason="wrong_device")
                return self.async_update_reload_and_abort(
                    entry,
                    unique_id=unique_id,
                    data_updates=user_input,
                )

        return self.async_show_form(
            step_id="reconfigure",
            data_schema=_schema(user_input or dict(entry.data)),
            errors=errors,
        )
