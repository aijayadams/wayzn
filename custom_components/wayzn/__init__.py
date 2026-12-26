"""Wayzn integration for Home Assistant."""

import logging

from .const import CONF_MODE, DOMAIN, LOCAL_PLATFORMS, MODE_LOCAL, PLATFORMS

_LOGGER = logging.getLogger(__name__)


def _platforms(entry):
    return LOCAL_PLATFORMS if entry.data.get(CONF_MODE) == MODE_LOCAL else PLATFORMS


async def async_setup_entry(hass, entry) -> bool:
    """Set up Wayzn from a config entry."""
    hass.data.setdefault(DOMAIN, {})

    # Create coordinator: local (wayzn-brain on the door) or the original cloud client
    if entry.data.get(CONF_MODE) == MODE_LOCAL:
        from .local_coordinator import LocalBrainCoordinator

        coordinator = LocalBrainCoordinator(hass, entry)

        from .cells import async_setup_cells

        try:
            await async_setup_cells(hass)
        except Exception:  # only a dashboard card: never a reason to be without the door
            _LOGGER.exception("The sensor view card can't be offered")
    else:
        from .coordinator import WayznDataUpdateCoordinator

        coordinator = WayznDataUpdateCoordinator(hass, entry)

    # Perform first refresh (poll)
    try:
        await coordinator.async_config_entry_first_refresh()
    except Exception as e:
        from homeassistant.exceptions import ConfigEntryAuthFailed
        if isinstance(e, ConfigEntryAuthFailed):
            if entry.data.get(CONF_MODE) == MODE_LOCAL:
                raise  # HA starts the reauth (claim the door again, or type its token)
            return False
        raise

    # Store coordinator in hass.data
    hass.data[DOMAIN][entry.entry_id] = coordinator

    # Start SSE streaming for real-time state updates
    await hass.async_add_executor_job(coordinator.start_streaming)

    # Forward setup to platforms
    await hass.config_entries.async_forward_entry_setups(entry, _platforms(entry))

    # Register update listener
    entry.async_on_unload(entry.add_update_listener(async_reload_entry))

    return True


async def async_unload_entry(hass, entry) -> bool:
    """Unload a config entry."""
    # Stop SSE streaming
    coordinator = hass.data[DOMAIN].get(entry.entry_id)
    if coordinator:
        await hass.async_add_executor_job(coordinator.stop_streaming)

    # Unload platforms
    unload_ok = await hass.config_entries.async_unload_platforms(entry, _platforms(entry))

    if unload_ok:
        hass.data[DOMAIN].pop(entry.entry_id)

    return unload_ok


async def async_reload_entry(hass, entry) -> None:
    """The entry changed (a new key, address or option): reload it.

    Through Home Assistant, which does one reload at a time and tracks the entry's state. Unloading and setting up by
    hand here ran into the reload a config flow asks for: the entry ended "Failed to unload" until a restart.
    """
    await hass.config_entries.async_reload(entry.entry_id)
