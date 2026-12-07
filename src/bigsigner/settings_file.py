"""The settings file at the root of the SD card.

A file is accepted only when it is a JSON object whose ``kind`` is
``bigsigner_settings`` and whose ``language`` is ``en`` or ``he``. Anything
else is left untouched. The initial screen is the only place that creates a
missing file. A later save refuses a missing file, so a card inserted after
boot does not gain one.

``highFeeLimitSats`` is an integer number of sats from 0 through
2100000000000000. A missing key is 100000. An unusable value rejects the file.
"""

import json
from dataclasses import dataclass

from .sdcard import SdError, file_exists, read_bytes, write_text

SETTINGS_NAME = "settings.json"
KIND = "bigsigner_settings"
LANGUAGES = frozenset({"en", "he"})
NO_CARD = "No SD card is available."
DEFAULT_HIGH_FEE_SATS = 100_000
MAX_HIGH_FEE_SATS = 2_100_000_000_000_000
DEFAULT_DATA = {"kind": KIND, "language": "en", "highFeeLimitSats": DEFAULT_HIGH_FEE_SATS}


class SettingsRejected(Exception):
    """The file is missing, unreadable, or not BigSigner settings."""


@dataclass(frozen=True)
class SettingsLoad:
    """What the initial screen should keep after looking at the card."""

    language: str
    saved_language: str | None
    error: str | None
    high_fee_sats: int = DEFAULT_HIGH_FEE_SATS
    saved_high_fee_sats: int | None = None


def _dump(data: dict) -> str:
    return json.dumps(data, ensure_ascii=False, indent=2) + "\n"


def card_mounted() -> bool:
    """True when an SD card is mounted. A missing file is still a mounted card."""
    try:
        file_exists(SETTINGS_NAME)
    except SdError as exc:
        if str(exc) == NO_CARD:
            return False
        raise
    return True


def read_settings() -> dict:
    """The settings object. SettingsRejected when the file is missing or not ours.

    The bytes are not changed. SdError from a missing card is left to the caller.
    """
    if not file_exists(SETTINGS_NAME):
        raise SettingsRejected("missing")
    try:
        raw = read_bytes(SETTINGS_NAME)
    except SdError as exc:
        raise SettingsRejected("unreadable") from exc
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise SettingsRejected("invalid") from exc
    if (
        not isinstance(data, dict)
        or data.get("kind") != KIND
    ):
        raise SettingsRejected("invalid")
    for key, value in DEFAULT_DATA.items():
        if key not in data:
            data[key] = value
    if data.get("language") not in LANGUAGES:
        raise SettingsRejected("invalid")
    high_fee_sats = data.get("highFeeLimitSats")
    if type(high_fee_sats) is not int or not 0 <= high_fee_sats <= MAX_HIGH_FEE_SATS:
        raise SettingsRejected("invalid")
    return data


def create_default() -> None:
    """Write the English default. Used only when the initial screen finds no file."""
    write_text(SETTINGS_NAME, _dump(DEFAULT_DATA))


def save_language(language: str) -> None:
    """Update ``language`` on a valid file. Never creates and never touches a bad kind."""
    if language not in LANGUAGES:
        raise SettingsRejected("invalid")
    if not card_mounted():
        raise SettingsRejected("no-card")
    data = read_settings()
    if data.get("language") == language:
        return
    updated = dict(data)
    updated["language"] = language
    write_text(SETTINGS_NAME, _dump(updated))


def save_settings(language: str, high_fee_sats: int) -> None:
    """Update language and the fee limit. Never creates and never touches a bad kind."""
    if language not in LANGUAGES:
        raise SettingsRejected("invalid")
    if type(high_fee_sats) is not int or not 0 <= high_fee_sats <= MAX_HIGH_FEE_SATS:
        raise SettingsRejected("invalid")
    if not card_mounted():
        raise SettingsRejected("no-card")
    data = read_settings()
    if data.get("language") == language and data.get("highFeeLimitSats") == high_fee_sats:
        return
    updated = dict(data)
    updated["language"] = language
    updated["highFeeLimitSats"] = high_fee_sats
    write_text(SETTINGS_NAME, _dump(updated))


def load_initial() -> SettingsLoad:
    """Read the card for the initial screen, creating the default when it is missing."""
    try:
        if not card_mounted():
            return SettingsLoad("en", None, None)
        if not file_exists(SETTINGS_NAME):
            create_default()
            return SettingsLoad("en", "en", None, DEFAULT_HIGH_FEE_SATS, DEFAULT_HIGH_FEE_SATS)
        data = read_settings()
    except (SettingsRejected, SdError):
        return SettingsLoad("en", None, "Could not save the language.")
    return SettingsLoad(str(data["language"]), str(data["language"]), None, data["highFeeLimitSats"], data["highFeeLimitSats"])
