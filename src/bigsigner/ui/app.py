"""Touch screens for the portrait signer. The same object drives the emulator."""

import hashlib
import hmac
import io
import os
import sys
import time
from types import SimpleNamespace
from bisect import bisect_left
from functools import lru_cache
from pathlib import Path

from embit.bip39 import WORDLIST
from embit.descriptor import Descriptor
from embit.descriptor.checksum import checksum
from embit.networks import NETWORKS
from PIL import Image, ImageDraw

from .. import __version__
from ..entropy import mnemonic_from_camera, mnemonic_from_coins, mnemonic_from_dice
from ..rpc import split_line
from ..parse import MAX_MULTISIG_KEYS, KeyQrVerdict, ParseError, verify_key_qr
from ..paths import HARDENED, MULTISIG_NATIVE, SINGLESIG_NATIVE, SINGLESIG_TAPROOT, coin_type, format_path
from ..psbt_check import check_loaded_psbt, iter_check_loaded_psbt
from ..psbt_load import TOO_LARGE, UNREADABLE, SpecterParts, explain_not_psbt, is_binary_psbt, psbt_bytes, psbt_text
from ..psbt_qr import psbt_qr_parts
from ..address_search import AddressSearch, MAX_INDEX
from ..psbt_view import (
    account_line,
    btc_entry_text,
    describe_psbt,
    format_btc_plain,
    parse_btc_sats,
    place_line,
)
from ..psbt_review import ReviewError, review_psbt, sign_with
from ..qr import PLAIN_QR_MAX, qr_matrix
from ..session import (
    ADDRESS_RANGE,
    Session,
    SessionError,
    _clean_mnemonic,
    _passphrase_warnings,
    _public_for,
    account_index_phrase,
    normalize_address_text,
)
from ..bsms import bsms_text
from ..message_sign import (
    address_message_text,
    bip137_signature,
    message_ending,
    MESSAGE_MAX_BYTES,
    message_lines,
    native_sign_path,
    parse_sign_command,
    read_sign_command,
    signing_secret,
    starts_with_signmessage_command,
)
from ..scan import QrSequence, import_scanned, read_address, wrong_type_message
from ..sdcard import (
    SdError, child_path, disk_usage, file_exists, human_bytes, list_folder,
    parent_path, read_bytes, read_text, write_bytes, write_text,
)
from ..i18n import display, english_layout, has_hebrew, hebrew, hebrew_layout, language_name, set_language, t, translate_notice
from ..licenses import NOTICES
from ..settings_file import (
    DEFAULT_HIGH_FEE_SATS,
    SettingsRejected,
    load_initial,
    save_language,
    save_settings,
)
from ..seedqr import compact_bytes
from ..slip132 import display_form, label_of
from ..ur import descriptor_ur_parts
from .psbt_screen import (
    _section_chevron,
    _wrap_name,
    paint_export_format,
    paint_input_qr,
    paint_opreturn,
    paint_qr,
    paint_share,
    paint_signing,
)
from .filesystem import FileSystemUI
from .gpg import GpgUI
from .canvas import (
    BLUE,
    ELLIPSIS,
    fit_ellipsis,
    GREEN,
    HEADER,
    HEIGHT,
    INK,
    LINE,
    MARGIN,
    MUTED,
    NAVY,
    PAPER,
    RED,
    WARNING,
    WHITE,
    BODY_SIZE,
    TITLE_SIZE,
    WIDTH,
    Frame,
    Icons,
    font,
    glyph_sprite,
    ink_span,
    logo,
    wrap,
)

RESOURCES = Path(__file__).resolve().parents[1] / "resources"
CAMERA_SCENE = "Point the camera at a picture that contains many varied, random details, not just plain surfaces."
_CAMERA_MEASURE = ImageDraw.Draw(Image.new("RGB", (1, 1)))
# Fingerprint names on the key list and the key screen use the title size and break after the second word.
NAME_ON_CARD = TITLE_SIZE
NAME_ON_KEY = TITLE_SIZE
# Icon beside a title-sized fingerprint hex or seed summary.
_DETAIL_ICON = 36
NAME_ON_WALLET_CARD = TITLE_SIZE
# 32px leaves the widest fingerprint-name line inside the card. 36px does not.
_WALLET_CARD_ICON = NAME_ON_WALLET_CARD
_WALLET_CARD_GAP = 10
# Space above a later key's name on a Bitcoin Wallets card.
_WALLET_KEY_GAP = 20
# 12px keeps the widest name, Condemned Chocolate, inside the card beside the icon.
# The Keys card's 16px pad would leave that line 2px past the inner edge.
_WALLET_KEY_PAD = 12
NAME_ON_WALLET = TITLE_SIZE
NAME_ON_MULTISIG = TITLE_SIZE
# The fingerprint line shares the row with the checkbox. 28 is the largest size that stays on one line.
FINGERPRINT_ON_MULTISIG = 28
_CARD_PAD = 16
# One column of seed words. 36 is a step up from the two-column size. The card
# stays inside the page margin, and the numbered word stays inside the card.
SEED_CARD_COLUMNS = 1
SEED_CARD_GAP = 8
SEED_CARD_PAD_X = 16
SEED_CARD_FONT = 36
# A singlesig account xpub shares its first 16 characters with nearby accounts.
# 20 characters is the longest prefix that still fits on one centered line, and it changes with the account.
XPUB_ACCOUNT_PREVIEW = 20
# External Key screen. Nineteen letters and the ellipsis fit on one centered line.
XPUB_KEY_PREVIEW = 19
# One address row. Blocks are ADDRESS_WINDOW rows and do not overlap.
ADDRESS_ROW = 64
ADDRESS_GAP = 8
# Rows in one block. The screen stitches the two blocks it can see.
ADDRESS_WINDOW = 8
ADDRESS_QR = 400
# 25 monospace characters at this size stay inside the page margins.
ADDRESS_PATH_SIZE = 28
ADDRESS_PATH_CHARS = 25
# Floating plus button. About 10% smaller than the previous 104px circle.
_PLUS_DIAMETER = 94
_PLUS_GLYPH = 49
_PLUS_CLEARANCE = 28 + _PLUS_DIAMETER


def _address_screen_title(branch: int, index: int) -> str:
    """Receive Address 5, or Change Address 100… when the index has more than four digits."""
    kind = "Receive" if branch == 0 else "Change"
    text = str(index)
    if len(text) > 4:
        text = text[:3] + ELLIPSIS
    return f"{kind} Address {text}"


def _address_text_groups(address: str) -> list[str]:
    """Groups of four. Spaces pad the address to a multiple of 16 so the last row is full."""
    if not address:
        return []
    padded = address + " " * ((-len(address)) % 16)
    return [padded[index : index + 4] for index in range(0, len(padded), 4)]


def _address_rows(address: str) -> list[list[str]]:
    """Four groups per row. Every row, including the last, is 16 characters."""
    groups = _address_text_groups(address)
    return [groups[index : index + 4] for index in range(0, len(groups), 4)]


def _address_path_lines(path: str, limit: int = ADDRESS_PATH_CHARS) -> list[str]:
    """Keep a path of `limit` characters on one line. A longer path breaks before a slash.

    The slash stays at the start of the next line, so `/100000` is not shown as `100000`.
    """
    if len(path) <= limit:
        return [path]
    lines = []
    current = ""
    for part in path.split("/"):
        piece = part if not current else f"{current}/{part}"
        if len(piece) <= limit:
            current = piece
            continue
        if current:
            lines.append(current)
        continued = f"/{part}" if lines else part
        while len(continued) > limit:
            lines.append(continued[:limit])
            continued = continued[limit:]
        current = continued
    if current:
        lines.append(current)
    return lines


def _ellipsize(draw, text: str, face, width: int) -> str:
    if draw.textlength(text, font=face) <= width:
        return text
    ellipsis = ELLIPSIS
    lo, hi = 0, len(text)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if draw.textlength(text[:mid] + ellipsis, font=face) <= width:
            lo = mid
        else:
            hi = mid - 1
    return text[:lo] + ellipsis


def _fingerprint_name_lines(nickname: str) -> list[str]:
    """The title-sized name, broken after the second word."""
    words = nickname.split()
    if len(words) <= 2:
        return [nickname] if nickname else [""]
    return [" ".join(words[:2]), " ".join(words[2:])]


def _draw_centered(frame: Frame, text: str, y: int, size: int, fill=INK) -> None:
    face = font(size)
    width = frame.draw.textlength(text, font=face)
    frame.draw.text(((WIDTH - width) / 2, y), text, font=face, fill=fill)


def _name_icon(has_seed: bool):
    """The icon that used to sit in front of a one-line name."""
    if has_seed:
        return Icons.KEY, False
    return Icons.EYE, True


def _draw_name_block(frame: Frame, y: int, lines: list[str], size: int, icon: str, awesome: bool, icon_size: int, paint: bool, offset: int = 0, left: int = MARGIN, center: bool = False) -> int:
    """Two name lines beside an icon, sharing the fingerprint line's outer edge.

    The name is generated English. In Hebrew the icon sits on the right. On a
    wallet key card the name is centered, and a line that would meet the icon
    shifts just enough to clear it. Elsewhere the words stay beside the icon.
    The words themselves are not reordered.
    """
    face = font(size)
    _left, top, _right, bottom = frame.draw.textbbox((0, 0), "Ag", font=face)
    step = size + 8
    text_mid = (top + bottom) / 2 + step * (len(lines) - 1) / 2
    rtl = hebrew()
    icon_right = WIDTH - left
    gap = 10
    if rtl:
        clear_left = left
        clear_right = icon_right - icon_size - gap
    else:
        clear_left = left + icon_size + gap
        clear_right = icon_right
    if paint and y - offset + text_mid >= HEADER:
        icon_x = icon_right - icon_size / 2 if rtl else left + icon_size / 2
        frame.glyph(icon, icon_x, y - offset + text_mid, icon_size, INK, awesome=awesome)
    if paint:
        span_left = left
        span_right = icon_right
        for index, line in enumerate(lines):
            line_y = y - offset + index * step
            if line_y < HEADER:
                continue
            width = frame.draw.textlength(line, font=face)
            if center:
                text_x = (span_left + span_right - width) / 2
                if text_x < clear_left:
                    text_x = clear_left
                if text_x + width > clear_right:
                    text_x = clear_right - width
            elif rtl:
                text_x = clear_right - width
            else:
                text_x = clear_left
            frame.draw.text((text_x, line_y), line, font=face, fill=INK)
            if center or rtl:
                frame.mark(line, frame.draw.textbbox((text_x, line_y), line, font=face))
    return y + step * len(lines)
BOOT_HOLD = 1.0
NOTICE_HOLD = 4.0
QR_HINT_HOLD = 2.0
PASSPHRASE_MAX = 128
# The passphrase keyboard's top row. A message being edited keeps the same keyboard.
KEYBOARD_TOP = 470
MESSAGE_NOTE_SIZE = 24
MESSAGE_HINT_SIZE = 28
MESSAGE_QR = ADDRESS_QR
MESSAGE_WATCH_ONLY = "Unavailable in watch-only wallets."
TX_WATCH_ONLY = "Signing transactions is not available in watch-only wallets."
MESSAGE_ADDRESS_HINT = "If you don't have a file or QR code from a wallet app, go back and select the address you want to sign a message with."
MESSAGE_MORE = "There is more content in the text area. Scroll all the way down."
MESSAGE_ENDS_SPACE = "Ends with a space."
MESSAGE_ENDS_NEWLINE = "Ends with a newline."
MESSAGE_EMPTY = "The message cannot be empty."
MESSAGE_ADDRESS_COMMAND = (
    "In order to use sign-message commands, go to the wallet's main screen and choose Sign Message."
)
ADDRESS_SIGN_ONLY = "Signing messages is supported only in Native-Segwit SingleSig wallets."
ACCOUNT_INDEX_WARNING = (
    "Changing the account index of a multisig wallet is an advanced feature. "
    "Losing the exact sequence of account indexes you used might make it impossible to recover the funds."
)
ACCOUNT_NONZERO_NOTE = "Non-zero account index - make sure you have a backup."
ACCOUNT_NONZERO_NOTE_SIZE = 24


def _network_warning(network: str) -> str:
    name = {"test": "testnet", "regtest": "regtest"}.get(network, network)
    return (
        f"You are switching to {name}, a network intended for developers. "
        "You will not receive or send real Bitcoin."
    )
# A click is a press that never becomes a move. Either edge is enough
# to make it a scroll, as LVGL's scroll limit does, so there is no radius.
# Once the finger has left the box it stays a scroll, including a fast flick
# that comes back.
SCROLL_DELTA_X = 24
SCROLL_DELTA_Y = 24
# A tap just after a scroll is the finger arriving, not a button press.
SCROLL_QUIET = 0.5
# Allow time to see a tap's resulting frame before accepting another gesture.
# Use the current monotonic clock, never a queued input event's timestamp.
SEARCH_TOUCH_GAP = 0.25
# Progress paints while a PSBT is checked. The Pi cannot redraw every input.
PSBT_PROGRESS_PAINT_S = 0.12
# This panel reports a press above the finger. The extra target reaches up,
# but it stops at the title bar so the title text is not the control.
DROPDOWN_RAISE = 48
SEED_FORMATS = ("words", "compact", "text")
SEED_FORMAT_NAMES = ("Words", "Compact SeedQR", "Text QR")
DESCRIPTOR_FORMATS = ("ur", "plain")
DESCRIPTOR_FORMAT_NAMES = ("UR", "Plain QR")
PLAIN_QR_UNAVAILABLE = "Plain QR is unavailable. This descriptor is too long for one QR code."
MULTISIG_DESCRIPTOR_NOTE = (
    "A Native-Segwit multisig descriptor can list its key expressions in any order. "
    "The checksum changes with that order."
)
QR_BRIGHTNESS_MAX = 4
QR_BRIGHTNESS_DEFAULT = 2
# 46 px is 4.97 mm on the Waveshare 4-inch panel (0.108 mm pixels), the nearest size to 5 mm.
QR_ZOOM_CELL = 46
QR_ZOOM_COUNT = 9
QR_ZOOM_RIGHT = 4
QR_ZOOM_BAND = 32
# What white and the page background become. A camera reading this panel is
# blinded when the screen is too bright, so the control changes every pixel,
# not only the QR. The middle stop is the normal page color. Black stays black.
QR_BRIGHTNESS_STOPS = (
    (118, 122, 128),
    (176, 180, 186),
    (246, 247, 249),
    (252, 252, 252),
    (255, 255, 255),
)


def _kind_count(count: int, singular: str) -> str:
    word = singular if count == 1 else f"{singular}s"
    return f"{count} {word}"


# The extended key on Load External Key is broken after this many characters.
KEY_LINE_CHARS = 22
KEY_FORMAT_PROMPT = "Don't see the exact expression?"


def key_format_note(fingerprint: str) -> str:
    return (
        "Different wallets may display the key expression in different formats. "
        "Some show the derivation path (the part in the [] brackets) separately. "
        "Some show the derivation path starting with m/ instead of the 8-character fingerprint prefix ({fingerprint}). "
        "Some use the apostrophe (') notation after the numbers in the derivation path instead of the \"h\" letter. "
        f"It is ok if the fingerprint ({fingerprint}) is not displayed, as long as the wallet does not show a different fingerprint and does show the same xpub/zpub/Zpub value."
    )
KEY_SCAN_NOTE = (
    "Some hardware wallets don't show the key expression as text but only as a QR code. "
    "You can use the scanner above to verify them."
)


def _fixed_lines(value: str, width: int = KEY_LINE_CHARS) -> list[str]:
    """Break after every `width` characters. No character is dropped."""
    if not value:
        return [""]
    return [value[index : index + width] for index in range(0, len(value), width)]


def _loaded_kinds_phrase(seeds: int, externals: int) -> str:
    """The already-loaded keys, seed keys first."""
    if seeds and externals:
        return f"{_kind_count(seeds, 'seed key')} and {_kind_count(externals, 'external key')}"
    if seeds == 1:
        return "a seed key"
    if externals == 1:
        return "an external key"
    if seeds:
        return _kind_count(seeds, "seed key")
    return _kind_count(externals, "external key")


def _in_box(box: tuple[int, int, int, int], x: int, y: int) -> bool:
    """True when the point is inside the box. The right and bottom edges are excluded."""
    left, top, right, bottom = box
    return left <= x < right and top <= y < bottom


class App:
    def __init__(self):
        self.session = Session()
        self.screen = "boot"
        self.boot_until = None
        self.back = []
        self.notice = ""
        self.notice_until = None
        self.notice_error = False
        self.warnings = []
        self.selected_fp = None
        self.selected_key_index = 0
        self.wallet_index = 0
        self._wallet_account_visit = None
        self._wallet_key_target = None
        self._account_warning_action = None
        self.menu = False
        self.add_menu = False
        self.hits = []
        self.texts = []
        self.qr_zoom = None
        self.qr_text = ""
        self.qr_kind = "plain"
        self.key_qr_index = 0
        self.qr_scroll = 0
        self.qr_scroll_max = 0
        self.qr_scroll_box = None
        self.qr_hint_until = None
        # One picture of the QR and the text under it. Scrolling crops this
        # picture. A frame for every scroll position would be hundreds of
        # megabytes; this one is a couple of megabytes.
        self._qr_strip = None
        self._qr_strip_key = None
        self._qr_strip_due = False
        self.qr_line_marks = []
        self.qr_strip_size = 0
        self.seed_format = 0
        self.qr_brightness = QR_BRIGHTNESS_DEFAULT
        self.descriptor_format = 0
        self.descriptor_ur_part = 0
        self._descriptor_ur_key = None
        self._descriptor_ur_parts_cache = []
        self._descriptor_qr_images = {}
        self._descriptor_qr_at = None
        self._qr_strip_part = None
        self.review = None
        self.psbt_checked = None
        self.psbt_accounts = None
        self.psbt_output_info = {}
        self.psbt_loaded = None
        self.psbt_view = None
        self.psbt_outputs_open = True
        self.psbt_inputs_open = False
        self.psbt_change_open = False
        self.psbt_more_open = False
        self.psbt_txid_open = False
        self.psbt_continue = False
        self.psbt_found = {}
        self.psbt_search = None
        self.psbt_search_hit = None
        self.psbt_search_output = None
        self.psbt_search_first = 0
        self.psbt_search_last = 5
        self.psbt_search_start = 0
        self.psbt_search_last_checked = None
        self._psbt_search_painted = None
        self._psbt_search_painted_at = 0.0
        self.psbt_op_index = 0
        self.psbt_op_mode = "ascii"
        self.signed_psbt = None
        self.psbt_qr_format = 0
        self.psbt_qr_part = 0
        self.input_qr_index = 0
        self.input_qr_format = 0
        self.input_explorer = 0
        self._input_qr_images = {}
        self._psbt_qr_at = None
        self._psbt_qr_parts_cache = []
        self._psbt_qr_images = {}
        self._psbt_qr_key = None
        self._psbt_heights = {}
        self._psbt_sheet = None
        self.export_binary = False
        self.export_bytes = b""
        self.psbt_text = ""
        self.seed_length = 24
        self.seed_words = []
        self.word_prefix = ""
        self.word_cursor = 0
        self._seed_title_count = 0
        self._seed_choice_key = None
        self._seed_choice_words = WORDLIST
        self._seed_picture = None
        self._pass_picture = None
        self._pass_field_box = None
        self._pass_shell = None
        self._pass_fixed_hits = []
        self._derive_picture = None
        self._derive_hits = []
        self._derive_shell = None
        self._derive_account_box = None
        self._derive_path_box = None
        self._derive_xpub_box = None
        self._derive_text_size = TITLE_SIZE
        self._derive_still = []
        self._flow_value_box = None
        self._seed_shell_key = None
        self._seed_key_boxes = {}
        self._seed_bottom_letters: set[str] = set()
        self._seed_fixed_hits = []
        self._seed_enabled: set[str] = set()
        self._seed_field_box = None
        self._letter_sprites = {}
        self.dirty = None
        self.seed_grid_scroll = 0
        self.seed_grid_max = 0
        self.seed_grid_stick = True
        self.seed_grid_box = None
        self.slip_labels = False
        self.passphrase_text = ""
        self.passphrase_cursor = 0
        self.passphrase_mode = "lower"
        self.message_text = ""
        self.message_cursor = 0
        self.message_keyboard = False
        self.message_scroll = 0
        self.message_scroll_max = 0
        self.message_box = None
        self.message_layout = None
        self.message_reached_end = False
        self.message_end_dirty = True
        self.message_reveal = False
        self.message_branch = 0
        self.message_index = 0
        self.message_steps = []
        self.message_signature = ""
        self.message_from_address = False
        self.message_return_back = []
        self.confirm = None
        self._pending_network = None
        self.entropy_words = 24
        self.open_dropdown = None
        self.language = "en"
        self.saved_language = None
        self.high_fee_sats = DEFAULT_HIGH_FEE_SATS
        self.saved_high_fee_sats = None
        self.fee_limit_text = ""
        self._settings_loaded = False
        set_language("en")
        self.scan_kind = "key"
        self.qr_sequence = QrSequence()
        self.psbt_parts = SpecterParts()
        self.psbt_error = ""
        self.psbt_progress_text = ""
        self.psbt_progress_done = 0
        self.psbt_progress_total = 1
        self.psbt_progress_check_total = 0
        self._psbt_progress_painted_at = 0.0
        self._psbt_progress_shown = False
        self._psbt_load_text = None
        self._psbt_load_source = ""
        self._psbt_check_gen = None
        # The browser asks for the next frame while a check runs (delay 0). The
        # panel instead sets flush_display and finishes inside one accept call.
        self.defer_psbt_progress = False
        # The panel sets this to push a frame while a long check is still running.
        self.flush_display = None
        self.camera_unavailable = False
        self.sd_dir = ""
        self.sd_storage = "sd"
        self.sd_expect = "key"
        self.sd_mode = "load"
        self.export_text = ""
        self.export_label = ""
        self.export_path = ""
        self.export_return = "keys"
        self.export_back = []
        self.filename = ""
        self.filename_cursor = 0
        self.hscroll = 0
        self.hscroll_max = 0
        self._hscroll_box = None
        self._hscroll_key = None
        self.account_fp = None
        self.account_text = ""
        self.account_for = "wallet"
        self.derive_role = None
        self.derive_account = 0
        self.bip85_words = 24
        self.bip85_index = 0
        self.address_branch = 0
        self.address_index = 0
        self.address_find_branch = 0
        self.address_find_index = 0
        self.address_text = ""
        self.address_cursor = 0
        self.verify_address = ""
        self.verify_start = 0
        self.verify_found = None
        self.initial_network = ""
        self.initial_wallet_descriptor = ""
        self.address_search_pending = None
        self.address_search_shown = False
        self._addresses_loading = False
        self._addresses_loading_shown = False
        # Sign Transaction shows Signing… on the next paint, then the work runs.
        self._psbt_signing = False
        self._psbt_signing_shown = False
        self._psbt_signing_fp = None
        # A gesture that started on Loading is not a click on the next screen.
        self._discard_gesture = False
        self._discard_queued_touch = False
        self._search_touch_guard = False
        self._search_touch_at = 0.0
        self._tap_frame_pending = False
        self._address_tops = {}
        self._address_top_key = None
        self._address_cache = {}
        self._address_cache_key = None
        self._address_pages = []
        self._address_page_key = None
        self._address_view_h = 0
        self._address_chrome = None
        self._address_frame = None
        self._address_sheet = None
        self._address_fixed_hits = []
        self._address_still = []
        self._address_list_band = (0, 0)
        self.qr_source = "stored"
        self.descriptor_choice = None
        self.descriptor_key_index = 0
        self.multisig_m = 2
        self.multisig_selected = set()
        self.singlesig_role = SINGLESIG_NATIVE
        self.singlesig_selected = None
        self.pending_external = None
        self.external_format = "xpub"
        self.external_note_open = False
        self.key_qr = None
        self.load_error = ""
        self.load_error_home = "keys"
        self.wallet_plan = None
        self.wallet_plan_pos = 0
        self.license_index = 0
        self.entropy_digits = ""
        self.entropy_scroll = 0
        self.entropy_scroll_max = 0
        self.entropy_scroll_box = None
        self.entropy_scroll_stick = True
        self.pending_mnemonic = ""
        self._pending_seed_warning = None
        self._seed_warning_message = ""
        self.camera_frames = []
        self.camera_final = b""
        self.camera_purpose = "seed"
        self.scroll = {}
        self.scroll_max = {}
        self.keyboard_top = None
        self._still_boxes = []
        self._press = None
        self._press_at = 0.0
        self._scroll_at = None
        self._painters = {
            "boot": self._boot,
            "warning": self._warning,
            "keys": self._keys,
            "key": self._key,
            "show-export": self._show_export,
            "derive-type": self._derive_type,
            "bip85": self._bip85,
            "seed-backup": self._seed_backup,
            "derive": self._derive,
            "wallets": self._wallets,
            "wallet": self._wallet,
            "wallet-type": self._wallet_type,
            "account": self._account,
            "settings": self._settings,
            "fee-limit": self._fee_limit,
            "about": self._about,
            "licenses": self._licenses,
            "license": self._license,
            "seed": self._seed,
            "seed-review": self._seed_review,
            "passphrase-ask": self._passphrase_ask,
            "passphrase": self._passphrase,
            "passphrase-view": self._passphrase_view,
            "review": self._review,
            "qr": self._qr,
            "seed-show": self._seed_show,
            "addresses": self._addresses,
            "address": self._address,
            "address-tools": self._address_tools,
            "address-find": self._address_find,
            "address-verify": self._address_verify,
            "address-type": self._address_type,
            "address-verify-result": self._address_verify_result,
            "address-message": self._address_message,
            "load-psbt": self._load_psbt,
            "psbt-progress": self._psbt_progress_screen,
            "psbt-error": self._psbt_error,
            "psbt-yaml": self._psbt_yaml,
            "address-search": self._psbt_address_search,
            "psbt-opreturn": self._psbt_opreturn,
            "psbt-share": self._psbt_share,
            "psbt-export-format": self._psbt_export_format,
            "psbt-qr": self._psbt_qr,
            "psbt-input-qr": self._psbt_input_qr,
            "message-source": self._message_source,
            "message-edit": self._message_edit,
            "message-review": self._message_review,
            "message-signed": self._message_signed,
            "generate": self._generate,
            "dice": self._dice,
            "coins": self._coins,
            "camera": self._camera,
            "scan": self._scan,
            "sd": self._sd,
            "storage": self._storage,
            "export-format": self._export_format,
            "export-name": self._export_name,
            "multisig": self._multisig,
            "singlesig": self._singlesig,
            "load-error": self._load_error,
            "descriptor-choice": self._descriptor_choice,
            "descriptor-keys": self._descriptor_keys,
            "wallet-import-note": self._wallet_import_note,
            "external-review": self._external_warning,
            "receive-check": self._receive_check,
            "external-details": self._external_details,
            "external-verify": self._external_verify,
            "entropy": self._entropy,
        }
        self.fs = FileSystemUI(self)
        self._painters.update(self.fs.painters)
        self.gpg = GpgUI(self)
        self._painters.update(self.gpg.painters)

    def set_notice(self, message: str, *, error: bool = False):
        self.notice = message or ""
        if not self.notice:
            self.notice_error = False
            self.notice_until = None
            return
        self.notice_error = error
        self.notice_until = None if error else time.monotonic() + NOTICE_HOLD

    def set_error(self, message: str):
        """An error stays until Dismiss is clicked."""
        self.set_notice(message, error=True)

    def notice_delay(self):
        """Seconds until the screen should redraw itself, or None if nothing is pending."""
        delays = []
        if self.notice and self.notice_until is not None:
            delays.append(max(0, self.notice_until - time.monotonic()))
        if self.screen == "boot":
            if self.boot_until is None:
                delays.append(BOOT_HOLD)
            else:
                delays.append(max(0, self.boot_until - time.monotonic()))
        if self.qr_hint_until is not None and time.monotonic() < self.qr_hint_until:
            delays.append(max(0, self.qr_hint_until - time.monotonic()))
        if self.screen == "psbt-qr" and len(self._psbt_qr_parts_cache) > 1:
            delays.append(0.5)
        if self._descriptor_ur_animates():
            delays.append(0.5)
        if self.address_search_pending is not None and self.address_search_shown:
            delays.append(0.05)
        if self.psbt_search_active():
            delays.append(0)
        if self._addresses_loading and self._addresses_loading_shown:
            delays.append(0)
        if self._psbt_signing and self._psbt_signing_shown:
            delays.append(0)
        if self._psbt_progress_pending() and self._psbt_progress_shown:
            delays.append(0)
        if self.screen == "gpg-working":
            delays.append(self.gpg.delay())
        if self.screen == "fs-burn-progress":
            delays.append(self.fs.burn_delay())
        if self.screen == "fs-sha-progress":
            delays.append(self.fs.sha_delay())
        if self.screen == "fs-file-progress":
            delays.append(self.fs.file_delay())
        if not delays:
            return None
        return min(delays)

    def _expire_notice(self):
        if self.notice and self.notice_until is not None and time.monotonic() >= self.notice_until:
            self.notice = ""
            self.notice_until = None
            self.notice_error = False

    def render(self) -> Image.Image:
        self.dirty = None
        self.keyboard_top = None
        self.message_box = None
        self._still_boxes = []
        self._hscroll_box = None
        # A remembered picture is only valid while that screen is showing.
        # Coming back and patching a band would leave the other screen on the panel.
        if self.screen != "derive":
            self._derive_picture = None
        if self.screen != "seed":
            self._seed_picture = None
        if self.screen != "passphrase":
            self._pass_picture = None
        if self.screen != "address":
            self._address_sheet = None
        if self.screen != "psbt-yaml":
            self._psbt_sheet = None
        self._expire_notice()
        self._advance_boot()
        self._advance_address_search()
        self._advance_psbt_qr()
        self._advance_descriptor_qr()
        self._advance_addresses_open()
        self._advance_psbt_check()
        self._advance_psbt_signing()
        self.gpg.advance()
        self.fs.advance_burn()
        self.fs.advance_sha()
        self.fs.advance_file()
        frame = Frame()
        self._painters[self.screen](frame)
        if self.menu:
            self._drawer(frame)
        if self.notice:
            self._toast(frame)
        if self.confirm:
            self._confirm(frame)
        self.hits = frame.hits
        self.texts = list(frame.marks)
        if self.address_search_pending is not None:
            self.address_search_shown = True
        if self._addresses_loading:
            self._addresses_loading_shown = True
        if self._psbt_signing:
            self._psbt_signing_shown = True
        if self._psbt_progress_pending():
            self._psbt_progress_shown = True
        if self._shown_to_a_camera():
            return _dim_for_camera(frame.image, self.qr_brightness)
        return frame.image

    def _touch_blocked(self) -> bool:
        """Loading is on screen, or this gesture began while it was."""
        if self._discard_gesture:
            return True
        if self.screen == "gpg-working":
            return True
        if self.screen == "psbt-progress" or self.screen == "fs-burn-progress" or self.screen == "fs-sha-progress" or self.screen == "fs-file-progress":
            return True
        if self._psbt_signing and self._psbt_signing_shown:
            return True
        return self._addresses_loading and self._addresses_loading_shown

    def take_queued_touch_discard(self) -> bool:
        """True once when the next panel blit should flush queued digitizer bytes."""
        pending = self._discard_queued_touch
        self._discard_queued_touch = False
        return pending

    def frame_presented(self) -> bool:
        """Called by the display host after paint, not by render or scroll.

        A tap action or completed background operation invalidates queued
        input. Return True so the browser can also discard its queued taps
        and start the gap after the image actually reaches its display.
        """
        if not (self._tap_frame_pending or self._discard_queued_touch):
            return False
        self._press = None
        # The panel can first show a placeholder, then build the QR next frame.
        self._tap_frame_pending = self._qr_strip_due
        self._discard_queued_touch = True
        self._search_touch_guard = True
        self.mark_search_touch_ready()
        return True

    def arm_queued_touch_discard(self) -> None:
        """The panel already had a touch waiting when the blocked UI left the screen."""
        self._discard_gesture = True

    def _arm_search_touch_quiet(self) -> None:
        """Protect a completed operation, including work deferred past its tap."""
        self._press = None
        self._discard_gesture = True
        self._discard_queued_touch = True
        self._search_touch_guard = True
        self._search_touch_at = time.monotonic()

    def mark_search_touch_ready(self) -> None:
        """Restart the gap after paint/flush so a slow frame cannot expire it."""
        if self._search_touch_guard:
            self._search_touch_at = time.monotonic()

    def _ignore_search_touch(self) -> bool:
        """Drop input during the fixed gap after paint; ignored input cannot extend it."""
        if not self._search_touch_guard:
            return False
        now = time.monotonic()
        if now - self._search_touch_at < SEARCH_TOUCH_GAP:
            return True
        self._search_touch_guard = False
        self._discard_gesture = False
        return False

    def tap(self, x: int, y: int, camera: dict | None = None):
        if self._ignore_search_touch():
            return
        if self._touch_blocked():
            return
        if self._scroll_at is not None and time.monotonic() - self._scroll_at < SCROLL_QUIET:
            return
        if camera:
            self.camera_frames = list(camera.get("frames") or [])
            self.camera_final = camera.get("final") or b""
        cleared_notice = bool(self.notice and not self.notice_error)
        if not self.notice_error:
            self.set_notice("")
        self._last_tap = (x, y)
        for hit in reversed(self.hits):
            left, top, right, bottom = hit["box"]
            if left <= x < right and top <= y < bottom:
                if self.notice_error and hit["action"] != "dismiss-notice":
                    return
                self._tap_frame_pending = True
                self._act(hit["action"])
                return True
        if cleared_notice:
            self._tap_frame_pending = True
            return True

    def pointer_down(self, x: int, y: int):
        if self.screen == "psbt-progress" or self.screen == "fs-burn-progress" or self.screen == "fs-sha-progress" or self.screen == "fs-file-progress":
            self._discard_gesture = True
            return
        if self._addresses_loading and self._addresses_loading_shown:
            self._discard_gesture = True
            return
        if self._psbt_signing and self._psbt_signing_shown:
            self._discard_gesture = True
            return
        if self._ignore_search_touch():
            self._discard_gesture = True
            return
        if self._discard_gesture:
            return
        if self._in_hscroll_field(x, y):
            panel = "hfield"
        elif self.screen == "fs-edit" and self.fs.editor.box is not None and _in_box(self.fs.editor.box, x, y):
            panel = "fs-text"
        elif self._in_message_box(x, y):
            panel = "message"
        elif self._in_seed_grid(x, y):
            panel = "seed"
        elif self._in_qr_panel(x, y):
            panel = "qr"
        elif self._in_entropy_log(x, y):
            panel = "entropy"
        else:
            panel = ""
        self._press = (x, y, self.scroll.get(self.screen, 0), False, panel)
        self._press_at = time.monotonic()
        if panel == "qr":
            self._grid_origin = self.qr_scroll
        elif panel == "entropy":
            self._grid_origin = self.entropy_scroll
        elif panel == "hfield":
            self._grid_origin = self.hscroll
        elif panel == "message":
            self._grid_origin = self.message_scroll
        elif panel == "fs-text":
            self._grid_origin = self.fs.editor.scroll
        else:
            self._grid_origin = self.seed_grid_scroll

    def _in_seed_grid(self, x: int, y: int) -> bool:
        box = self.seed_grid_box
        if self.screen not in ("seed", "seed-review", "seed-show") or box is None or self.seed_grid_max <= 0:
            return False
        left, top, right, bottom = box
        return left <= x < right and top <= y < bottom

    def _in_qr_panel(self, x: int, y: int) -> bool:
        box = self.qr_scroll_box
        if self.screen != "qr" or self.qr_kind not in ("key", "descriptor") or box is None or self.qr_scroll_max <= 0:
            return False
        left, top, right, bottom = box
        return left <= x < right and top <= y < bottom

    def _in_message_box(self, x: int, y: int) -> bool:
        box = self.message_box
        if self.screen != "message-edit" or box is None:
            return False
        left, top, right, bottom = box
        return left <= x < right and top <= y < bottom

    def _in_hscroll_field(self, x: int, y: int) -> bool:
        box = self._hscroll_box
        if box is None or self.hscroll_max <= 0:
            return False
        left, top, right, bottom = box
        return left <= x < right and top <= y < bottom

    def _move_hscroll(self, dx: int, dy: int, dragging: bool, origin_x: int, origin_y: int, panel: str) -> bool:
        """Drag a wide text field sideways. A short press still moves the cursor."""
        if not dragging and abs(dx) <= SCROLL_DELTA_X and abs(dy) <= SCROLL_DELTA_Y:
            return False
        if abs(dx) <= abs(dy):
            self._press = (origin_x, origin_y, 0, True, panel)
            return False
        self._press = (origin_x, origin_y, 0, True, panel)
        scroll = max(0, min(self.hscroll_max, int(self._grid_origin - dx)))
        if scroll == self.hscroll:
            return False
        self.hscroll = scroll
        self._note_scroll()
        return True

    def finger_down(self) -> bool:
        return self._press is not None

    def pointer_move(self, x: int, y: int) -> bool:
        """Drag the current page, or the seed-word list, vertically."""
        if self._touch_blocked():
            return False
        if self._press is None:
            return False
        origin_x, origin_y, origin_scroll, dragging, panel = self._press
        dx = x - origin_x
        dy = y - origin_y
        # A press on the keyboard is a key, down to the bottom edge of the panel.
        if self.keyboard_top is not None and origin_y >= self.keyboard_top:
            return False
        # Plus and minus stay clicks only when the lift is still on that same control.
        if self._still_box(origin_x, origin_y) is not None:
            return False
        if panel == "hfield":
            return self._move_hscroll(dx, dy, dragging, origin_x, origin_y, panel)
        if not dragging and abs(dx) <= SCROLL_DELTA_X and abs(dy) <= SCROLL_DELTA_Y:
            return False
        if not dragging:
            dragging = True
            self._press = (origin_x, origin_y, origin_scroll, True, panel)
            if abs(dy) < abs(dx) or not self._scroll_allowed():
                return False
        if not self._scroll_allowed():
            return False
        if panel == "seed":
            offset = max(0, min(self.seed_grid_max, self._grid_origin - dy))
            if offset == self.seed_grid_scroll:
                return False
            if self.screen == "seed":
                self._seed_title_count = 0
            self.seed_grid_scroll = offset
            self.seed_grid_stick = offset >= self.seed_grid_max
            self._note_scroll()
            return True
        if panel == "qr":
            offset = max(0, min(self.qr_scroll_max, self._grid_origin - dy))
            if offset == self.qr_scroll:
                return False
            self.qr_scroll = offset
            self._note_scroll()
            return True
        if panel == "entropy":
            offset = max(0, min(self.entropy_scroll_max, self._grid_origin - dy))
            if offset == self.entropy_scroll:
                return False
            self.entropy_scroll = offset
            self.entropy_scroll_stick = offset >= self.entropy_scroll_max
            self._note_scroll()
            return True
        if panel == "fs-text":
            offset = max(0, min(self.fs.editor.scroll_max, int(self._grid_origin - dy)))
            if offset == self.fs.editor.scroll:
                return False
            self.fs.editor.scroll = offset
            self._note_scroll()
            return True
        if panel == "message":
            offset = max(0, min(self.message_scroll_max, int(self._grid_origin - dy)))
            if offset == self.message_scroll:
                return False
            self.message_scroll = offset
            if offset >= self.message_scroll_max:
                self.message_reached_end = True
            self._note_scroll()
            return True
        limit = self.scroll_max.get(self.screen, 0)
        if limit <= 0:
            return False
        offset = max(0, min(limit, origin_scroll - dy))
        if self.screen == "addresses":
            # Y changes by this finger movement only. The next movement is measured from here.
            offset = self._address_scroll_to(offset)
            self._press = (x, y, offset, True, panel)
        if offset == self.scroll.get(self.screen, 0):
            return False
        self.scroll[self.screen] = offset
        self._note_scroll()
        return True

    def pointer_up(self, x: int, y: int, camera: dict | None = None):
        if self._ignore_search_touch():
            self._discard_gesture = True
            self._press = None
            return
        if self._touch_blocked():
            self._discard_gesture = False
            self._press = None
            return
        press = self._press
        self._press = None
        # A lift with no stored press is a missed down. It is not a click.
        if press is None:
            return
        if self._press_is_click(press, (x, y)):
            return self.tap(press[0], press[1], camera)
        return True  # Paint the final scroll position without arming the tap gap.

    def pointer_idle(self) -> bool:
        """A pause is not a lift. The gesture ends when the finger lifts."""
        return False

    def _note_scroll(self) -> None:
        self._scroll_at = time.monotonic()

    def _press_is_click(self, press, lift: tuple[int, int]) -> bool:
        if self.keyboard_top is not None and press[1] >= self.keyboard_top:
            return True
        down = self._still_box(press[0], press[1])
        if down is not None:
            return _in_box(down, lift[0], lift[1])
        return not press[3]

    def _still_box(self, x: int, y: int) -> tuple[int, int, int, int] | None:
        """The still control under this point, or None when the point is in none of them."""
        for box in self._still_boxes:
            if _in_box(box, x, y):
                return box
        return None

    def _scroll_allowed(self) -> bool:
        return (
            not self.menu
            and not self.add_menu
            and self.confirm is None
            and self.open_dropdown is None
        )

    def _scroll_offset(self, screen: str, content_end: int, clearance: int = 96) -> int:
        """How far the content is shifted up. The title stays put."""
        limit = max(0, content_end + clearance - HEIGHT)
        offset = max(0, min(self.scroll.get(screen, 0), limit))
        self.scroll[screen] = offset
        self.scroll_max[screen] = limit
        return offset

    def go(self, screen: str):
        if self.screen == "seed" or screen == "seed":
            self._seed_title_count = 0
        self.back.append(self.screen)
        self.screen = screen
        if screen == "scan":
            self.qr_sequence.reset()
        if screen == "key":
            self.scroll["key"] = 0
        self.menu = False
        self.add_menu = False
        self.open_dropdown = None

    def back_one(self):
        if self.fs.before_back():
            return
        self.gpg.before_back()
        leaving_lit_qr = self.screen in ("seed-show", "address", "gpg-key-qr", "fs-sha256") or (
            self.screen == "qr" and self.qr_kind in ("key", "descriptor", "file")
        )
        leaving_wallet = self.screen == "wallet"
        destination = self.back[-1] if self.back else "keys"
        if self.screen == "seed" or destination == "seed":
            self._seed_title_count = 0
        leaving = self.screen
        if leaving == "address-search":
            self._stop_psbt_search()
        self.screen = self.back.pop() if self.back else "keys"
        if leaving == "psbt-share" and self.screen == "psbt-yaml":
            self._restore_loaded_psbt()
        if leaving == "psbt-opreturn" and self.screen == "psbt-yaml":
            # Rebuilding Transaction Signing takes long enough that taps
            # during it would land on the screen that appears next.
            self._arm_search_touch_quiet()
        if leaving_wallet:
            self._restore_wallet_accounts()
        if self.screen in ("keys", "wallets"):
            self.wallet_plan = None
            self.pending_external = None
        if leaving_lit_qr:
            self.qr_brightness = QR_BRIGHTNESS_DEFAULT
            self.qr_scroll = 0
        self.menu = False
        self.add_menu = False
        self.open_dropdown = None

    def _act_warning_ok(self):
        self.screen = "keys"
        self.menu = True

    def _act_menu(self):
        self.menu = not self.menu
        self.add_menu = False

    def _act_close_menu(self):
        self.menu = False

    def _act_toggle_add(self):
        self.add_menu = not self.add_menu
        self.menu = False

    def _act_close_add(self):
        self.add_menu = False

    def _act_add_manual(self):
        self.add_menu = False
        self.seed_words = []
        self.word_prefix = ""
        self.word_cursor = 0
        self.seed_length = 24
        self.seed_grid_stick = True
        self.go("seed")

    def _act_add_scan(self):
        self.add_menu = False
        self.scan_kind = "key"
        self.go("scan")

    def _act_wallet_scan(self):
        self.add_menu = False
        self.scan_kind = "descriptor"
        self.go("scan")

    def _act_wallet_singlesig(self):
        self.add_menu = False
        self.singlesig_role = SINGLESIG_NATIVE
        self.singlesig_selected = None
        self.open_dropdown = None
        self.scroll["singlesig"] = 0
        self.go("singlesig")

    def _act_wallet_multisig(self):
        self.add_menu = False
        self.multisig_m = 2
        self.multisig_selected = set()
        self.open_dropdown = None
        self.go("multisig")

    def _act_sd_up(self):
        self.sd_dir = parent_path(self.sd_dir)
        self.scroll["sd"] = 0

    def _act_dropdown_close(self):
        self.open_dropdown = None

    def _act_add_generate(self):
        self.add_menu = False
        self.entropy_words = 24
        self.entropy_digits = ""
        self.pending_mnemonic = ""
        self.open_dropdown = None
        self.go("generate")

    def _act_gen_dice(self):
        self.entropy_digits = ""
        self.entropy_scroll = 0
        self.entropy_scroll_stick = True
        self.go("dice")

    def _act_gen_coins(self):
        self.entropy_digits = ""
        self.entropy_scroll = 0
        self.entropy_scroll_stick = True
        self.go("coins")

    def _act_gen_camera(self):
        self.camera_purpose = "seed"
        self.camera_frames = []
        self.camera_final = b""
        self.go("camera")

    def _act_entropy_undo(self):
        self.entropy_digits = self.entropy_digits[:-1]
        if self.screen in ("dice", "coins"):
            self.entropy_scroll_stick = True

    def _act_open_licenses(self):
        self.scroll["licenses"] = 0
        self.go("licenses")

    def _act_load_error_ok(self):
        home = self.load_error_home if self.load_error_home in ("keys", "wallets") else "keys"
        self.load_error = ""
        self.screen = home
        self.back = []
        self.menu = False
        self.add_menu = False

    def _act_external_next(self):
        if self.pending_external is None:
            return
        self.open_dropdown = None
        self.external_note_open = False
        self.scroll["external-details"] = 0
        self.go("external-details")

    def _act_external_continue(self):
        if self.wallet_plan is not None:
            self._advance_wallet_import()
        else:
            self._commit_external_key()

    def _act_external_verify(self):
        if self.pending_external is None:
            return
        self.scan_kind = "verify-key"
        self.qr_sequence.reset()
        self.go("scan")

    def _act_passphrase_yes(self):
        self.passphrase_text = ""
        self.passphrase_cursor = 0
        self.passphrase_mode = "lower"
        self.go("passphrase")

    def _act_passphrase_save(self):
        secret = self.passphrase_text
        self._save_entered_seed(None if secret == "" else secret)

    def _act_descriptor_both(self):
        choice = self.descriptor_choice
        if choice:
            self.open_dropdown = None
            self._start_wallet_import(choice["text"])

    def _act_confirm_stay(self):
        return

    def _act_show_seed(self):
        self.confirm = "show-seed"

    def _act_show_passphrase(self):
        self.confirm = "show-passphrase"

    def _act_confirm_no(self):
        kind = self.confirm
        self.confirm = None
        self._account_warning_action = None
        if kind == "network-warning":
            self._pending_network = None
        if kind == "seed-warning":
            self._pending_seed_warning = None
            self._seed_warning_message = ""
            if self.screen == "scan":
                self.back_one()
        if kind == "psbt-found" and self.psbt_search_hit:
            self.psbt_search_hit = None

    def _act_delete_key(self):
        self.confirm = "delete-key"

    def _act_delete_wallet(self):
        self.confirm = "delete-wallet"

    def _act_toggle_slip(self):
        self.slip_labels = not self.slip_labels

    def _act_zoom_close(self):
        self.qr_zoom = None

    def _act_brightness_down(self):
        self.qr_brightness = max(0, self.qr_brightness - 1)

    def _act_brightness_up(self):
        self.qr_brightness = min(QR_BRIGHTNESS_MAX, self.qr_brightness + 1)

    def _act_addresses(self):
        """Show Loading… on the wallet. The next render does the heavy open."""
        if self.screen != "wallet" or self.wallet_index >= len(self.session.wallets):
            return
        if self._addresses_loading:
            return
        self._addresses_loading = True
        self._addresses_loading_shown = False

    def _advance_addresses_open(self):
        """The loading button is already on screen. Build both address tabs, then open them."""
        if not self._addresses_loading or not self._addresses_loading_shown:
            return
        if self.screen != "wallet" or self.wallet_index >= len(self.session.wallets):
            self._addresses_loading = False
            self._addresses_loading_shown = False
            return
        self.address_branch = 0
        self.scroll["addresses"] = 0
        self.go("addresses")
        self._warm_address_tops()
        self._addresses_loading = False
        self._addresses_loading_shown = False
        self._press = None
        self._discard_queued_touch = True

    def _act_address_receive(self):
        if self.address_branch != 0:
            self.address_branch = 0
            self.scroll["addresses"] = 0

    def _act_address_change(self):
        if self.address_branch != 1:
            self.address_branch = 1
            self.scroll["addresses"] = 0

    def _act_address_find(self):
        self.address_find_branch = 0
        self.address_find_index = 0
        self.go("address-find")

    def _act_address_find_receive(self):
        self.address_find_branch = 0

    def _act_address_find_change(self):
        self.address_find_branch = 1

    def _act_address_find_dec(self):
        if self.address_find_index > 0:
            self.address_find_index -= 1

    def _act_address_find_inc(self):
        if self.address_find_index < 0x7FFFFFFF:
            self.address_find_index += 1

    def _act_address_find_show(self):
        self.address_branch = self.address_find_branch
        self.address_index = self.address_find_index
        self.scroll["address"] = 0
        self.go("address")

    def _act_address_type(self):
        self.address_text = ""
        self.address_cursor = 0
        self.passphrase_mode = "lower"
        self.hscroll = 0
        self.go("address-type")

    def _act_address_scan(self):
        self.scan_kind = "address"
        self.qr_sequence.reset()
        self.go("scan")

    _EXACT_ACTIONS = {
        "boot": lambda self: self._leave_boot(),
        "warning-ok": _act_warning_ok,
        "menu": _act_menu,
        "close-menu": _act_close_menu,
        "toggle-add": _act_toggle_add,
        "close-add": _act_close_add,
        "add-manual": _act_add_manual,
        "add-scan": _act_add_scan,
        "wallet-scan": _act_wallet_scan,
        "wallet-sd": lambda self: self._open_sd("descriptor"),
        "wallet-singlesig": _act_wallet_singlesig,
        "wallet-multisig": _act_wallet_multisig,
        "ss-create": lambda self: self._create_selected_singlesig(),
        "ms-create": lambda self: self._create_selected_multisig(),
        "add-sd": lambda self: self._open_sd("key"),
        "sd-up": _act_sd_up,
        "nav-filesystem": lambda self: self.fs.open(),
        "nav-gpg": lambda self: self.gpg.open(),
        "storage-sd": lambda self: self._choose_storage("sd"),
        "storage-temporary": lambda self: self._choose_storage("temporary"),
        "export-address": lambda self: self._open_address_export(),
        "show-export": lambda self: self._open_show_export(),
        "export-seed": lambda self: self._open_seed_export(),
        "seed-backup-continue": lambda self: self._continue_seed_export(),
        "export-key": lambda self: self._open_export("stored"),
        "export-derived": lambda self: self._open_export("derive"),
        "export-wallet": lambda self: self._open_wallet_export(),
        "export-new": lambda self: self._open_export_name(),
        "export-save-new": lambda self: self._save_new_export_file(),
        "account-save": lambda self: self._save_account(),
        "add-generate": _act_add_generate,
        "dropdown-close": _act_dropdown_close,
        "gen-dice": _act_gen_dice,
        "gen-coins": _act_gen_coins,
        "gen-camera": _act_gen_camera,
        "entropy-undo": _act_entropy_undo,
        "camera-capture": lambda self: self._capture_camera(),
        "entropy-save": lambda self: self._save_pending_mnemonic(),
        "open-licenses": _act_open_licenses,
        "load-error-ok": _act_load_error_ok,
        "psbt-error-ok": lambda self: self._close_psbt_error(),
        "dismiss-notice": lambda self: self.set_notice(""),
        "save-language": lambda self: self._save_language(),
        "save-settings": lambda self: self._save_settings(),
        "edit-fee-limit": lambda self: self._edit_fee_limit(),
        "fee-limit-save": lambda self: self._save_fee_limit(),
        "external-known": lambda self: self._continue_loaded_multisig(),
        "verify-receive": lambda self: self._open_receive_check(),
        "receive-continue": lambda self: self._accept_receive_address(),
        "external-next": _act_external_next,
        "external-toggle-note": lambda self: self._toggle_external_note(),
        "external-continue": _act_external_continue,
        "external-verify": _act_external_verify,
        "wallet-import-continue": lambda self: self._finish_wallet_import(),
        "back": lambda self: self.back_one(),
        "derive-menu": lambda self: self._open_derive_menu(),
        "derive-bip85": lambda self: self._open_bip85(),
        "bip85-dec": lambda self: self._step_bip85_index(-1),
        "bip85-inc": lambda self: self._step_bip85_index(1),
        "bip85-edit": lambda self: self._edit_bip85_index(),
        "bip85-derive": lambda self: self._add_bip85_child(),
        "derive-native": lambda self: self._open_derive(SINGLESIG_NATIVE),
        "derive-multisig": lambda self: self._open_derive(MULTISIG_NATIVE),
        "derive-taproot": lambda self: self._open_derive(SINGLESIG_TAPROOT),
        "derive-dec": lambda self: self._step_derive_account(-1),
        "derive-inc": lambda self: self._step_derive_account(1),
        "derive-edit": lambda self: self._edit_derive_account(),
        "derive-wallet": lambda self: self._make_derived_wallet(),
        "wallet-native": lambda self: self._make_wallet("wpkh"),
        "wallet-taproot": lambda self: self._make_wallet("tr"),
        "derive-details": lambda self: self._open_derived_details(),
        "make-xpub-wallet": lambda self: self._make_xpub_wallet(),
        "show-seed": _act_show_seed,
        "show-passphrase": _act_show_passphrase,
        "copy-passphrase": lambda self: self._start_passphrase_copy(),
        "seed-continue": lambda self: self._continue_seed(),
        "seed-title": lambda self: self._act_seed_title(),
        "passphrase-no": lambda self: self._save_entered_seed(None),
        "passphrase-yes": _act_passphrase_yes,
        "passphrase-save": _act_passphrase_save,
        "confirm-yes": lambda self: self._confirm_yes(),
        "confirm-no": _act_confirm_no,
        "descriptor-both": _act_descriptor_both,
        "descriptor-one": lambda self: self._open_descriptor_keys(),
        "descriptor-key": lambda self: self._load_chosen_descriptor_key(),
        "confirm-stay": _act_confirm_stay,
        "delete-key": _act_delete_key,
        "delete-wallet": _act_delete_wallet,
        "toggle-slip": _act_toggle_slip,
        "show-qr": lambda self: self._show_qr(),
        "show-descriptor": lambda self: self._open_descriptor_qr(),
        "seed-format-next": lambda self: self._step_seed_format(1),
        "seed-format-prev": lambda self: self._step_seed_format(-1),
        "qr-form-next": lambda self: self._step_qr_format(1),
        "qr-form-prev": lambda self: self._step_qr_format(-1),
        "zoom-close": _act_zoom_close,
        "brightness-down": _act_brightness_down,
        "brightness-up": _act_brightness_up,
        "psbt-toggle-outputs": lambda self: self._toggle_psbt_outputs(),
        "psbt-toggle-inputs": lambda self: self._toggle_psbt_inputs(),
        "psbt-toggle-change": lambda self: self._toggle_psbt_change(),
        "psbt-toggle-more": lambda self: self._toggle_psbt_more(),
        "psbt-toggle-txid": lambda self: self._toggle_psbt_txid(),
        "psbt-sign": lambda self: self._begin_psbt_signing(None),
        "psbt-continue": lambda self: self._continue_signed_psbt(),
        "psbt-show-qr": lambda self: self._open_psbt_qr(),
        "psbt-export": lambda self: self._open_psbt_export(),
        "psbt-export-binary": lambda self: self._choose_psbt_export(True),
        "psbt-export-base64": lambda self: self._choose_psbt_export(False),
        "psbt-back-wallet": lambda self: self._back_signed_to_wallet(),
        "psbt-qr-next": lambda self: self._step_psbt_qr(1),
        "psbt-qr-prev": lambda self: self._step_psbt_qr(-1),
        "input-qr-next": lambda self: self._step_input_qr(1),
        "input-qr-prev": lambda self: self._step_input_qr(-1),
        "input-explorer-next": lambda self: self._step_input_explorer(1),
        "input-explorer-prev": lambda self: self._step_input_explorer(-1),
        "psbt-op-next": lambda self: self._step_psbt_op(1),
        "psbt-op-prev": lambda self: self._step_psbt_op(-1),
        "addresses": _act_addresses,
        "address-receive": _act_address_receive,
        "address-change": _act_address_change,
        "address-tools": lambda self: self.go("address-tools"),
        "address-find": _act_address_find,
        "address-find-receive": _act_address_find_receive,
        "address-find-change": _act_address_find_change,
        "address-find-dec": _act_address_find_dec,
        "address-find-inc": _act_address_find_inc,
        "address-find-edit": lambda self: self._edit_address_index(),
        "address-find-show": _act_address_find_show,
        "address-verify": lambda self: self.go("address-verify"),
        "address-type": _act_address_type,
        "address-scan": _act_address_scan,
        "address-sd": lambda self: self._open_sd("address"),
        "address-sign": lambda self: self._open_address_sign(),
        "address-message-manual": lambda self: self._begin_address_message(""),
        "address-message-sd": lambda self: self._open_sd("address-message"),
        "address-message-scan": lambda self: self._open_address_message_scan(),
        "address-verify-text": lambda self: self._verify_entered_address(self.address_text),
        "address-go": lambda self: self._open_found_address(),
        "psbt-search-start": lambda self: self._start_psbt_search(),
        "psbt-search-stop": lambda self: self._stop_psbt_search(),
        "psbt-search-confirm": lambda self: self._confirm_psbt_search(),
        "sign-transaction": lambda self: self._open_sign_transaction(),
        "psbt-scan": lambda self: self._open_psbt_scan(),
        "psbt-sd": lambda self: self._open_sd("psbt"),
        "sign-message": lambda self: self._open_sign_message(),
        "message-scan": lambda self: self._open_message_scan(),
        "message-sd": lambda self: self._open_sd("message"),
        "message-continue": lambda self: self._continue_message(),
        "message-hide": lambda self: self._hide_message_keyboard(),
        "message-keyboard": lambda self: None,
        "message-focus": lambda self: self._focus_message(),
        "message-sign": lambda self: self._sign_message(),
        "message-export": lambda self: self._open_message_export(),
        "message-wallet": lambda self: self._return_to_message_wallet(),
    }

    def _act(self, action: str):
        if action.startswith("fs-"):
            self.fs.act(action)
            return
        if action.startswith("gpg-"):
            self.gpg.act(action)
            return
        handler = self._EXACT_ACTIONS.get(action)
        if handler is not None:
            handler(self)
            return
        if action.startswith("descriptor-pick-"):
            self.descriptor_key_index = int(action[len("descriptor-pick-") :])
            self._load_chosen_descriptor_key()
            return
        if action.startswith("pick-ss-"):
            fingerprint = bytes.fromhex(action[len("pick-ss-") :])
            self.singlesig_selected = None if fingerprint == self.singlesig_selected else fingerprint
        elif action.startswith("toggle-ms-"):
            fingerprint = bytes.fromhex(action[len("toggle-ms-") :])
            if fingerprint in self.multisig_selected:
                self.multisig_selected.remove(fingerprint)
            elif len(self.multisig_selected) >= MAX_MULTISIG_KEYS:
                self.set_error(f"A multisig wallet can have at most {MAX_MULTISIG_KEYS} keys.")
            else:
                self.multisig_selected.add(fingerprint)
            self._clamp_multisig_threshold()
        elif action.startswith("sd-into:"):
            self.sd_dir = action[len("sd-into:") :]
            self.scroll["sd"] = 0
        elif action.startswith("sd-read:"):
            self._read_sd_file(action[len("sd-read:") :])
        elif action.startswith("sd-write:"):
            self._choose_export_file(action[len("sd-write:") :])
        elif action.startswith("export-format-"):
            self._choose_export_format(int(action[len("export-format-") :]))
        elif action.startswith("search-field-"):
            field, operation = action[len("search-field-"):].rsplit("-", 1)
            if self.psbt_search_active():
                return
            if operation == "edit":
                self._edit_search_index(field)
            else:
                value = getattr(self, "psbt_search_" + field)
                self._set_search_index(field, max(0, min(MAX_INDEX, value + (1 if operation == "inc" else -1))))
        elif action.startswith("psbt-search-"):
            self._begin_psbt_search(action[len("psbt-search-") :])
        elif action.startswith("psbt-opreturn-"):
            self._open_psbt_opreturn(int(action[len("psbt-opreturn-") :]))
        elif action.startswith("psbt-input-qr-"):
            self._open_input_qr(int(action[len("psbt-input-qr-") :]))
        elif action.startswith("psbt-sign-"):
            self._begin_psbt_signing(bytes.fromhex(action[len("psbt-sign-") :]))
        elif action.startswith("account-dec-"):
            if self._warn_before_account_change(action):
                return
            self._step_account(bytes.fromhex(action[len("account-dec-") :]), -1)
        elif action.startswith("account-inc-"):
            if self._warn_before_account_change(action):
                return
            self._step_account(bytes.fromhex(action[len("account-inc-") :]), 1)
        elif action.startswith("account-edit-"):
            if self._warn_before_account_change(action):
                return
            self._edit_account(bytes.fromhex(action[len("account-edit-") :]))
        elif action.startswith("account-key-"):
            self._type_account(action[len("account-key-") :])
        elif action.startswith("fee-limit-key-"):
            self._type_fee_limit(action[len("fee-limit-key-") :])
        elif action.startswith("dropdown-pick-"):
            name, key = action[len("dropdown-pick-") :].rpartition("-")[::2]
            if name == "entropy-words":
                self.entropy_words = int(key)
            elif name == "singlesig-script":
                self.singlesig_role = SINGLESIG_TAPROOT if key == "taproot" else SINGLESIG_NATIVE
                if self.singlesig_selected not in self._singlesig_candidates():
                    self.singlesig_selected = None
            elif name == "multisig-m":
                self.multisig_m = int(key)
            elif name == "language":
                self._choose_language(key, persist=self.screen == "warning")
            elif name == "network" and key != self.session.network:
                if self.session.network == "main" and key != "main":
                    self._pending_network = key
                    self.confirm = "network-warning"
                else:
                    self.set_notice(self.session.set_network(key))
            elif name.startswith("acct-"):
                self._pick_account(bytes.fromhex(name[len("acct-") :]), int(key))
            elif name == "external-format":
                self.external_format = key
            elif name == "seed-length":
                self._set_seed_length(int(key))
            elif name == "bip85-words":
                self.bip85_words = int(key)
            elif name.startswith("gpg-"):
                self.gpg.choose(name, key)
            self.open_dropdown = None
        elif action.startswith("dropdown-"):
            name = action[len("dropdown-") :]
            if name.startswith("acct-") and self._warn_before_account_change(action):
                return
            if name == "seed-length":
                self._seed_title_count = 0
            self.open_dropdown = None if self.open_dropdown == name else name
        elif action.startswith("die-") and action[4:].isdigit():
            self.entropy_scroll_stick = True
            self._push_entropy(action[4:], "123456")
        elif action.startswith("coin-"):
            self.entropy_scroll_stick = True
            self._push_entropy(action[5:], "01")
        elif action.startswith("open-license-"):
            self.license_index = int(action[len("open-license-") :])
            self.scroll["license"] = 0
            self.go("license")
        elif action.startswith("nav-"):
            if self.screen == "wallet":
                self._restore_wallet_accounts()
            target = action[4:]
            if self.screen == "seed" or target == "seed":
                self._seed_title_count = 0
            self.screen = target
            self.back = []
            self.menu = False
            self.add_menu = False
        elif action.startswith("len-"):
            self._set_seed_length(int(action[4:]))
        elif action.startswith("pick-"):
            self._pick_word(action[5:])
        elif action.startswith("key-"):
            self._seed_key(action[4:])
        elif action.startswith("cursor-"):
            self.word_cursor = max(0, min(len(self.word_prefix), int(action[7:])))
        elif action.startswith("wallet-key-"):
            self._ask_wallet_key(bytes.fromhex(action[len("wallet-key-") :]))
        elif action.startswith("open-fp-"):
            rest = action[len("open-fp-") :]
            hex_fp, separator, index_text = rest.partition("-")
            self.selected_fp = bytes.fromhex(hex_fp)
            self.selected_key_index = int(index_text) if separator else 0
            self.slip_labels = False
            self.go("key")
        elif action.startswith("open-wallet-"):
            self.wallet_index = int(action[12:])
            self.scroll["wallet"] = 0
            self._remember_wallet_accounts()
            self.go("wallet")
        elif action.startswith("passkey-"):
            self._passphrase_key(action[len("passkey-") :])
        elif action.startswith("passcur-"):
            index = int(action[8:])
            if self.screen in ("export-name", "fs-name"):
                self.filename_cursor = max(0, min(len(self.filename), index))
            elif self.screen == "address-type":
                self.address_cursor = max(0, min(len(self.address_text), index))
            else:
                self.passphrase_cursor = max(0, min(len(self.passphrase_text), index))
        elif action.startswith("passmode-"):
            self.passphrase_mode = action[len("passmode-") :]
        elif action.startswith("zoom-"):
            self._move_zoom(action[5:])
        elif action.startswith("open-address-"):
            self.address_index = int(action[len("open-address-") :])
            self.scroll["address"] = 0
            self.go("address")
        elif action.startswith("address-search-"):
            if self.address_search_pending is None:
                self.address_search_pending = int(action[len("address-search-") :])
                self.address_search_shown = False
        else:
            self.set_notice("")

    def _generate(self, frame: Frame):
        frame.header("New Seed", "back")
        y = frame.text(
            "Seed generation needs a safe source of randomness. BigSigner does not use a hardware random-number chip (TRNG). Choose dice, coin flips, or the camera.",
            MARGIN,
            HEADER + 16,
            size=TITLE_SIZE,
        )
        field = self._dropdown_field(frame, y + 16, "entropy-words", f"{self.entropy_words} words")
        y = frame.button(field[3] + 16, "Dice", "gen-dice", icon=Icons.DICE, awesome=True)
        y = frame.button(y, "Coins", "gen-coins", icon=Icons.COINS, awesome=True)
        frame.button(y, "Camera", "gen-camera", icon=Icons.CAMERA, awesome=True)
        if self.open_dropdown == "entropy-words":
            self._dropdown_menu(
                frame,
                field,
                "entropy-words",
                (("12", "12 words"), ("24", "24 words")),
                str(self.entropy_words),
            )

    def _hit_above(self, frame: Frame, box, action: str, label: str, reach: int) -> None:
        """A target above the drawn box. It stops at the title bar."""
        left, top, right, _bottom = box
        strip_top = max(HEADER, top - reach)
        if strip_top >= top:
            return
        frame.hit((left, strip_top, right, top), action, label)

    def _dropdown_field(self, frame: Frame, y: int, name: str, label: str, enabled: bool = True, left: int = MARGIN, right: int | None = None):
        height = 64
        box = (left, y, WIDTH - MARGIN if right is None else right, y + height)
        open_now = enabled and self.open_dropdown == name
        if enabled:
            fill, ink, outline = WHITE, INK, BLUE if open_now else LINE
        else:
            fill, ink, outline = (186, 190, 196), (132, 136, 142), (186, 190, 196)
        frame.draw.rounded_rectangle(box, radius=14, fill=fill, outline=outline, width=2)
        logical = t(label)
        rtl = hebrew_layout(logical)
        shown = display(logical) if rtl else logical
        # The chevron sits on the left of a right-aligned value, and on the right otherwise.
        if rtl:
            limit = (box[2] - 20) - (box[0] + 52)
            chevron_x = box[0] + 36
        else:
            limit = (box[2] - 52) - (box[0] + 20)
            chevron_x = box[2] - 36
        size = TITLE_SIZE
        face = font(size)
        while size > 18 and frame.draw.textlength(shown, font=face) > limit:
            size -= 1
            face = font(size)
        _ink_left, top, _ink_right, bottom = frame.draw.textbbox((0, 0), shown, font=face)
        text_y = y + (height - (bottom - top)) / 2 - top
        if rtl:
            text_x = box[2] - 20 - frame.draw.textlength(shown, font=face)
        else:
            text_x = box[0] + 20
        frame.draw.text((text_x, text_y), shown, font=face, fill=ink)
        if rtl:
            frame.mark(logical, frame.draw.textbbox((text_x, text_y), shown, font=face))
        frame.glyph(Icons.CHEVRON_UP if open_now else Icons.CHEVRON_DOWN, chevron_x, y + height / 2, 28, ink if not enabled else MUTED)
        if enabled:
            frame.hit(box, f"dropdown-{name}", label)
            self._hit_above(frame, box, f"dropdown-{name}", label, DROPDOWN_RAISE)
        return box

    def _dropdown_menu(self, frame: Frame, field, name: str, options, selected: str):
        row_h = TITLE_SIZE + 20
        left, _top, right, bottom = field
        menu_h = row_h * len(options)
        menu_top = bottom + 8
        if menu_top + menu_h > HEIGHT - 12:
            menu_top = field[1] - 8 - menu_h
        frame.hit((0, 0, WIDTH, HEIGHT), "dropdown-close", "outside")
        frame.draw.rounded_rectangle((left, menu_top, right, menu_top + menu_h), radius=14, fill=WHITE, outline=LINE, width=2)
        for index, (key, label) in enumerate(options):
            row_top = menu_top + index * row_h
            row = (left, row_top, right, row_top + row_h)
            if key == selected:
                frame.draw.rounded_rectangle(
                    (row[0] + 8, row[1] + 6, row[2] - 8, row[3] - 6),
                    radius=10,
                    fill=(228, 230, 234),
                )
            face = font(TITLE_SIZE)
            logical = t(label)
            rtl = hebrew_layout(logical)
            shown = display(logical) if rtl else logical
            text_left, text_top, text_right, text_bottom = frame.draw.textbbox((0, 0), shown, font=face)
            text_y = row_top + (row_h - (text_bottom - text_top)) / 2 - text_top
            if rtl:
                text_x = right - 20 - text_right
            else:
                text_x = left + 20 - text_left
            frame.draw.text((text_x, text_y), shown, font=face, fill=INK)
            if rtl:
                frame.mark(logical, frame.draw.textbbox((text_x, text_y), shown, font=face))
            if index < len(options) - 1:
                frame.draw.line((left + 16, row[3], right - 16, row[3]), fill=LINE, width=2)
            frame.hit(row, f"dropdown-pick-{name}-{key}", label)
        # Registered after the rows, so a press reported above an item still
        # chooses that item, and the center of the row above it does not.
        for index, (key, label) in enumerate(options):
            row_top = menu_top + index * row_h
            raise_by = min(24, row_h // 2 - 1)
            self._hit_above(
                frame,
                (left, row_top, right, row_top + row_h),
                f"dropdown-pick-{name}-{key}",
                label,
                raise_by,
            )

    def _dice(self, frame: Frame):
        target = 50 if self.entropy_words == 12 else 99
        frame.header(f"Dice {len(self.entropy_digits)}/{target}", "back")
        y = frame.text("Enter each face as a digit from 1 to 6.", MARGIN, HEADER + 16, size=TITLE_SIZE)
        pad_top = _dice_pad_top()
        self._entropy_log(frame, y + 8, pad_top - 16)
        self._dice_pad(frame, pad_top)
        frame.button(HEIGHT - 110, "Undo", "entropy-undo")

    def _coins(self, frame: Frame):
        target = 128 if self.entropy_words == 12 else 256
        frame.header(f"Coins {len(self.entropy_digits)}/{target}", "back")
        y = frame.text("Enter each flip as 0 or 1.", MARGIN, HEADER + 16, size=TITLE_SIZE)
        pad_top = _coin_pad_top()
        self._entropy_log(frame, y + 8, pad_top - 16)
        self._coin_pad(frame, pad_top)
        frame.button(HEIGHT - 110, "Undo", "entropy-undo")

    def _in_entropy_log(self, x: int, y: int) -> bool:
        box = self.entropy_scroll_box
        if self.screen not in ("dice", "coins") or box is None or self.entropy_scroll_max <= 0:
            return False
        left, top, right, bottom = box
        return left <= x < right and top <= y < bottom

    def _entropy_log(self, frame: Frame, top: int, bottom: int):
        """Show the values entered so far. The white panel scrolls once they no longer fit."""
        self.entropy_scroll_max = 0
        self.entropy_scroll_box = None
        viewport = bottom - top
        if viewport < 20:
            return
        pad = 14
        panel = (MARGIN, top, WIDTH - MARGIN, bottom)
        frame.draw.rounded_rectangle(panel, radius=16, fill=WHITE, outline=LINE)
        digits = self.entropy_digits
        if not digits:
            return
        columns = 10
        size = 36
        face = font(size, mono=True)
        digit_w = frame.draw.textlength("0", font=face)
        ink_left, ink_top, _ink_right, ink_bottom = frame.draw.textbbox((0, 0), "0", font=face)
        text_h = ink_bottom - ink_top
        row_gap = 16
        row_h = text_h + row_gap
        rows = (len(digits) + columns - 1) // columns
        content_h = rows * text_h + max(0, rows - 1) * row_gap
        inner_w = WIDTH - 2 * MARGIN - 2 * pad
        inner_h = viewport - 2 * pad
        gap = (inner_w - columns * digit_w) / (columns - 1)
        inner_left = MARGIN + pad
        inner_top = top + pad

        def paint(draw, origin_x: int, origin_y: int, scroll: int):
            for index, digit in enumerate(digits):
                row, column = divmod(index, columns)
                x = origin_x + column * (digit_w + gap) - ink_left
                y = origin_y + row * row_h - scroll - ink_top
                draw.text((x, y), digit, font=face, fill=INK)

        if content_h <= inner_h:
            paint(frame.draw, inner_left, inner_top, 0)
            return
        max_scroll = content_h - inner_h
        self.entropy_scroll_max = max_scroll
        if self.entropy_scroll_stick:
            self.entropy_scroll = max_scroll
        else:
            self.entropy_scroll = max(0, min(self.entropy_scroll, max_scroll))
        self.entropy_scroll_box = panel
        layer = Image.new("RGB", (inner_w, inner_h), WHITE)
        paint(ImageDraw.Draw(layer), 0, 0, self.entropy_scroll)
        frame.image.paste(layer, (inner_left, inner_top))

    def _dice_pad(self, frame: Frame, top: int):
        cols = 3
        gap = 12
        width = (WIDTH - 2 * MARGIN - gap * (cols - 1)) // cols
        height = 110
        for index, digit in enumerate("123456"):
            column = index % cols
            row = index // cols
            x = MARGIN + column * (width + gap)
            y = top + row * (height + gap)
            box = (x, y, x + width, y + height)
            frame.draw.rounded_rectangle(box, radius=16, fill=BLUE)
            _paint_die_face(frame.draw, box, digit)
            frame.hit(box, f"die-{digit}", digit)

    def _coin_pad(self, frame: Frame, top: int):
        cols = 2
        gap = 12
        width = (WIDTH - 2 * MARGIN - gap * (cols - 1)) // cols
        height = 140
        face = font(40)
        for index, digit in enumerate("01"):
            x = MARGIN + index * (width + gap)
            box = (x, top, x + width, top + height)
            frame.draw.rounded_rectangle(box, radius=16, fill=BLUE)
            text_width = frame.draw.textlength(digit, font=face)
            frame.draw.text((x + (width - text_width) / 2, top + (height - 40) / 2), digit, font=face, fill=WHITE)
            frame.hit(box, f"coin-{digit}", digit)

    def _open_sd(self, expect: str):
        self.add_menu = False
        self.sd_expect = expect
        self.sd_mode = "load"
        self.sd_dir = ""
        self.scroll["sd"] = 0
        self.go("storage")

    def _storage(self, frame: Frame):
        title = "File System" if self.sd_mode == "manage" else "Export" if self.sd_mode == "export" else "Load from File"
        frame.header(title, "menu" if self.screen == "filesystem" else "back")
        y = frame.button(HEADER + 24, "SD Card", "storage-sd")
        frame.button(y, "Temporary FS", "storage-temporary")

    def _choose_storage(self, storage: str):
        try:
            list_folder("", storage=storage)
        except SdError as exc:
            self.set_error(str(exc))
            return
        self.sd_storage = storage
        self.sd_dir = ""
        self.scroll["sd"] = 0
        self.go("sd")

    def _read_sd_file(self, relative: str):
        if self.sd_expect in ("gpg-key", "gpg-verify", "gpg-sign-file", "gpg-encrypt-file", "gpg-aes-file", "gpg-aes-pass", "gpg-decrypt-file", "gpg-decrypt-pass"):
            self.gpg.accept_file(relative)
            return
        if self.sd_expect == "psbt":
            self._read_psbt_file(relative)
            return
        try:
            text = read_text(relative, raw=self.sd_expect in ("message", "address-message"), storage=self.sd_storage)
        except SdError as exc:
            message = str(exc)
            if message == "That file is not text." and self.sd_expect in (
                "key",
                "descriptor",
                "address",
                "message",
            ):
                try:
                    data = read_bytes(relative, storage=self.sd_storage)
                except SdError:
                    data = b""
                if is_binary_psbt(data):
                    message = wrong_type_message(
                        "binary-psbt",
                        self.sd_expect,
                        "file",
                        self.session.network,
                    )
            if self.sd_expect == "address":
                self.set_error(message)
                return
            if self.sd_expect == "message":
                self.set_error(message)
                self._return_to_message_source()
                return
            if self.sd_expect == "address-message":
                self.set_error(message)
                self._return_to_address_message()
                return
            self._show_load_error(message, self.sd_expect)
            return
        if self.sd_expect == "address":
            self._verify_loaded_address(text, "file")
            return
        if self.sd_expect == "message":
            self._load_sign_message(text, "file")
            return
        if self.sd_expect == "address-message":
            self._begin_address_message(text)
            return
        self._import_payload(text, self.sd_expect, "file")

    def _read_psbt_file(self, relative: str):
        try:
            data = read_bytes(relative, storage=self.sd_storage)
        except SdError as exc:
            self.set_error(str(exc))
            self._return_to_load_psbt()
            return
        if is_binary_psbt(data):
            self._accept_psbt_text(data, "file")
            return
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            self.set_error("That file is not text.")
            self._return_to_load_psbt()
            return
        if "\x00" in text:
            self.set_error("That file is not text.")
            self._return_to_load_psbt()
            return
        self._accept_psbt_text(text.strip(), "file")

    def _open_export(self, source: str):
        self.qr_source = source
        if not self._key_qr_formats():
            self.set_error("This key is no longer loaded.")
            return
        self.export_return = self.screen
        self.export_back = list(self.back)
        self.go("export-format")

    def _open_seed_export(self):
        _record, key = self._stored_key()
        if key is None or not key.has_seed:
            self.set_error("This seed is no longer loaded.")
            return
        self.export_label = "Seed"
        self.export_text = " ".join(key.mnemonic)
        self.export_return = self.screen
        self.export_back = list(self.back)
        self.scroll["seed-backup"] = 0
        self.go("seed-backup")

    def _continue_seed_export(self):
        self.export_binary = False
        self.sd_mode = "export"
        self.sd_dir = ""
        self.scroll["sd"] = 0
        self.go("storage")

    def _seed_backup(self, frame: Frame):
        _record, key = self._stored_key()
        if key is None or not key.has_seed:
            frame.header("Export Seed", "back")
            frame.text("This seed is no longer loaded.", MARGIN, HEADER + 24, size=TITLE_SIZE)
            return
        paragraphs = [
            "A seed backup should include a physical copy, not only a file. Keep the words on paper or on metal as well.",
            "If you export to an SD card, wipe it thoroughly before it is used in any device connected to the internet. Deleting the file is not enough.",
        ]
        if key.passphrase:
            paragraphs.append("This file does not include the passphrase.")
        y = HEADER + 24
        y += 34 + 16
        for paragraph in paragraphs:
            y += self._text_height(frame, paragraph, TITLE_SIZE) + 12
        button_h = frame.button_height("Continue")
        offset = self._scroll_offset("seed-backup", y, clearance=button_h + 28)
        self._centered_text(frame, "Warning", HEADER + 24 - offset, 34, RED)
        text_y = HEADER + 24 + 34 + 16 - offset
        for paragraph in paragraphs:
            text_y = frame.text(paragraph, MARGIN, text_y, size=TITLE_SIZE, fill=RED)
            text_y += 12
        frame.button(HEIGHT - 16 - button_h, "Continue", "seed-backup-continue")
        frame.header("Export Seed", "back")

    def _open_wallet_export(self):
        if self.wallet_index >= len(self.session.wallets):
            self.set_error("This wallet is no longer loaded.")
            return
        try:
            descriptor = self.session.descriptor_text(self.wallet_index)
            text = bsms_text(descriptor, self.session.network)
        except (SessionError, ParseError) as exc:
            self.set_error(str(exc))
            return
        self.export_label = "BSMS"
        self.export_text = text
        self.export_return = self.screen
        self.export_back = list(self.back)
        self.export_binary = False
        self.sd_mode = "export"
        self.sd_dir = ""
        self.scroll["sd"] = 0
        self.go("storage")

    def _open_address_export(self):
        if self.wallet_index >= len(self.session.wallets):
            self.set_error("This wallet is no longer loaded.")
            return
        try:
            address = self.session.addresses(self.wallet_index, self.address_branch, self.address_index, 1)[0]
        except SessionError as exc:
            self.set_error(str(exc))
            return
        self.export_label = "Address"
        self.export_binary = False
        self.export_text = address
        self.export_return = "address"
        self.export_back = list(self.back)
        self.sd_mode = "export"
        self.sd_dir = ""
        self.scroll["sd"] = 0
        self.go("storage")

    def _choose_export_format(self, index: int):
        formats = self._key_qr_formats()
        if index < 0 or index >= len(formats):
            return
        name, payload = formats[index]
        if name == "Key Expression":
            payload = f"{payload}/<0;1>/*"
        self.export_label = name
        self.export_binary = False
        self.export_text = payload
        self.sd_mode = "export"
        self.sd_dir = ""
        self.scroll["sd"] = 0
        self.go("storage")

    def _choose_export_file(self, relative: str):
        self.export_path = relative
        self.confirm = "replace-file"

    def _open_export_name(self):
        self.filename = self._unused_export_name(self._suggested_export_name())
        self.filename_cursor = len(self.filename)
        self.passphrase_mode = "lower"
        self.go("export-name")

    def _unused_export_name(self, name: str) -> str:
        """Keep the suggested name, or add `` (1)``, `` (2)``, … before its extension."""
        try:
            entries = list_folder(self.sd_dir, storage=self.sd_storage)
        except SdError:
            return name
        return _unused_filename(name, {entry["name"] for entry in entries})

    def _suggested_export_name(self) -> str:
        if self.export_label in ("GPG Public Key", "GPG Private Key", "GPG Private Subkey") and self.gpg.selected is not None:
            kind = "public" if self.export_label == "GPG Public Key" else "private"
            fingerprint = self.gpg.export_fingerprint or self.gpg.selected.fingerprint
            return f"{fingerprint}-{kind}.asc"
        if self.export_label == "PSBT":
            if self.export_binary:
                return "transaction-signed.psbt"
            return "transaction-signed-base64.psbt"
        if self.export_label == "Signature" and self.wallet_index < len(self.session.wallets):
            fingerprint = self.session.wallets[self.wallet_index].fingerprints[0].hex()
            return f"{fingerprint}-signature.txt"
        if self.export_label == "Address" and self.wallet_index < len(self.session.wallets):
            wallet = self.session.wallets[self.wallet_index]
            fingerprint = wallet.fingerprints[0].hex()
            branch = "receive" if self.address_branch == 0 else "change"
            return f"{fingerprint}-{branch}-{self.address_index}.txt"
        if self.export_label == "BSMS" and self.wallet_index < len(self.session.wallets):
            title = self._wallet_title(self.session.wallets[self.wallet_index])
            return "-".join(title.lower().split()) + ".bsms"
        record = self.session.fingerprints.get(self.selected_fp)
        fingerprint = "key" if record is None else record.fingerprint.hex()
        label = self.export_label.split()[0].lower() if self.export_label else "key"
        if label == "key":
            label = "key-expression"
        return f"{fingerprint}-{label}.txt"

    def _save_new_export_file(self):
        name = self.filename.strip()
        if not name or name in {".", ".."} or "/" in name or "\\" in name or "\x00" in name:
            self.set_error("Choose a different file name.")
            return
        relative = child_path(self.sd_dir, name)
        try:
            exists = file_exists(relative, storage=self.sd_storage)
        except SdError as exc:
            self.set_error(str(exc))
            return
        self.export_path = relative
        if exists:
            self.confirm = "replace-file"
            return
        self._write_export()

    def _write_export(self):
        try:
            if self.export_binary:
                write_bytes(self.export_path, self.export_bytes, storage=self.sd_storage)
            else:
                write_text(self.export_path, self.export_text, storage=self.sd_storage)
        except SdError as exc:
            self.set_error(str(exc))
            return
        name = Path(self.export_path).name
        self.sd_mode = "load"
        self.set_notice(f"Saved {name}.")
        self.screen = self.export_return or "keys"
        self.back = list(self.export_back)

    def _export_format(self, frame: Frame):
        frame.header("Export format", "back")
        formats = self._key_qr_formats()
        if not formats:
            frame.text("This key is no longer loaded.", MARGIN, HEADER + 24, size=TITLE_SIZE)
            return
        y = HEADER + 24
        for index, (name, _payload) in enumerate(formats):
            y = frame.button(y, name, f"export-format-{index}")

    def _export_name(self, frame: Frame):
        frame.header("New file", "back")
        box = (MARGIN, HEADER + 16, WIDTH - MARGIN, HEADER + 88)
        self._paint_hscroll_field(frame, box, self.filename, self.filename_cursor, "File name")
        frame.button(box[3] + 12, "Save", "export-save-new")
        self._passphrase_keyboard(frame)

    def _sd(self, frame: Frame):
        exporting = self.sd_mode == "export"
        managing = self.sd_mode == "manage"
        place_labels = {
            "move": ("Move Here", "fs-move-here"),
            "copy": ("Select Folder", "fs-copy-folder"),
            "gzip": ("Select Folder", "fs-gzip-folder"),
            "gunzip": ("Extract Here", "fs-gunzip-here"),
        }
        placing = self.sd_mode in place_labels
        title = "SD Card" if self.sd_storage == "sd" else "Temporary FS"
        try:
            entries = list_folder(self.sd_dir, storage=self.sd_storage)
            usage = disk_usage(storage=self.sd_storage) if exporting or managing or placing else None
        except SdError as exc:
            frame.header(title, "back")
            frame.text(str(exc), MARGIN, HEADER + 24, size=TITLE_SIZE)
            return
        rows = []
        if self.sd_dir:
            rows.append(("..", "fs-move-up" if placing else "sd-up"))
        for entry in entries:
            relative = child_path(self.sd_dir, entry["name"])
            if entry["kind"] == "dir":
                verb = "fs-move-into" if placing else "sd-into"
                rows.append((entry["name"] + "/", f"{verb}:{relative}"))
            elif not placing:
                if self.sd_expect == "gpg-sign-folder":
                    rows.append((entry["name"], ""))
                else:
                    verb = "fs-select" if managing else "sd-write" if exporting else "sd-read"
                    rows.append((entry["name"], f"{verb}:{relative}"))
        usage_height = 32 if usage is not None else 0
        list_top = HEADER + 60 + usage_height
        name_width = WIDTH - 2 * MARGIN - 32
        face = font(TITLE_SIZE)
        placed = []
        top = list_top
        for label, action in rows:
            lines = _filename_lines(frame.draw, label, face, name_width)
            height = _sd_row_height(len(lines))
            placed.append((top, height, lines, label, action))
            top += height + 8
        end = top if placed else list_top
        signing_folder = self.sd_expect == "gpg-sign-folder"
        place_label = place_labels[self.sd_mode][0] if placing else "Sign This Folder" if signing_folder else "New File"
        button_h = frame.button_height(place_label) if exporting or placing or signing_folder else 0
        clearance = button_h + 28 if exporting or placing or signing_folder else 96
        list_bottom = HEIGHT - clearance if exporting or placing or signing_folder else HEIGHT
        offset = self._scroll_offset("fs-move" if placing else "sd", end, clearance=clearance)
        for row_top, height, lines, label, action in placed:
            self._sd_row(frame, row_top - offset, list_top, list_bottom, height, lines, label, action)
        if exporting or placing:
            frame.draw.rectangle((0, list_bottom, WIDTH, HEIGHT), fill=PAPER)
            if placing:
                label, action = place_labels[self.sd_mode]
                enabled = True
                if self.sd_mode == "move":
                    current = child_path(self.sd_dir, Path(self.fs.path).name)
                    enabled = self.sd_storage != self.fs.storage or current != self.fs.path
                frame.button(HEIGHT - 16 - button_h, label, action, enabled=enabled)
            else:
                frame.button(HEIGHT - 16 - button_h, "New File", "export-new")
        elif signing_folder:
            frame.draw.rectangle((0, list_bottom, WIDTH, HEIGHT), fill=PAPER)
            frame.button(HEIGHT - 16 - button_h, "Sign This Folder", "gpg-sign-folder-here")
        frame.header(title, "back")
        frame.draw.rectangle((0, HEADER, WIDTH, list_top), fill=PAPER)
        if usage is not None:
            total, used, free = usage
            used_text = human_bytes(used)
            total_text = human_bytes(total)
            free_text = human_bytes(free)
            if hebrew():
                # Keep each size run left-to-right so the numbers stay with their units.
                embed, pop = "\u202a", "\u202c"
                usage_text = (
                    f"{t('Used:')} {embed}{used_text} / {total_text}{pop} "
                    f"{t('Free:')} {embed}{free_text}{pop}"
                )
            else:
                usage_text = f"Used: {used_text} / {total_text} Free: {free_text}"
            usage_size = 24
            while usage_size > 8 and frame.draw.textlength(usage_text, font=font(usage_size)) > WIDTH - 2 * MARGIN:
                usage_size -= 1
            frame.text(usage_text, MARGIN, HEADER + 12, size=usage_size, fill=MUTED)
        shown = _one_line(frame, "/" + self.sd_dir.lstrip("/"), TITLE_SIZE, WIDTH - 2 * MARGIN)
        frame.text(shown, MARGIN, HEADER + 12 + usage_height, size=TITLE_SIZE, fill=MUTED, mono=True)
        if not entries:
            if placed:
                row_top, height, _lines, _label, _action = placed[0]
                message_y = row_top - offset + height + 12
            else:
                message_y = list_top
            message = "This folder is empty." if self.sd_dir else f"This {title} is empty."
            frame.text(message, MARGIN, message_y, size=TITLE_SIZE)
        if managing:
            if self.add_menu:
                self._speed_dial(frame, (("New Folder", "fs-new-directory", Icons.FOLDER), ("New File", "fs-new-file", Icons.FILE)))
            self._plus(frame, "toggle-add", Icons.CLOSE if self.add_menu else Icons.PLUS)

    def _sd_row(self, frame: Frame, top: int, list_top: int, list_bottom: int, height: int, lines: list[str], label: str, action: str):
        if top >= list_bottom or top + height <= list_top:
            return
        frame.draw.rounded_rectangle((MARGIN, top, WIDTH - MARGIN, top + height), radius=14, fill=WHITE, outline=LINE)
        y = top + 20
        face = font(TITLE_SIZE)
        for line in lines:
            if y + TITLE_SIZE > list_top:
                frame.draw.text((MARGIN + 16, y), line, font=face, fill=INK)
            y += TITLE_SIZE + 8
        if action:
            frame.hit((MARGIN, max(top, list_top), WIDTH - MARGIN, min(top + height, list_bottom)), action, label)

    def camera_preview_box(self):
        """Where the live camera picture is drawn, in screen pixels. None hides it."""
        if self.confirm == "seed-warning":
            return None
        if self.screen == "scan":
            return (0, HEADER, WIDTH, HEIGHT - 108)
        if self.screen == "camera" and self.camera_purpose == "gpg" and self.gpg.camera_for in ("sign", "aes"):
            return (MARGIN, self._camera_scene_top(), WIDTH - MARGIN, HEIGHT - 360)
        if self.screen == "camera":
            return (MARGIN, self._camera_scene_top(), WIDTH - MARGIN, HEIGHT - 290)
        return None

    def remember_camera_frame(self, data: bytes):
        """Keep a recent picture so Capture can mix it into the new seed."""
        if self.screen != "camera" or not data:
            return
        self.camera_frames.append(data)
        if len(self.camera_frames) > 8:
            self.camera_frames = self.camera_frames[-8:]
        self.camera_final = data

    def _viewfinder(self, frame: Frame):
        box = self.camera_preview_box()
        if box is None:
            return
        frame.draw.rectangle(box, fill=(12, 14, 18))

    def scan_prompt(self) -> str:
        """The line under the viewfinder. A missing camera replaces the instruction."""
        if self.camera_unavailable:
            return "The camera is not available."
        if self.qr_sequence.expected > 1 and self.qr_sequence.received:
            if self.scan_kind == "psbt" and self.qr_sequence.received < self.qr_sequence.expected:
                return f"Scanned {self.qr_sequence.received} of {self.qr_sequence.expected}"
            if self.qr_sequence.received < self.qr_sequence.expected:
                return f"Scanned {self.qr_sequence.received} of {self.qr_sequence.expected} parts."
            return "Reading the QR sequence."
        if self.scan_kind == "descriptor":
            return "Point the camera at one wallet descriptor QR code."
        if self.scan_kind == "address":
            return "Point the camera at an address QR code."
        if self.scan_kind == "message":
            return "Point the camera at one message signing QR code."
        if self.scan_kind == "address-message":
            return "Point the camera at the message."
        if self.scan_kind == "psbt":
            return "Point the camera at the PSBT QR code."
        if self.scan_kind == "verify-key":
            return "Point the camera at the key expression QR code."
        return "Point the camera at one QR code."

    def _scan(self, frame: Frame):
        if self.scan_kind == "descriptor":
            title = "Scan descriptor"
        elif self.scan_kind == "address":
            title = "Scan Address"
        elif self.scan_kind in ("message", "address-message"):
            title = "Scan Message"
        elif self.scan_kind == "psbt":
            title = "Scan PSBT"
        elif self.scan_kind == "verify-key":
            title = "Verify QR Code"
        else:
            title = "Scan QR"
        frame.header(title, "back")
        self._viewfinder(frame)
        frame.text(
            self.scan_prompt(),
            MARGIN,
            HEIGHT - 96,
            size=TITLE_SIZE,
            fill=RED if self.camera_unavailable else INK,
        )

    def _show_load_error(self, message: str, expect: str):
        """Replace a scan or SD-card failure toast with its own screen."""
        self.load_error = message
        self.load_error_home = "wallets" if expect == "descriptor" else "keys"
        self.notice = ""
        self.notice_until = None
        self.notice_error = False
        self.confirm = None
        self.menu = False
        self.add_menu = False
        self.open_dropdown = None
        self.back = []
        self.screen = "load-error"

    def _load_error(self, frame: Frame):
        title = "Error loading wallet" if self.load_error_home == "wallets" else "Error loading key"
        frame.header(title)
        frame.text(self.load_error or "The key could not be loaded.", MARGIN, HEADER + 28, size=BODY_SIZE, fill=RED)
        frame.button(HEIGHT - 110, "OK", "load-error-ok")

    def accept_qr(self, text: str | bytes):
        """Import a payload read from a QR code. Ignored unless the scan screen is open."""
        if self.screen != "scan" or self.confirm == "seed-warning":
            return
        if self.scan_kind == "gpg-key":
            self.gpg.accept_key(text)
            return
        if self.scan_kind == "file":
            self.fs.accept_qr(text)
            return
        if self.scan_kind == "verify-key":
            if isinstance(text, bytes):
                text = text.decode("utf-8", "replace")
            self._accept_key_verification(text)
            return
        if isinstance(text, bytes):
            if self.scan_kind == "psbt" and is_binary_psbt(text):
                self._accept_psbt_qr(text)
                return
            # Compact SeedQR uses a one-to-one byte mapping in the shared parser.
            # Do not use UTF-8, which can reject or change the length of entropy.
            text = text.decode("latin-1")
        if self.scan_kind == "address":
            try:
                payload = self.qr_sequence.take(text, self.session.network, "QR code", "address")
            except SessionError as exc:
                self.qr_sequence.reset()
                self.set_error(str(exc))
                self._return_to_verify()
                return
            if payload is None:
                return
            self.qr_sequence.reset()
            self._verify_loaded_address(payload, "QR code")
            return
        if self.scan_kind == "message":
            try:
                payload = self.qr_sequence.take(text, self.session.network, "QR code", "message")
            except SessionError as exc:
                self.qr_sequence.reset()
                self.set_error(str(exc))
                self._return_to_message_source()
                return
            if payload is None:
                return
            self.qr_sequence.reset()
            self._load_sign_message(payload, "QR code")
            return
        if self.scan_kind == "psbt":
            self._accept_psbt_qr(text)
            return
        if self.scan_kind == "address-message":
            try:
                payload = self.qr_sequence.take(text, self.session.network, "QR code", "address-message")
            except SessionError as exc:
                self.qr_sequence.reset()
                self.set_error(str(exc))
                self._return_to_address_message()
                return
            if payload is None:
                return
            self.qr_sequence.reset()
            self._begin_address_message(payload)
            return
        try:
            payload = self.qr_sequence.take(text, self.session.network, "QR code", self.scan_kind)
        except SessionError as exc:
            self.qr_sequence.reset()
            self._show_load_error(str(exc), self.scan_kind)
            return
        if payload is None:
            return
        self.qr_sequence.reset()
        self._import_payload(payload, self.scan_kind, "QR code")

    def _import_payload(self, text: str, expect: str, source: str):
        try:
            added = import_scanned(self.session, text, expect=expect, source=source, defer_seed=True)
        except SessionError as exc:
            self._show_load_error(str(exc), expect)
            return
        if added.get("review") == "seed":
            self._open_seed_review(added["words"])
            return
        if added.get("choose") == "descriptor":
            self.descriptor_choice = added
            self.descriptor_key_index = 0
            self.open_dropdown = None
            self.wallet_plan = None
            self.go("descriptor-choice")
            return
        if added.get("review") == "external-key":
            self.wallet_plan = None
            self.pending_external = added["key"]
            self.external_format = "xpub"
            self.open_dropdown = None
            self.scroll["external-review"] = 0
            self.go("external-review")
            return
        if added.get("review") == "wallet":
            self._start_wallet_import(added["text"])
            return
        self._show_imported(added)

    def _defer_seed_warning(self, words: list[str]) -> bool:
        """
        45617374657220456767212043616e20796f7520677565737320746865207365656420746861742077696c6c20646973706c617920746865207761726e696e67206d6573736167653f
        """
        mnemonic = " ".join(_clean_mnemonic(words)).encode("utf-8")
        try:
            if not hmac.compare_digest(hmac.digest(b"big", mnemonic, "sha256"), b'\x88\xfe\xfd\n\xd2\xc2\x8c\xd5\xbc^{\x13k\x8cC\xb4\xd7f\xbe\xd3\xa0\xc9RD\x12\xd4\xac\x18\xc9F\xe0\xeb'):
                return False
            key = hmac.digest(b"signer1", mnemonic, "sha256") + hmac.digest(b"signer2", mnemonic, "sha256")
            message = bytes(left ^ right for left, right in zip(key, b'\xe7}\x0f\xb8\x86L\x80\xe4\xbdx\x0cYyL\xb0\x9f\xc8\xa39}m"E\xd1\xf0\xfbM\xbe\x028"\xc6a\xd2\x9d\xaa\xf5\x02\xe0D\xb7\x1dS\x14\xbf\x0bvZ\xd1>\xe8\x9d?\xd6\x81\x99`\xd4\x06\x86\x93Rq\x8a')).strip(b" ").decode("ascii")
        except UnicodeDecodeError:
            return False
        self._pending_seed_warning = tuple(words)
        self._seed_warning_message = message
        self.confirm = "seed-warning"
        return True

    def _open_seed_review(self, words: list[str]):
        try:
            words = _clean_mnemonic(words)
        except SessionError as exc:
            self._show_load_error(str(exc), "key")
            return
        self.seed_words = words
        self.seed_length = len(words)
        self.word_prefix = ""
        self.word_cursor = 0
        self.seed_grid_stick = True
        self.seed_grid_scroll = 0
        self.go("seed-review")

    def _continue_seed(self, *, warning_confirmed: bool = False):
        try:
            self.seed_words = _clean_mnemonic(self.seed_words)
            if not warning_confirmed and self._defer_seed_warning(self.seed_words):
                return
        except SessionError as exc:
            self.set_error(str(exc))
            return
        self.go("passphrase-ask")

    def note_qr_unsupported(self):
        if self.screen == "scan":
            self.set_error("This browser cannot read QR codes.")

    def _show_imported(self, added: dict, prefer_key: bool = False):
        message = added["message"]
        if added.get("warnings"):
            message = f"{message} {' '.join(added['warnings'])}"
        self.set_notice(message)
        fingerprint = added.get("fingerprint")
        if fingerprint is not None and (prefer_key or "wallet" not in added["message"].lower()):
            self.selected_fp = fingerprint
            record = self.session.fingerprints.get(fingerprint)
            if prefer_key and record is not None and record.keys:
                self.selected_key_index = len(record.keys) - 1
            else:
                self.selected_key_index = 0
            self.back = ["keys"]
            self.scroll["key"] = 0
            self.screen = "key"
            self._ask_seed_wallet()
            return
        self.back = []
        self.screen = "wallets" if self.session.wallets else "keys"
        self.menu = False

    def _camera_scene_top(self) -> int:
        """Top of the viewfinder, just under the pointing sentence."""
        lines = wrap(_CAMERA_MEASURE, t(CAMERA_SCENE), font(TITLE_SIZE), WIDTH - 2 * MARGIN) or [""]
        return HEADER + 16 + len(lines) * (TITLE_SIZE + 8) + 12

    def _camera(self, frame: Frame):
        frame.header("Camera", "back")
        frame.text(CAMERA_SCENE, MARGIN, HEADER + 16, size=TITLE_SIZE)
        self._viewfinder(frame)
        if self.camera_purpose == "gpg":
            detailed = self.gpg.camera_for in ("sign", "aes")
            emulator = sys.platform in ("emscripten", "wasi")
            if emulator:
                caption = "The emulator uses the browser's random source."
            elif self.gpg.camera_for == "sign":
                caption = "This capture is mixed into the OS random number generation entropy. Good randomness is required for some signing algorithms."
            elif self.gpg.camera_for == "aes":
                caption = "This capture is mixed into the OS random number generation entropy. Good randomness is required for AES256 encryption."
            else:
                caption = "This capture is mixed into the OS random number generation entropy"
            frame.text(
                caption,
                MARGIN,
                HEIGHT - 348 if detailed else HEIGHT - 278,
                size=28 if detailed else TITLE_SIZE,
            )
        else:
            frame.text(
                f"This capture makes a {self.entropy_words}-word seed. The same scene on another device will create a different seed.",
                MARGIN,
                HEIGHT - 278,
                size=TITLE_SIZE,
            )
        frame.button(HEIGHT - 110, "Capture", "camera-capture")

    def _entropy(self, frame: Frame):
        words = self.pending_mnemonic.split()
        end = self._entropy_flow(frame, words, paint=False)
        offset = self._scroll_offset("entropy", end, clearance=16)
        self._entropy_flow(frame, words, paint=True, offset=offset)
        frame.header("Back up this seed", "back")

    def _entropy_flow(self, frame: Frame, words: list[str], paint: bool, offset: int = 0) -> int:
        """The backup warning, the word cards, then Continue. Nothing is pinned to the bottom."""
        intro = "Write these words down. They stay in memory only until the device is turned off."
        lines = wrap(frame.draw, t(intro), font(TITLE_SIZE), WIDTH - 2 * MARGIN) or [""]
        y = HEADER + 12
        if paint:
            frame.text(intro, MARGIN, y - offset, size=TITLE_SIZE)
        y += len(lines) * (TITLE_SIZE + 8) + 8
        y = self._flow_word_cards(frame, words, y, paint, offset)
        return self._flow_button(frame, y + 16, "Continue", "entropy-save", paint, offset)

    def _flow_word_cards(self, frame: Frame, words: list[str], y: int, paint: bool, offset: int) -> int:
        """The same one-column cards as the seed display, in the page flow."""
        if not words:
            return y
        columns = SEED_CARD_COLUMNS
        gap = SEED_CARD_GAP
        inset = MARGIN
        pad_x = SEED_CARD_PAD_X
        pad_y = 14
        cell_w = (WIDTH - 2 * inset - gap * (columns - 1)) // columns
        size = _grid_font_size(frame.draw, cell_w - 2 * pad_x, SEED_CARD_FONT)
        face = font(size, mono=True)
        cell_h = size + 2 * pad_y
        rows = (len(words) + columns - 1) // columns
        if paint:
            self._paint_word_cells(
                frame.draw,
                list(enumerate(words, start=1)),
                y - offset,
                0,
                inset,
                cell_w,
                cell_h,
                gap,
                pad_x,
                face,
                columns,
                clip_top=HEADER,
                clip_bottom=HEIGHT,
            )
        return y + rows * cell_h + (rows - 1) * gap

    def _push_entropy(self, digit: str, allowed: str):
        if digit not in allowed:
            return
        if allowed == "123456":
            target = 50 if self.entropy_words == 12 else 99
        else:
            target = 128 if self.entropy_words == 12 else 256
        if len(self.entropy_digits) >= target:
            return
        self.entropy_digits += digit
        if len(self.entropy_digits) != target:
            return
        try:
            if allowed == "123456":
                mnemonic = mnemonic_from_dice(self.entropy_digits)
            else:
                mnemonic = mnemonic_from_coins(self.entropy_digits)
        except ValueError as exc:
            self.set_error(str(exc))
            return
        self._offer_mnemonic(mnemonic)

    def _capture_camera(self):
        if not self.camera_final:
            self.set_error("The camera has not captured a picture yet.")
            return
        if self.camera_purpose == "gpg":
            frames, final = list(self.camera_frames), self.camera_final
            self.camera_purpose = "seed"
            self.gpg.accept_camera(frames, final)
            return
        serial = os.environ.get("BIGSIGNER_CPU_SERIAL", "bigsigner-emulator").encode()
        mnemonic = mnemonic_from_camera(
            self.camera_frames,
            self.camera_final,
            serial,
            str(time.time()),
            words=self.entropy_words,
        )
        self.camera_frames = []
        self.camera_final = b""
        self._offer_mnemonic(mnemonic)

    def _offer_mnemonic(self, mnemonic: str):
        self.pending_mnemonic = mnemonic
        self.scroll["entropy"] = 0
        self.go("entropy")

    def _save_pending_mnemonic(self):
        if not self.pending_mnemonic:
            self.set_error("There is no seed to save.")
            return
        self.seed_words = self.pending_mnemonic.split()
        self.seed_length = len(self.seed_words)
        self.word_prefix = ""
        self.word_cursor = 0
        self.go("passphrase-ask")

    def _boot(self, frame: Frame):
        frame.draw.rectangle((0, 0, WIDTH, HEIGHT), fill=NAVY)
        mark = logo(WIDTH - 48, 280)
        logo_top = 200
        frame.image.paste(mark, ((WIDTH - mark.width) // 2, logo_top), mark)
        y = logo_top + mark.height + 48
        caption_size = 42
        for caption in (f"Version {__version__}", "Fork of SeedSigner"):
            face = font(caption_size)
            caption_width = frame.draw.textlength(caption, font=face)
            x = (WIDTH - caption_width) / 2
            frame.draw.text((x, y), caption, font=face, fill=WHITE)
            frame.mark(caption, frame.draw.textbbox((x, y), caption, font=face))
            y += caption_size + 20
        frame.hit((0, 0, WIDTH, HEIGHT), "boot", "boot")

    def _advance_boot(self):
        if self.screen != "boot":
            return
        # The hold starts when the loading screen is actually shown. By then
        # startup has finished and the SD card is safe to remove.
        if self.boot_until is None:
            self.boot_until = time.monotonic() + BOOT_HOLD
            return
        if time.monotonic() >= self.boot_until:
            self._leave_boot()

    def _leave_boot(self):
        if self.screen != "boot":
            return
        self.screen = "warning"
        self._apply_initial_network()
        self._load_initial_seed()
        self._load_initial_wallet_descriptor()

    def _apply_initial_network(self):
        """The emulator hash can name mainnet, testnet, or regtest before the seed loads."""
        raw = (self.initial_network or "").strip().lower()
        if not raw:
            return
        names = {
            "main": "main",
            "mainnet": "main",
            "test": "test",
            "testnet": "test",
            "regtest": "regtest",
        }
        network = names.get(raw)
        if network is None:
            self._initial_notice("The network must be mainnet, testnet, or regtest.", error=True)
            return
        if network != self.session.network:
            self.session.set_network(network)

    def _load_initial_seed(self):
        raw = os.environ.get("BIGSIGNER_INITIAL_SEED", "").strip()
        if not raw:
            return
        try:
            added = self.session.add_mnemonic(raw)
        except SessionError as exc:
            self._initial_notice(f"BIGSIGNER_INITIAL_SEED: {exc}", error=True)
            return
        self.selected_fp = added["fingerprint"]

    def inject_mnemonic(self, line: str) -> str:
        """Load one seed from an addseed line. The returned line has no words."""
        try:
            words, passphrase = split_line(line)
            added = self.session.add_mnemonic(words, passphrase)
        except SessionError as exc:
            self._initial_notice(str(exc), error=True)
            if str(exc) == "This seed is already loaded.":
                return "seed already loaded"
            return f"seed refused: {exc}"
        self.selected_fp = added["fingerprint"]
        self.selected_key_index = 0
        fingerprint = added["fingerprint"].hex()
        if self.screen in ("boot", "warning"):
            message = added["message"]
            if added.get("warnings"):
                message = f"{message} {' '.join(added['warnings'])}"
            self._initial_notice(message)
            return f"seed {fingerprint}"
        self.menu = False
        self.add_menu = False
        self.confirm = None
        self.open_dropdown = None
        self._press = None
        self._seed_title_count = 0
        self._show_imported(added)
        return f"seed {fingerprint}"

    def _load_initial_wallet_descriptor(self):
        raw = (self.initial_wallet_descriptor or "").strip()
        if not raw:
            return
        try:
            added = self.session.load_descriptor_now(raw)
        except SessionError as exc:
            self._initial_notice(str(exc), error=True)
            return
        message = added["message"]
        if added.get("warnings"):
            message = f"{message} {' '.join(added['warnings'])}"
        self._initial_notice(message)
        wallet = added.get("wallet")
        if wallet is not None and wallet in self.session.wallets:
            self.wallet_index = self.session.wallets.index(wallet)
        fingerprint = added.get("fingerprint")
        if fingerprint is not None and self.selected_fp is None:
            self.selected_fp = fingerprint

    def _initial_notice(self, message: str, *, error: bool = False):
        print(message, file=sys.stderr, flush=True)
        if self.notice:
            self.set_notice(f"{self.notice} {message}", error=self.notice_error or error)
        else:
            self.set_notice(message, error=error)

    def _load_settings(self):
        """Read the card once. A missing file is created here and nowhere else."""
        if self._settings_loaded:
            return
        self._settings_loaded = True
        loaded = load_initial()
        self.language = loaded.language
        self.saved_language = loaded.saved_language
        self.high_fee_sats = loaded.high_fee_sats
        self.saved_high_fee_sats = loaded.saved_high_fee_sats
        set_language(loaded.language)
        if loaded.error:
            self.set_error(loaded.error)

    def _language_dirty(self) -> bool:
        baseline = self.saved_language if self.saved_language is not None else "en"
        return self.language != baseline

    def _fee_baseline(self) -> int:
        if self.saved_high_fee_sats is None:
            return DEFAULT_HIGH_FEE_SATS
        return self.saved_high_fee_sats

    def _settings_dirty(self) -> bool:
        return self._language_dirty() or self.high_fee_sats != self._fee_baseline()

    def _choose_language(self, code: str, *, persist: bool):
        if code not in ("en", "he") or code == self.language:
            return
        self.language = code
        set_language(code)
        if persist:
            self._write_language(code)

    def _save_language(self):
        if self._language_dirty():
            self._write_language(self.language)

    def _save_settings(self):
        if not self._settings_dirty():
            return
        try:
            save_settings(self.language, self.high_fee_sats)
        except (SettingsRejected, SdError):
            self.set_error("Could not save the settings.")
            return
        self.saved_language = self.language
        self.saved_high_fee_sats = self.high_fee_sats
        self.set_notice("Settings saved.")

    def _write_language(self, code: str):
        if code == self.saved_language:
            return
        try:
            save_language(code)
        except (SettingsRejected, SdError):
            self.set_error("Could not save the language.")
            return
        self.saved_language = code
        self.set_notice("Language saved.")

    def _language_menu(self, frame: Frame, field):
        self._dropdown_menu(
            frame,
            field,
            "language",
            (("en", "English"), ("he", "עברית")),
            self.language,
        )

    def _warning(self, frame: Frame):
        # This screen stays in English. The choice is remembered for the screens after Continue.
        self._load_settings()
        with english_layout():
            self._paint_initial(frame)

    def _paint_initial(self, frame: Frame):
        mark = logo(WIDTH - 48, 150)
        logo_top = 28
        frame.image.paste(mark, ((WIDTH - mark.width) // 2, logo_top), mark)
        version = f"Version {__version__}"
        version_size = 28
        version_y = logo_top + mark.height + 12
        face = font(version_size)
        version_width = frame.draw.textlength(version, font=face)
        frame.draw.text(((WIDTH - version_width) / 2, version_y), version, font=face, fill=MUTED)
        frame.mark(version, frame.draw.textbbox(((WIDTH - version_width) / 2, version_y), version, font=face))
        y = frame.text("Choose Language:", MARGIN, version_y + version_size + 20, size=TITLE_SIZE)
        field = self._dropdown_field(frame, y + 8, "language", language_name(self.language))
        frame.text(
            "It is now safe to remove the SD card to guarantee nothing will be saved on permanent storage.",
            MARGIN,
            field[3] + 16,
            size=BODY_SIZE,
        )
        frame.button(HEIGHT - 110, "Continue", "warning-ok")
        if self.open_dropdown == "language":
            self._language_menu(frame, field)

    def _keys(self, frame: Frame):
        y = HEADER + 24
        sections = self._key_sections()
        placed = []
        if not any(items for _title, _icon, _awesome, items in sections):
            frame.text("No keys found. Press the plus button to add a new key.", MARGIN, y, size=BODY_SIZE)
        label_face = font(TITLE_SIZE)
        for title, icon, awesome, items in sections:
            if not items:
                continue
            text_x = MARGIN + TITLE_SIZE + 12
            lines = wrap(frame.draw, title, label_face, WIDTH - MARGIN - text_x) or [""]
            placed.append(("label", y, title, icon, awesome, len(lines)))
            y += len(lines) * (TITLE_SIZE + 8) + 12
            for fingerprint, record, key, index in items:
                placed.append(("card", y, fingerprint, record, key, index))
                y += self._key_card_height(frame, record, key) + 12
        offset = self._scroll_offset("keys", y if placed else HEADER + 24, clearance=_PLUS_CLEARANCE)
        for item in placed:
            if item[0] == "label":
                _kind, top, title, icon, awesome, _line_count = item
                if hebrew_layout(t(title)):
                    icon_right = WIDTH - MARGIN
                    text_right = icon_right - TITLE_SIZE - 12
                    _box_left, ink_top, _box_right, ink_bottom = frame.draw.textbbox((0, 0), "Ag", font=font(TITLE_SIZE))
                    frame.glyph(
                        icon,
                        icon_right - TITLE_SIZE / 2,
                        top - offset + (ink_top + ink_bottom) / 2,
                        TITLE_SIZE,
                        INK,
                        awesome=awesome,
                    )
                    frame.text(
                        title, MARGIN, top - offset, size=TITLE_SIZE,
                        width=text_right - MARGIN, align="right",
                    )
                else:
                    text_x = frame.leading_icon(icon, MARGIN, top - offset, TITLE_SIZE, INK, awesome=awesome)
                    frame.text(title, text_x, top - offset, size=TITLE_SIZE)
            else:
                _kind, top, fingerprint, record, key, index = item
                self._key_card(frame, top - offset, fingerprint, record, key, index)
        frame.header("Bitcoin Keys", "menu")
        if self.add_menu:
            self._speed_dial(
                frame,
                (
                    ("Enter Seed Words", "add-manual", Icons.PENCIL),
                    ("Scan QR Code", "add-scan", Icons.CAMERA),
                    ("Load from File", "add-sd", Icons.FILE),
                    ("New Seed", "add-generate", Icons.DICE),
                ),
            )
        self._plus(frame, "toggle-add", Icons.CLOSE if self.add_menu else Icons.PLUS)

    def _key_sections(self):
        """Seeds, then singlesig external keys, then multisig external keys."""
        seeds = []
        singles = []
        multis = []
        for fingerprint, record in self.session.fingerprints.items():
            if any(key.has_seed for key in record.keys):
                seeds.append((fingerprint, record, None, 0))
                continue
            for index, key in enumerate(record.keys):
                if key.has_seed:
                    continue
                bucket = multis if getattr(key, "role", None) == MULTISIG_NATIVE else singles
                bucket.append((fingerprint, record, key, index))
        seeds.sort(key=lambda item: self._card_added(item[1], True))
        singles.sort(key=self._external_card_sort)
        multis.sort(key=self._external_card_sort)
        return (
            ("Seeds", Icons.KEY, False, seeds),
            ("SingleSig External Keys", Icons.EYE, True, singles),
            ("MultiSig External Keys", Icons.EYE, True, multis),
        )

    def _external_card_sort(self, item):
        _fingerprint, record, key, _index = item
        script = 1 if getattr(key, "role", None) == SINGLESIG_TAPROOT else 0
        account = 0 if key.account is None else key.account
        return (record.nickname.casefold(), script, account)

    def _key_card_height(self, frame: Frame, record, key=None) -> int:
        return self._key_card_body(frame, 0, record, None, paint=False, only=key) - 0

    def _external_script(self, key) -> str:
        """Native-Segwit or Taproot. The section title already says singlesig or multisig."""
        if getattr(key, "role", None) == SINGLESIG_TAPROOT:
            return "Taproot"
        return "Native-Segwit"

    def _external_kind(self, key) -> str:
        if getattr(key, "role", None) == SINGLESIG_TAPROOT:
            return "Taproot SingleSig"
        if getattr(key, "role", None) == MULTISIG_NATIVE:
            return "Native-Segwit MultiSig"
        return "Native-Segwit SingleSig"

    def _card_added(self, record, seeds: bool) -> int:
        return min(key.added for key in record.keys if key.has_seed is seeds)

    def _external_keys(self, record):
        return sorted((key for key in record.keys if not key.has_seed), key=lambda key: key.added)

    def _key_card(self, frame: Frame, top: int, fingerprint: bytes, record, key=None, key_index: int = 0):
        height = self._key_card_height(frame, record, key)
        if top >= HEIGHT or top + height <= HEADER:
            return
        frame.draw.rounded_rectangle((MARGIN, top, WIDTH - MARGIN, top + height), radius=16, fill=WHITE, outline=LINE)
        self._key_card_body(frame, top, record, fingerprint, paint=True, only=key)
        action = f"open-fp-{fingerprint.hex()}" if key is None else f"open-fp-{fingerprint.hex()}-{key_index}"
        frame.hit(
            (MARGIN, max(top, HEADER), WIDTH - MARGIN, min(top + height, HEIGHT)),
            action,
            record.nickname,
        )

    def _key_card_body(self, frame: Frame, top: int, record, fingerprint: bytes | None, paint: bool, only=None) -> int:
        inset = MARGIN + 16
        right = WIDTH - MARGIN - 16
        y = top + _CARD_PAD
        for line in _fingerprint_name_lines(record.nickname):
            if paint:
                _draw_centered(frame, line, y, NAME_ON_CARD)
            y += NAME_ON_CARD + 8
        if paint and fingerprint is not None:
            hex_x = frame.leading_icon(
                Icons.FINGERPRINT, inset, y, NAME_ON_CARD, MUTED, icon_size=_DETAIL_ICON,
            )
            frame.text(fingerprint.hex(), hex_x, y, size=NAME_ON_CARD, fill=MUTED, mono=True)
        y += max(NAME_ON_CARD, _DETAIL_ICON) + 12
        text_width = right - (inset + _DETAIL_ICON + 12)
        if any(key.has_seed for key in record.keys):
            summary = t(self.session.seed_summary(record.keys[0]))
            if paint:
                text_x = frame.leading_icon(
                    Icons.SEED, inset, y, NAME_ON_CARD, MUTED, awesome=True, icon_size=_DETAIL_ICON,
                )
                y = frame.text(
                    summary, text_x, y, size=NAME_ON_CARD, fill=MUTED, width=text_width,
                    content=not has_hebrew(summary),
                )
            else:
                lines = wrap(frame.draw, summary, font(NAME_ON_CARD), text_width) or [""]
                y += len(lines) * (NAME_ON_CARD + 8)
        else:
            kind_width = right - inset
            keys = [only] if only is not None else self._external_keys(record)
            for key in keys:
                kind = self._external_script(key)
                account = f"{t('Account')} #{key.account}"
                if paint:
                    y = frame.text(kind, inset, y, size=NAME_ON_CARD, fill=MUTED, width=kind_width)
                    y = frame.text(account, inset, y, size=NAME_ON_CARD, fill=MUTED, width=kind_width)
                else:
                    for value in (t(kind), account):
                        lines = wrap(frame.draw, value, font(NAME_ON_CARD), kind_width) or [""]
                        y += len(lines) * (NAME_ON_CARD + 8)
        return y + _CARD_PAD

    def _stored_key(self):
        """The fingerprint record and the key opened from its card."""
        record = None if self.selected_fp is None else self.session.fingerprints.get(self.selected_fp)
        if record is None or not record.keys:
            return record, None
        index = self.selected_key_index
        if index < 0 or index >= len(record.keys):
            index = 0
        return record, record.keys[index]

    def _key(self, frame: Frame):
        record, key = self._stored_key()
        has_seed = key is not None and key.has_seed
        if record is None or key is None:
            title = "Key"
        elif has_seed:
            title = "Seed Key"
        else:
            title = "External Key"
        if record is None or key is None:
            frame.header(title, "back")
            frame.text("This key is no longer loaded.", MARGIN, 140)
            return
        flow_end = self._key_flow(frame, record, key, paint=False)
        delete_label = "Delete Seed" if key.has_seed else "Delete Key"
        delete_h = frame.button_height(delete_label)
        clearance = 24
        if self.notice:
            _face, _lines, _line_h, _pad, notice_top, _height = self._notice_layout(frame)
            clearance = max(clearance, HEIGHT - notice_top + 12)
        delete_y = HEIGHT - clearance - delete_h
        # A seed key pins Delete when the rest fits. An external key keeps Delete in the button list.
        if key.has_seed and flow_end + 16 <= delete_y:
            self.scroll["key"] = 0
            self.scroll_max["key"] = 0
            self._key_flow(frame, record, key, paint=True)
            frame.button(delete_y, delete_label, "delete-key", color=RED)
        else:
            offset = self._scroll_offset("key", flow_end + 16 + delete_h, clearance=clearance)
            self._key_flow(frame, record, key, paint=True, offset=offset)
            frame.button(flow_end + 16 - offset, delete_label, "delete-key", color=RED)
        frame.header(title, "back")

    def _fitted_fingerprint(self, frame: Frame) -> tuple[int, int]:
        """Title-sized fingerprint line, or the next size down when the line would overflow."""
        for text_size in (TITLE_SIZE, 30, 28):
            icon = _DETAIL_ICON if text_size == TITLE_SIZE else text_size
            label = frame.draw.textlength("Fingerprint: ", font=font(text_size))
            hex_width = frame.draw.textlength("DDDDDDDD", font=font(text_size, mono=True))
            if MARGIN + icon + 10 + label + hex_width <= WIDTH - MARGIN:
                return text_size, icon
        return 28, 28

    def _first_word_line(self, frame: Frame, y: int, word: str, text_size: int, icon_size: int, left: int = MARGIN) -> None:
        """The seedling icon and the seed's first word, aligned with the fingerprint line."""
        face = font(text_size)
        right = WIDTH - left
        if hebrew_layout(t("First Word:")):
            label = t("First Word:")
            shown = display(label)
            _left, top, _right, bottom = frame.draw.textbbox((0, 0), shown, font=face)
            text_y = y + (icon_size - (bottom - top)) / 2 - top
            frame.glyph(Icons.SEED, right - icon_size / 2, y + icon_size / 2, icon_size, MUTED, awesome=True)
            label_w = frame.draw.textlength(shown, font=face)
            label_x = right - icon_size - 10 - label_w
            gap = frame.draw.textlength(" ", font=face)
            word_w = frame.draw.textlength(word, font=face)
            word_x = label_x - gap - word_w
            frame.draw.text((word_x, text_y), word, font=face, fill=MUTED)
            frame.mark(word, frame.draw.textbbox((word_x, text_y), word, font=face))
            frame.draw.text((label_x, text_y), shown, font=face, fill=MUTED)
            frame.mark(label, frame.draw.textbbox((label_x, text_y), shown, font=face))
            return
        frame.glyph(Icons.SEED, left + icon_size / 2, y + icon_size / 2, icon_size, MUTED, awesome=True)
        label = f"First Word: {word}"
        _left, top, _right, bottom = frame.draw.textbbox((0, 0), label, font=face)
        text_y = y + (icon_size - (bottom - top)) / 2 - top
        x = left + icon_size + 10
        frame.draw.text((x, text_y), label, font=face, fill=MUTED)
        frame.mark(label, frame.draw.textbbox((x, text_y), label, font=face))

    def _key_flow(self, frame: Frame, record, key, paint: bool, offset: int = 0) -> int:
        """Lay out the key screen under the title. Returns the unshifted y after the last control."""
        y = HEADER + 20
        text_size, icon = self._fitted_fingerprint(frame)
        glyph, awesome = _name_icon(key.has_seed)
        y = _draw_name_block(
            frame, y, _fingerprint_name_lines(record.nickname), NAME_ON_KEY, glyph, awesome, icon, paint, offset,
        )
        if paint:
            frame.fingerprint_line(y - offset, record.fingerprint.hex(), text_size=text_size, icon_size=icon)
        y += icon + 16
        if key.has_seed:
            if paint:
                self._first_word_line(frame, y - offset, key.mnemonic[0].lower(), text_size, icon)
            y += icon + 16
        if key.has_seed:
            generated = self.session.generated_from(key)
            if paint:
                frame.text(generated, MARGIN, y - offset, size=TITLE_SIZE)
            y += self._text_height(frame, generated, TITLE_SIZE)
            if key.passphrase:
                copy = "Create a Copy of This Seed with a Different Passphrase"
            else:
                note = "No passphrase is used."
                if paint:
                    frame.text(note, MARGIN, y - offset, size=TITLE_SIZE, fill=MUTED)
                y += self._text_height(frame, note, TITLE_SIZE)
                copy = "Create a Copy of This Seed with a Passphrase"
            if key.passphrase:
                y = self._flow_button(frame, y, "Show/Export", "show-export", paint, offset)
            else:
                height = frame.button_height("Show")
                if paint and y - offset + height > HEADER and y - offset < HEIGHT:
                    self._pair_buttons(frame, y - offset, ("Show", "show-seed", True), ("Export", "export-seed", True))
                y += height + 12
            y = self._flow_button(frame, y, "Derive an Extended Public Key", "derive-menu", paint, offset)
            y = self._flow_button(frame, y, copy, "copy-passphrase", paint, offset)
            return self._flow_button(
                frame, y, "Derive a BIP85\nChild Seed", "derive-bip85", paint, offset, "Derive a BIP85 Child Seed",
            )
        y = self._flow_text(frame, y, f"{t('Type:')} {t(self._external_kind(key))}", paint, offset, size=text_size)
        if key.account is not None:
            y = self._flow_text(frame, y, f"{t('Account')}: {key.account}", paint, offset, size=text_size)
        preview = key.xpub.to_string()[:XPUB_KEY_PREVIEW] + ELLIPSIS
        y = self._flow_value_below(frame, y, "Derivation Path:", format_path(list(key.path)), paint, offset, text_size)
        y = self._flow_value_below(frame, y, "Extended Public Key:", preview, paint, offset, text_size)
        y = self._flow_button(frame, y, "Show Full Details", "show-qr", paint, offset)
        y = self._flow_button(frame, y, "Export to File", "export-key", paint, offset)
        if key.role == SINGLESIG_NATIVE:
            return self._flow_button(
                frame, y, self._seed_wallet_label(SINGLESIG_NATIVE, "Native-Segwit"), "make-xpub-wallet", paint, offset,
            )
        if key.role == SINGLESIG_TAPROOT:
            return self._flow_button(
                frame, y, self._seed_wallet_label(SINGLESIG_TAPROOT, "Taproot"), "make-xpub-wallet", paint, offset,
            )
        return y

    def _open_show_export(self):
        _record, key = self._stored_key()
        if key is None or not key.has_seed:
            self.set_error("This seed is no longer loaded.")
            return
        self.go("show-export")

    def _show_export(self, frame: Frame):
        _record, key = self._stored_key()
        frame.header("Show/Export", "back")
        if key is None or not key.has_seed:
            frame.text("This seed is no longer loaded.", MARGIN, HEADER + 24, size=TITLE_SIZE)
            return
        y = frame.button(HEADER + 24, "Show Seed", "show-seed")
        if key.passphrase:
            y = frame.button(y, "Show Passphrase", "show-passphrase")
        frame.button(y, "Export Seed to File", "export-seed")

    def _flow_text(self, frame: Frame, y: int, value: str, paint: bool, offset: int, size: int, fill=INK, mono: bool = False) -> int:
        if paint:
            frame.text(value, MARGIN, y - offset, size=size, fill=fill, mono=mono)
        return y + self._text_height(frame, value, size, mono=mono)

    def _flow_value_below(self, frame: Frame, y: int, label: str, value: str, paint: bool, offset: int, size: int) -> int:
        """A title-sized label, then the technical value centered on the next line."""
        y = self._flow_text(frame, y, label, paint, offset, size, fill=MUTED)
        top = y - offset
        self._flow_value_box = (0, top, WIDTH, top + size + 8)
        face = font(size, mono=True)
        if paint:
            width = frame.draw.textlength(value, font=face)
            frame.draw.text((max(MARGIN, (WIDTH - width) / 2), top), value, font=face, fill=MUTED)
        return y + size + 8

    def _flow_button(
        self, frame: Frame, y: int, label: str, action: str, paint: bool, offset: int, hit_label: str = "",
        enabled: bool = True, color=BLUE,
    ) -> int:
        height = frame.button_height(label)
        top = y - offset
        clip_top = getattr(frame, "clip_top", HEADER)
        clip_bottom = getattr(frame, "clip_bottom", HEIGHT)
        # The button rectangle includes its bottom row. A tile that starts on
        # that row still has to draw it, or the stitch drops the last pixel.
        if paint and top + height >= clip_top and top < clip_bottom:
            frame.button(top, label, action, label=hit_label, enabled=enabled, color=color)
        return y + height + 12

    def _flow_note(self, frame: Frame, y: int, text: str, paint: bool, offset: int, fill=MUTED, size: int = MESSAGE_NOTE_SIZE) -> int:
        height = self._text_height(frame, text, size)
        if paint:
            frame.text(text, MARGIN, y - offset, size=size, fill=fill)
        return y + height + 12

    def _open_derive_menu(self):
        record = None if self.selected_fp is None else self.session.fingerprints.get(self.selected_fp)
        if record is None or not record.keys or not record.keys[0].has_seed:
            self.set_error("Load a seed before deriving a key.")
            return
        self.go("derive-type")

    def _derive_type(self, frame: Frame):
        frame.header("Derive Key", "back")
        y = frame.text("Which type of key do you want to derive?", MARGIN, HEADER + 24, size=TITLE_SIZE)
        y = frame.button(
            y + 20, "Native-Segwit\nSingleSig Key", "derive-native", label="Native-Segwit SingleSig Key",
        )
        y = frame.button(
            y, "Native-Segwit\nMultiSig Key", "derive-multisig", label="Native-Segwit MultiSig Key",
        )
        frame.button(y, "Taproot\nSingleSig Key", "derive-taproot", label="Taproot SingleSig Key")

    def _open_bip85(self):
        _record, key = self._stored_key()
        if key is None or not key.has_seed:
            self.set_error("Load a seed before deriving a child seed.")
            return
        self.bip85_words = 24
        self.bip85_index = 0
        self.go("bip85")

    def _bip85_path(self) -> str:
        return format_path(
            [
                HARDENED + 83696968,
                HARDENED + 39,
                HARDENED,
                HARDENED + self.bip85_words,
                HARDENED + self.bip85_index,
            ]
        )

    def _bip85(self, frame: Frame):
        _record, key = self._stored_key()
        if key is None or not key.has_seed:
            frame.header("BIP85 Child Seed", "back")
            frame.text("This seed is no longer loaded.", MARGIN, HEADER + 24, size=TITLE_SIZE)
            return
        y = HEADER + 16
        y = frame.text("Number of Words", MARGIN, y, size=TITLE_SIZE, fill=MUTED)
        field = self._dropdown_field(frame, y, "bip85-words", f"{self.bip85_words} words")
        y = self._account_selector(
            frame, field[3] + 16, self.bip85_index, True, 0, caption="Index", down="bip85-dec", up="bip85-inc", edit="bip85-edit",
        )
        path = self._bip85_path()
        y = frame.text("Derivation Path:", MARGIN, y, size=TITLE_SIZE, fill=MUTED)
        face = font(22, mono=True)
        for line in wrap(frame.draw, path, face, WIDTH - 2 * MARGIN):
            width = frame.draw.textlength(line, font=face)
            frame.draw.text((max(MARGIN, (WIDTH - width) / 2), y), line, font=face, fill=MUTED)
            y += 22 + 8
        frame.button(y + 8, "Derive Seed", "bip85-derive")
        frame.header("BIP85 Child Seed", "back")
        if self.open_dropdown == "bip85-words":
            self._dropdown_menu(
                frame,
                field,
                "bip85-words",
                (("12", "12 words"), ("24", "24 words")),
                str(self.bip85_words),
            )

    def _step_bip85_index(self, delta: int):
        index = self.bip85_index + delta
        if index < 0 or index >= 0x80000000:
            return
        self.bip85_index = index

    def _edit_bip85_index(self):
        _record, key = self._stored_key()
        if key is None or not key.has_seed:
            self.set_error("This seed is no longer loaded.")
            return
        self.account_fp = self.selected_fp
        self.account_text = str(self.bip85_index)
        self.account_for = "bip85"
        self.go("account")

    def _add_bip85_child(self):
        if self.selected_fp is None:
            self.set_error("This seed is no longer loaded.")
            return
        try:
            words = self.session.bip85_child(self.selected_fp, self.bip85_words, self.bip85_index)
            added = self.session.add_mnemonic(words.split())
        except SessionError as exc:
            self.set_error(str(exc))
            return
        self.selected_fp = added["fingerprint"]
        self.selected_key_index = 0
        self.slip_labels = False
        message = "BIP85 child seed was added successfully."
        if "External keys derived from this seed were removed." in added["message"]:
            message += " External keys derived from this seed were removed."
        self.set_notice(message)
        self.back = ["keys"]
        self.scroll["key"] = 0
        self.screen = "key"
        self._ask_seed_wallet()

    def _open_derive(self, role: str):
        record = None if self.selected_fp is None else self.session.fingerprints.get(self.selected_fp)
        if record is None or not record.keys or not record.keys[0].has_seed:
            self.set_error("Load a seed before deriving a key.")
            return
        self.derive_role = role
        self.derive_account = 0
        self.scroll["derive"] = 0
        self.go("derive")

    def _derived_key(self):
        if self.selected_fp is None or self.derive_role is None:
            return None
        try:
            return _public_for(self.session, self.selected_fp, self.derive_role, self.derive_account)
        except SessionError:
            return None

    def _step_derive_account(self, delta: int):
        account = self.derive_account + delta
        if account < 0 or account >= 0x80000000:
            return
        self.derive_account = account

    def _edit_derive_account(self):
        if self._derived_key() is None:
            self.set_error("This seed is no longer loaded.")
            return
        self.account_fp = self.selected_fp
        self.account_text = str(self.derive_account)
        self.account_for = "derive"
        self.go("account")

    def _derive(self, frame: Frame):
        if self._patch_derive(frame):
            return
        record = None if self.selected_fp is None else self.session.fingerprints.get(self.selected_fp)
        key = self._derived_key()
        if record is None or key is None or not record.keys or not record.keys[0].has_seed:
            frame.header("Derive Key", "back")
            frame.text("This seed is no longer loaded.", MARGIN, 140)
            return
        end = self._derive_flow(frame, record, key, paint=False)
        offset = self._scroll_offset("derive", end, clearance=16)
        self._derive_flow(frame, record, key, paint=True, offset=offset)
        frame.header("Derive Key", "back")
        self._remember_derive(frame, key)

    def _current_derive_shell(self, key):
        label = ""
        if key.role in (SINGLESIG_NATIVE, SINGLESIG_TAPROOT):
            script = "Taproot" if key.role == SINGLESIG_TAPROOT else "Native-Segwit"
            label = self._seed_wallet_label(key.role, script)
        return (self.selected_fp, self.derive_role, self.scroll.get("derive", 0), label)

    def _remember_derive(self, frame: Frame, key):
        """Keep this picture so the next account changes three lines, not the page."""
        if self.menu or self.notice or self.confirm or self._derive_account_box is None:
            self._derive_picture = None
            return
        self._derive_picture = frame.image
        self._derive_hits = list(frame.hits)
        self._derive_shell = self._current_derive_shell(key)
        self._derive_minus_on = self.derive_account > 0
        self._derive_plus_on = self.derive_account < 0x7FFFFFFF
        self._derive_still = list(self._still_boxes)

    def _patch_derive(self, frame: Frame) -> bool:
        if self._derive_picture is None or self._derive_path_box is None or self._derive_xpub_box is None:
            return False
        if self.menu or self.notice or self.confirm:
            return False
        if (self.derive_account > 0) != self._derive_minus_on or (self.derive_account < 0x7FFFFFFF) != self._derive_plus_on:
            return False
        key = self._derived_key()
        if key is None or self._derive_shell != self._current_derive_shell(key):
            return False
        image = self._derive_picture
        frame.image = image
        frame.draw = ImageDraw.Draw(image)
        frame.hits = list(self._derive_hits)
        self._still_boxes = list(self._derive_still)
        box = self._derive_account_box
        self._account_textbox(frame, box[1], str(self.derive_account), left=box[0], right=box[2])
        self._paint_centered_value(frame, self._derive_path_box, format_path(list(key.path)))
        preview = key.xpub.to_string()[:XPUB_ACCOUNT_PREVIEW] + ELLIPSIS
        self._paint_centered_value(frame, self._derive_xpub_box, preview)
        frame.header("Derive Key", "back")
        top = min(box[1], self._derive_path_box[1], self._derive_xpub_box[1])
        bottom = max(box[3], self._derive_path_box[3], self._derive_xpub_box[3])
        self.dirty = (max(0, top), min(HEIGHT, bottom))
        return True

    def _paint_centered_value(self, frame: Frame, box, value: str):
        frame.draw.rectangle(box, fill=PAPER)
        face = font(self._derive_text_size, mono=True)
        width = frame.draw.textlength(value, font=face)
        _left, top, _right, bottom = frame.draw.textbbox((0, 0), value, font=face)
        text_y = box[1] + (box[3] - box[1] - (bottom - top)) / 2 - top
        frame.draw.text((max(MARGIN, (WIDTH - width) / 2), text_y), value, font=face, fill=MUTED)

    def _derive_flow(self, frame: Frame, record, key, paint: bool, offset: int = 0) -> int:
        """The external-key details. The account control sits under the type and above the path."""
        y = HEADER + 16
        text_size, icon = self._fitted_fingerprint(frame)
        self._derive_text_size = text_size
        y = _draw_name_block(
            frame, y, _fingerprint_name_lines(record.nickname), NAME_ON_KEY, Icons.KEY, False, icon, paint, offset,
        )
        if paint and y - offset >= HEADER:
            frame.fingerprint_line(y - offset, record.fingerprint.hex(), text_size=text_size, icon_size=icon)
        y += icon + 16
        y = self._flow_text(frame, y, f"{t('Type:')} {t(self._external_kind(key))}", paint, offset, size=text_size)
        y = self._account_selector(frame, y, self.derive_account, paint, offset)
        preview = key.xpub.to_string()[:XPUB_ACCOUNT_PREVIEW] + ELLIPSIS
        y = self._flow_value_below(frame, y, "Derivation Path:", format_path(list(key.path)), paint, offset, text_size)
        self._derive_path_box = self._flow_value_box
        y = self._flow_value_below(frame, y, "Extended Public Key:", preview, paint, offset, text_size)
        self._derive_xpub_box = self._flow_value_box
        y = self._flow_button(frame, y, "Show Full Details", "derive-details", paint, offset)
        y = self._flow_button(frame, y, "Export to File", "export-derived", paint, offset)
        if key.role not in (SINGLESIG_NATIVE, SINGLESIG_TAPROOT):
            return y
        script = "Taproot" if key.role == SINGLESIG_TAPROOT else "Native-Segwit"
        return self._flow_button(frame, y, self._seed_wallet_label(key.role, script), "derive-wallet", paint, offset)

    def _account_selector(
        self,
        frame: Frame,
        y: int,
        value: int,
        paint: bool,
        offset: int,
        caption: str = "Account",
        down: str = "derive-dec",
        up: str = "derive-inc",
        edit: str = "derive-edit",
        enabled: bool = True,
        minimum: int = 0,
        maximum: int = MAX_INDEX,
    ) -> int:
        if paint:
            frame.text(caption, MARGIN, y - offset, size=TITLE_SIZE, fill=MUTED)
        y += self._text_height(frame, caption, TITLE_SIZE)
        side = 64
        gap = 12
        top = y - offset
        if paint and top + 64 > HEADER and top < HEIGHT:
            self._brightness_button(frame, (MARGIN, top, MARGIN + side, top + 64), "-", enabled and value > minimum, down)
            self._brightness_button(
                frame,
                (WIDTH - MARGIN - side, top, WIDTH - MARGIN, top + 64),
                "+",
                enabled and value < maximum,
                up,
            )
            # A press on this panel is reported a little above the drawn key.
            reach = 24
            if enabled and value > minimum:
                minus = (0, top - reach, MARGIN + side + gap // 2, top + 64)
                frame.hit(minus, down, "-")
                self._still_boxes.append(minus)
            if enabled and value < maximum:
                plus = (WIDTH - (MARGIN + side + gap // 2), top - reach, WIDTH, top + 64)
                frame.hit(plus, up, "+")
                self._still_boxes.append(plus)
            box = self._account_textbox(
                frame, top, str(value), left=MARGIN + side + gap, right=WIDTH - MARGIN - side - gap,
                enabled=enabled,
            )
            if edit == "derive-edit":
                self._derive_account_box = box
            if enabled:
                frame.hit(box, edit, caption)
            # The number is wide and sits in the middle, so a drag on it scrolls.
            self._still_boxes.append((MARGIN, top, MARGIN + side, top + 64))
            self._still_boxes.append((WIDTH - MARGIN - side, top, WIDTH - MARGIN, top + 64))
        return y + 64 + 16

    def _open_derived_details(self):
        if self._derived_key() is None:
            self.set_error("This seed is no longer loaded.")
            return
        self.qr_source = "derive"
        self._open_key_qr()

    def _make_derived_wallet(self):
        if self.derive_role == SINGLESIG_TAPROOT:
            self._make_wallet("tr", self.derive_account)
        elif self.derive_role == SINGLESIG_NATIVE:
            self._make_wallet("wpkh", self.derive_account)

    def _wallets(self, frame: Frame):
        y = HEADER + 24
        cards = []
        if not self.session.wallets:
            frame.text("No wallets yet. Press the plus button to add a new wallet.", MARGIN, y, size=BODY_SIZE)
        for index, wallet in enumerate(self.session.wallets):
            cards.append((y, index, wallet))
            y += self._wallet_card_height(wallet) + 14
        offset = self._scroll_offset("wallets", y if cards else HEADER + 24, clearance=_PLUS_CLEARANCE)
        for top, index, wallet in cards:
            self._wallet_card(frame, top - offset, index, wallet)
        frame.header("Bitcoin Wallets", "menu")
        if self.add_menu:
            self._speed_dial(
                frame,
                (
                    ("Scan QR Code", "wallet-scan", Icons.CAMERA),
                    ("Load from File", "wallet-sd", Icons.FILE),
                    ("Select from Existing SingleSig Key", "wallet-singlesig", None),
                    ("Select from Existing MultiSig Keys", "wallet-multisig", None),
                ),
            )
        self._plus(frame, "toggle-add", Icons.CLOSE if self.add_menu else Icons.PLUS)

    def _wallet_kind_line(self, wallet) -> str:
        kind = t("Taproot") if wallet.role == SINGLESIG_TAPROOT else t("Native-Segwit")
        if wallet.multisig:
            return t(f"{wallet.threshold}-of-{len(wallet.fingerprints)} {kind}")
        return kind

    def _wallet_title(self, wallet) -> str:
        return self._wallet_kind_line(wallet)

    def _wallet_card_height(self, wallet) -> int:
        draw = ImageDraw.Draw(Image.new("RGB", (WIDTH, 4)))
        return self._wallet_card_body(draw, 0, wallet, paint=False)

    def _wallet_card(self, frame: Frame, top: int, index: int, wallet):
        height = self._wallet_card_body(frame.draw, top, wallet, paint=False) - top
        if top >= HEIGHT or top + height <= HEADER:
            return
        label = self._wallet_title(wallet)
        frame.draw.rounded_rectangle((MARGIN, top, WIDTH - MARGIN, top + height), radius=16, fill=WHITE, outline=LINE)
        self._wallet_card_body(frame.draw, top, wallet, paint=True, frame=frame)
        frame.hit(
            (MARGIN, max(top, HEADER), WIDTH - MARGIN, min(top + height, HEIGHT)),
            f"open-wallet-{index}",
            label,
        )

    def _wallet_card_body(self, _draw, top: int, wallet, paint: bool, frame: Frame | None = None) -> int:
        y = top + 14
        if paint and frame is not None and y >= HEADER:
            frame.text(self._wallet_title(wallet), MARGIN + 16, y, size=TITLE_SIZE)
        y += TITLE_SIZE + 12
        for index, fingerprint in enumerate(wallet.fingerprints):
            if index:
                y += _WALLET_KEY_GAP
            record = self.session.fingerprints.get(fingerprint)
            nickname = "" if record is None else record.nickname
            has_seed = bool(record and any(key.has_seed for key in record.keys))
            y = self._draw_wallet_name(frame, y, nickname, has_seed, paint)
            y = self._draw_wallet_fingerprint(frame, y, fingerprint.hex(), paint)
        return y + 16

    def _draw_wallet_fingerprint(self, frame: Frame | None, y: int, fingerprint_hex: str, paint: bool) -> int:
        """Hex under the name, with the icon aligned to the start of the name text."""
        inset = MARGIN + 16
        name_text_x = inset + _WALLET_CARD_ICON + _WALLET_CARD_GAP
        icon = _WALLET_CARD_ICON
        if paint and frame is not None and y >= HEADER:
            face = font(TITLE_SIZE, mono=True)
            _left, top, _right, bottom = frame.draw.textbbox((0, 0), "Ag", font=face)
            frame.glyph(
                Icons.FINGERPRINT,
                name_text_x + icon / 2,
                y + (top + bottom) / 2,
                icon,
                MUTED,
            )
            frame.draw.text((name_text_x + icon + _WALLET_CARD_GAP, y), fingerprint_hex, font=face, fill=MUTED)
        return y + TITLE_SIZE + 8

    def _draw_wallet_name(self, frame: Frame | None, y: int, nickname: str, has_seed: bool, paint: bool) -> int:
        lines = _fingerprint_name_lines(nickname)
        size = NAME_ON_WALLET_CARD
        step = size + 8
        if paint and frame is not None:
            icon, awesome = _name_icon(has_seed)
            face = font(size)
            _left, top, _right, bottom = frame.draw.textbbox((0, 0), "Ag", font=face)
            text_mid = (top + bottom) / 2 + step * (len(lines) - 1) / 2
            inset = MARGIN + 16
            if y + text_mid >= HEADER:
                frame.glyph(icon, inset + _WALLET_CARD_ICON / 2, y + text_mid, _WALLET_CARD_ICON, MUTED, awesome=awesome)
            text_x = inset + _WALLET_CARD_ICON + _WALLET_CARD_GAP
            for index, line in enumerate(lines):
                line_y = y + index * step
                if line_y >= HEADER:
                    frame.draw.text((text_x, line_y), line, font=face, fill=MUTED)
        return y + step * max(1, len(lines))

    def _multisig(self, frame: Frame):
        candidates = sorted(
            self._multisig_candidates(),
            key=lambda fingerprint: self.session.fingerprints[fingerprint].nickname.casefold(),
        )
        if len(candidates) < 2:
            frame.text(
                "A multisig needs at least two seeds or native-segwit multisig keys.",
                MARGIN,
                HEADER + 16,
                size=TITLE_SIZE,
            )
            frame.header("Native-Segwit Multisig", "back")
            return
        y = HEADER + 16
        selected = [fingerprint for fingerprint in candidates if fingerprint in self.multisig_selected]
        count = len(selected)
        if count == 0:
            if self.open_dropdown == "multisig-m":
                self.open_dropdown = None
            label = "1 of 0 must sign"
            choices = ()
            field_enabled = False
        else:
            self.multisig_m = min(max(self.multisig_m, 1), count)
            label = f"{self.multisig_m} of {count} must sign"
            choices = tuple((str(number), f"{number} of {count} must sign") for number in range(1, count + 1))
            field_enabled = True
        field = self._dropdown_field(frame, y, "multisig-m", label, enabled=field_enabled)
        list_top = field[3] + 16
        heights = [
            self._picker_card_height(self.session.fingerprints[fingerprint], MULTISIG_NATIVE)
            for fingerprint in candidates
        ]
        content_end = list_top + sum(heights) + 12 * len(candidates)
        button = "Go to Wallet" if self._existing_multisig_index() is not None else "Create Wallet"
        button_h = frame.button_height(button)
        offset = self._scroll_offset("multisig", content_end, clearance=24 + button_h)
        visible_bottom = HEIGHT - 16 - button_h
        y = list_top - offset
        for fingerprint, row_h in zip(candidates, heights):
            record = self.session.fingerprints[fingerprint]
            clip = self._list_card_clip(frame, y, row_h, list_top, visible_bottom)
            if clip is not None:
                selected = fingerprint in self.multisig_selected
                box = (MARGIN, y, WIDTH - MARGIN, y + row_h)
                frame.draw.rounded_rectangle(box, radius=14, fill=WHITE, outline=LINE)
                frame.glyph(
                    Icons.CHECKBOX_SELECTED if selected else Icons.CHECKBOX,
                    MARGIN + 28,
                    y + row_h / 2,
                    28,
                    NAVY,
                )
                name_step = NAME_ON_MULTISIG + 8
                name_y = self._draw_picker_kind(frame, record, y + 12, MULTISIG_NATIVE)
                for line_index, line in enumerate(_fingerprint_name_lines(record.nickname)):
                    frame.text(line, MARGIN + 56, name_y + line_index * name_step, size=NAME_ON_MULTISIG, content=True)
                hex_y = name_y + name_step + NAME_ON_MULTISIG + 8
                if not frame.rtl_fingerprint(
                    MARGIN + 56, hex_y, fingerprint.hex(), FINGERPRINT_ON_MULTISIG, FINGERPRINT_ON_MULTISIG,
                ):
                    hex_x = frame.leading_icon(
                        Icons.FINGERPRINT, MARGIN + 56, hex_y, FINGERPRINT_ON_MULTISIG, MUTED,
                    )
                    hex_label = "Fingerprint: "
                    frame.draw.text((hex_x, hex_y), hex_label, font=font(FINGERPRINT_ON_MULTISIG), fill=MUTED)
                    hex_x += int(frame.draw.textlength(hex_label, font=font(FINGERPRINT_ON_MULTISIG)))
                    frame.draw.text(
                        (hex_x, hex_y), fingerprint.hex(),
                        font=font(FINGERPRINT_ON_MULTISIG, mono=True), fill=MUTED,
                    )
                self._restore_list_card_clip(frame, clip)
                frame.hit(clip["hit"], f"toggle-ms-{fingerprint.hex()}", record.nickname)
            y += row_h + 12
        frame.button(HEIGHT - 16 - button_h, button, "ms-create", enabled=count > 0 and self.multisig_m <= count)
        frame.header("Native-Segwit Multisig", "back")
        if field_enabled and self.open_dropdown == "multisig-m":
            self._dropdown_menu(frame, field, "multisig-m", choices, str(self.multisig_m))

    def _singlesig(self, frame: Frame):
        any_key = self._singlesig_candidates(SINGLESIG_NATIVE) or self._singlesig_candidates(SINGLESIG_TAPROOT)
        if not any_key:
            frame.text(
                "A singlesig wallet needs a seed or a single-signature key.",
                MARGIN,
                HEADER + 16,
                size=TITLE_SIZE,
            )
            frame.header("SingleSig Key", "back")
            return
        script = "Taproot" if self.singlesig_role == SINGLESIG_TAPROOT else "Native-Segwit"
        candidates = sorted(
            self._singlesig_candidates(),
            key=lambda fingerprint: self.session.fingerprints[fingerprint].nickname.casefold(),
        )
        if self.singlesig_selected not in candidates:
            self.singlesig_selected = None
        y = HEADER + 16
        field = self._dropdown_field(frame, y, "singlesig-script", script)
        list_top = field[3] + 16
        heights = [
            self._picker_card_height(self.session.fingerprints[fingerprint], self.singlesig_role)
            for fingerprint in candidates
        ]
        content_end = list_top + sum(heights) + 12 * len(candidates)
        button = "Go to Wallet" if self._existing_singlesig_index() is not None else "Create Wallet"
        button_h = frame.button_height(button)
        offset = self._scroll_offset("singlesig", content_end, clearance=24 + button_h)
        visible_bottom = HEIGHT - 16 - button_h
        y = list_top - offset
        if not candidates:
            frame.text(f"There is no {script} key to select.", MARGIN, y, size=TITLE_SIZE)
        for fingerprint, row_h in zip(candidates, heights):
            record = self.session.fingerprints[fingerprint]
            clip = self._list_card_clip(frame, y, row_h, list_top, visible_bottom)
            if clip is not None:
                selected = fingerprint == self.singlesig_selected
                box = (MARGIN, y, WIDTH - MARGIN, y + row_h)
                frame.draw.rounded_rectangle(box, radius=14, fill=WHITE, outline=LINE)
                frame.glyph(
                    Icons.CHECKBOX_SELECTED if selected else Icons.CHECKBOX,
                    MARGIN + 28,
                    y + row_h / 2,
                    28,
                    NAVY,
                )
                name_step = NAME_ON_MULTISIG + 8
                name_y = self._draw_picker_kind(frame, record, y + 12, self.singlesig_role)
                for line_index, line in enumerate(_fingerprint_name_lines(record.nickname)):
                    frame.text(line, MARGIN + 56, name_y + line_index * name_step, size=NAME_ON_MULTISIG, content=True)
                hex_y = name_y + name_step + NAME_ON_MULTISIG + 8
                if not frame.rtl_fingerprint(
                    MARGIN + 56, hex_y, fingerprint.hex(), FINGERPRINT_ON_MULTISIG, FINGERPRINT_ON_MULTISIG,
                ):
                    hex_x = frame.leading_icon(
                        Icons.FINGERPRINT, MARGIN + 56, hex_y, FINGERPRINT_ON_MULTISIG, MUTED,
                    )
                    hex_label = "Fingerprint: "
                    frame.draw.text((hex_x, hex_y), hex_label, font=font(FINGERPRINT_ON_MULTISIG), fill=MUTED)
                    hex_x += int(frame.draw.textlength(hex_label, font=font(FINGERPRINT_ON_MULTISIG)))
                    frame.draw.text(
                        (hex_x, hex_y), fingerprint.hex(),
                        font=font(FINGERPRINT_ON_MULTISIG, mono=True), fill=MUTED,
                    )
                self._restore_list_card_clip(frame, clip)
                frame.hit(clip["hit"], f"pick-ss-{fingerprint.hex()}", record.nickname)
            y += row_h + 12
        frame.button(
            HEIGHT - 16 - button_h,
            button,
            "ss-create",
            enabled=self.singlesig_selected is not None,
        )
        frame.header("SingleSig Key", "back")
        if self.open_dropdown == "singlesig-script":
            self._dropdown_menu(
                frame,
                field,
                "singlesig-script",
                (("native", "Native-Segwit"), ("taproot", "Taproot")),
                "taproot" if self.singlesig_role == SINGLESIG_TAPROOT else "native",
            )

    def _picker_kind_label(self, record, role: str) -> tuple[str, bool, list[str]]:
        if any(key.has_seed for key in record.keys):
            return Icons.KEY, False, ["Seed"]
        accounts = {
            key.account
            for key in record.keys
            if not key.has_seed and getattr(key, "role", None) == role and key.account is not None
        }
        if len(accounts) > 1:
            return Icons.EYE, True, ["External Keys", f"({len(accounts)} accounts)"]
        return Icons.EYE, True, ["External Key"]

    def _picker_card_height(self, record, role: str) -> int:
        _icon, _awesome, lines = self._picker_kind_label(record, role)
        name_step = NAME_ON_MULTISIG + 8
        kind = len(lines) * (FINGERPRINT_ON_MULTISIG + 8)
        return 12 + kind + name_step + NAME_ON_MULTISIG + 8 + FINGERPRINT_ON_MULTISIG + 14

    def _draw_picker_kind(self, frame: Frame, record, y: int, role: str) -> int:
        icon, awesome, lines = self._picker_kind_label(record, role)
        text_x = frame.leading_icon(
            icon, MARGIN + 56, y, FINGERPRINT_ON_MULTISIG, MUTED, awesome=awesome,
        )
        face = font(FINGERPRINT_ON_MULTISIG)
        for index, line in enumerate(lines):
            frame.draw.text((text_x, y + index * (FINGERPRINT_ON_MULTISIG + 8)), line, font=face, fill=MUTED)
        return y + len(lines) * (FINGERPRINT_ON_MULTISIG + 8)

    def _existing_singlesig_index(self):
        selected = self.singlesig_selected
        if selected not in self._singlesig_candidates():
            return None
        for index, wallet in enumerate(self.session.wallets):
            if wallet.role == self.singlesig_role and not wallet.multisig and selected in wallet.fingerprints:
                return index
        return None

    def _existing_multisig_index(self):
        selected = [fingerprint for fingerprint in self._multisig_candidates() if fingerprint in self.multisig_selected]
        if len(selected) < 2 or len(selected) < self.multisig_m:
            return None
        wanted = tuple(sorted(selected))
        for index, wallet in enumerate(self.session.wallets):
            if (
                wallet.multisig
                and wallet.threshold == self.multisig_m
                and tuple(sorted(wallet.fingerprints)) == wanted
            ):
                return index
        return None

    def _singlesig_candidates(self, role: str | None = None) -> list[bytes]:
        """Seeds, and single-signature external keys of this script. One row per fingerprint."""
        role = self.singlesig_role if role is None else role
        found = []
        for fingerprint, record in self.session.fingerprints.items():
            if any(key.has_seed for key in record.keys):
                found.append(fingerprint)
            elif any(getattr(key, "role", None) == role for key in record.keys):
                found.append(fingerprint)
        return found

    def _singlesig_account(self, fingerprint: bytes) -> int:
        record = self.session.fingerprints[fingerprint]
        if any(key.has_seed for key in record.keys):
            return 0
        accounts = [
            key.account
            for key in record.keys
            if getattr(key, "role", None) == self.singlesig_role and key.account is not None
        ]
        return min(accounts)

    def _create_selected_singlesig(self):
        selected = self.singlesig_selected
        if selected not in self._singlesig_candidates():
            self.set_error("Select a key.")
            return
        role = self.singlesig_role
        existing = self._existing_singlesig_index()
        if existing is not None:
            self.set_notice("")
            self._show_wallet(existing)
            return
        account = self._singlesig_account(selected)
        kind = "tr" if role == SINGLESIG_TAPROOT else "wpkh"
        key = _public_for(self.session, selected, role, account)
        origin = format_path(list(key.path))[2:]
        text = f"{kind}([{selected.hex()}/{origin}]{key.xpub.to_string()}/<0;1>/*)"
        try:
            added = self.session.add_text(text)
        except SessionError as exc:
            self.set_error(str(exc))
            return
        self.set_notice(added["message"])
        wallet = added.get("wallet")
        if wallet is not None and wallet in self.session.wallets:
            self._show_wallet(self.session.wallets.index(wallet))
            return
        self.back = ["wallets"]
        self.screen = "wallets"

    def _list_card_clip(self, frame: Frame, y: int, row_h: int, list_top: int, visible_bottom: int):
        """Keep the part of a card that sits in the list. The rest can show only partly."""
        if y + row_h <= list_top or y >= visible_bottom:
            return None
        return {
            "saved_top": frame.image.crop((0, 0, WIDTH, list_top)) if y < list_top else None,
            "saved_bottom": frame.image.crop((0, visible_bottom, WIDTH, HEIGHT)) if y + row_h > visible_bottom else None,
            "list_top": list_top,
            "visible_bottom": visible_bottom,
            "hit": (MARGIN, max(y, list_top), WIDTH - MARGIN, min(y + row_h, visible_bottom)),
        }

    def _restore_list_card_clip(self, frame: Frame, clip) -> None:
        if clip["saved_top"] is not None:
            frame.image.paste(clip["saved_top"], (0, 0))
        if clip["saved_bottom"] is not None:
            frame.image.paste(clip["saved_bottom"], (0, clip["visible_bottom"]))
        frame.draw = ImageDraw.Draw(frame.image)

    def _clamp_multisig_threshold(self):
        count = len(self._multisig_selection())
        if count == 0:
            self.open_dropdown = None
            return
        if self.multisig_m > count:
            self.multisig_m = count
        if self.multisig_m < 1:
            self.multisig_m = 1

    def _multisig_selection(self) -> list[bytes]:
        return [fingerprint for fingerprint in self._multisig_candidates() if fingerprint in self.multisig_selected]

    def _multisig_candidates(self) -> list[bytes]:
        found = []
        for fingerprint, record in self.session.fingerprints.items():
            if any(key.has_seed for key in record.keys):
                found.append(fingerprint)
            elif any(getattr(key, "role", None) == MULTISIG_NATIVE for key in record.keys):
                found.append(fingerprint)
        return found

    def _multisig_account(self, fingerprint: bytes) -> int:
        record = self.session.fingerprints[fingerprint]
        if any(key.has_seed for key in record.keys):
            return 0
        accounts = [
            key.account
            for key in record.keys
            if getattr(key, "role", None) == MULTISIG_NATIVE and key.account is not None
        ]
        return min(accounts)

    def _first_receive_pubkey(self, fingerprint: bytes) -> bytes:
        """Compressed pubkey at /0/0, the order Sparrow uses for the receive descriptor."""
        account = self._multisig_account(fingerprint)
        key = _public_for(self.session, fingerprint, MULTISIG_NATIVE, account)
        return key.xpub.derive("m/0/0").key.sec()

    def _create_selected_multisig(self):
        candidates = self._multisig_candidates()
        selected = [fingerprint for fingerprint in candidates if fingerprint in self.multisig_selected]
        if len(selected) < 2:
            self.set_error("A multisig needs at least two keys.")
            return
        if len(selected) > MAX_MULTISIG_KEYS:
            self.set_error(f"A multisig wallet can have at most {MAX_MULTISIG_KEYS} keys.")
            return
        if len(selected) < self.multisig_m:
            self.set_error(f"Select at least {self.multisig_m} keys.")
            return
        existing = self._existing_multisig_index()
        if existing is not None:
            self.set_notice("")
            self._show_wallet(existing)
            return
        selected.sort(key=self._first_receive_pubkey)
        parts = []
        for fingerprint in selected:
            account = self._multisig_account(fingerprint)
            key = _public_for(self.session, fingerprint, MULTISIG_NATIVE, account)
            origin = format_path(list(key.path))[2:]
            parts.append(f"[{fingerprint.hex()}/{origin}]{key.xpub.to_string()}/<0;1>/*")
        body = f"wsh(sortedmulti({self.multisig_m},{','.join(parts)}))"
        try:
            added = self.session.add_text(body)
        except SessionError as exc:
            self.set_error(str(exc))
            return
        self.set_notice(added["message"])
        wallet = added.get("wallet")
        if wallet is not None:
            self.wallet_index = self.session.wallets.index(wallet)
            self.scroll["wallet"] = 0
            self.back = ["wallets"]
            self.screen = "wallet"
            self._remember_wallet_accounts()
            return
        self.back = []
        self.screen = "wallets"

    def _wallet(self, frame: Frame):
        wallet = self.session.wallets[self.wallet_index] if self.wallet_index < len(self.session.wallets) else None
        if wallet is None:
            title = "Wallet"
        elif wallet.multisig:
            title = "MultiSig Wallet"
        else:
            title = "SingleSig Wallet"
        if wallet is None:
            frame.header(title, "back")
            frame.text("This wallet is no longer loaded.", MARGIN, 140)
            return
        flow_end = self._wallet_flow(frame, wallet, paint=False)[0]
        delete_h = frame.button_height("Delete Wallet")
        clearance = 24
        if self.notice:
            _face, _lines, _line_h, _pad, notice_top, _height = self._notice_layout(frame)
            clearance = max(clearance, HEIGHT - notice_top + 12)
        delete_y = HEIGHT - clearance - delete_h
        if flow_end + 16 <= delete_y:
            self.scroll["wallet"] = 0
            self.scroll_max["wallet"] = 0
            _end, open_field, open_fp = self._wallet_flow(frame, wallet, paint=True)
            frame.button(delete_y, "Delete Wallet", "delete-wallet", color=RED)
        else:
            offset = self._scroll_offset("wallet", flow_end + 16 + delete_h, clearance=clearance)
            _end, open_field, open_fp = self._wallet_flow(frame, wallet, paint=True, offset=offset)
            frame.button(flow_end + 16 - offset, "Delete Wallet", "delete-wallet", color=RED)
        frame.header(title, "back")
        if open_field is not None and open_fp is not None:
            options = self.session.account_options(open_fp, wallet.role) or []
            self._dropdown_menu(
                frame,
                open_field,
                f"acct-{open_fp.hex()}",
                tuple((str(account), _account_label(account)) for account in options),
                str(wallet.accounts[open_fp]),
            )

    def _wallet_flow(self, frame: Frame, wallet, paint: bool, offset: int = 0):
        """Lay out the wallet under the title. Returns the unshifted y, and any open account menu."""
        y = HEADER + 16
        kind = f"{t('Type:')} {self._wallet_kind_line(wallet)}"
        if paint:
            frame.text(kind, MARGIN, y - offset, size=TITLE_SIZE)
        y += self._text_height(frame, kind, TITLE_SIZE) + 8
        open_field = None
        open_fp = None
        for index, fingerprint in enumerate(wallet.fingerprints):
            if index:
                y += 12
            y = self._wallet_key_card(frame, wallet, fingerprint, y, paint, offset)
            if paint and self.open_dropdown == f"acct-{fingerprint.hex()}":
                open_fp = fingerprint
                open_field = self._wallet_account_field
        y += 16
        if self._addresses_loading:
            y = self._flow_button(frame, y, "Loading\u2026", "addresses", paint, offset, enabled=False)
        else:
            y = self._flow_button(frame, y, "Addresses", "addresses", paint, offset)
        y = self._descriptor_row(frame, y, paint, offset)
        can_sign_tx = any(self.session._seed_for(fingerprint) is not None for fingerprint in wallet.fingerprints)
        y = self._flow_button(
            frame, y, "Sign Transaction", "sign-transaction", paint, offset, enabled=can_sign_tx,
        )
        if not can_sign_tx:
            y = self._flow_note(frame, y, TX_WATCH_ONLY, paint, offset, size=TITLE_SIZE)
        if wallet.role == SINGLESIG_NATIVE:
            has_seed = self.session._seed_for(wallet.fingerprints[0]) is not None
            y = self._flow_button(
                frame, y, "Sign Message (BIP137)", "sign-message", paint, offset, enabled=has_seed,
            )
            if not has_seed:
                y = self._flow_note(frame, y, MESSAGE_WATCH_ONLY, paint, offset)
        else:
            y = self._flow_button(
                frame, y, "Sign Message (BIP137)", "sign-message", paint, offset, enabled=False,
            )
            y = self._flow_note(frame, y, ADDRESS_SIGN_ONLY, paint, offset, size=TITLE_SIZE)
        return y, open_field, open_fp

    def _descriptor_row(self, frame: Frame, y: int, paint: bool, offset: int) -> int:
        """A centered Descriptor: label, then Show and Export on one row."""
        label = t("Descriptor:")
        shown = display(label)
        face = font(TITLE_SIZE)
        _left, _top, _right, ink_bottom = frame.draw.textbbox((0, 0), shown, font=face)
        if paint:
            shown_y = y - offset
            if HEADER <= shown_y < HEIGHT:
                width = frame.draw.textlength(shown, font=face)
                x = (WIDTH - width) / 2
                frame.draw.text((x, shown_y), shown, font=face, fill=MUTED)
                frame.mark(label, frame.draw.textbbox((x, shown_y), shown, font=face))
        y += ink_bottom + 8
        height = frame.button_height("Show")
        top = y - offset
        gap = 12
        width = (WIDTH - 2 * MARGIN - gap) // 2
        if paint and top + height > HEADER and top < HEIGHT:
            text_delta = frame._button_metrics("Show", False)[4]
            frame.button_box((MARGIN, top, MARGIN + width, top + height), "Show", "show-descriptor", text_delta=text_delta)
            frame.button_box((MARGIN + width + gap, top, WIDTH - MARGIN, top + height), "Export", "export-wallet", text_delta=text_delta)
        return y + height + 12

    def _wallet_key_card(self, frame: Frame, wallet, fingerprint: bytes, y: int, paint: bool, offset: int) -> int:
        """One key, its fingerprint, and its account, in a white card."""
        bottom = self._wallet_key_rows(frame, wallet, fingerprint, y, False, offset)
        if paint and bottom - offset > HEADER and y - offset < HEIGHT:
            frame.draw.rounded_rectangle(
                (MARGIN, y - offset, WIDTH - MARGIN, bottom - offset), radius=16, fill=WHITE, outline=LINE
            )
            self._wallet_key_rows(frame, wallet, fingerprint, y, True, offset)
        return bottom

    def _wallet_key_rows(self, frame: Frame, wallet, fingerprint: bytes, y: int, paint: bool, offset: int) -> int:
        pad = _WALLET_KEY_PAD
        left = MARGIN + pad
        right = WIDTH - MARGIN - pad
        record = self.session.fingerprints[fingerprint]
        has_seed = any(item.has_seed for item in record.keys)
        glyph, awesome = _name_icon(has_seed)
        card_top = y
        y += pad
        y = _draw_name_block(
            frame,
            y,
            _fingerprint_name_lines(record.nickname),
            NAME_ON_WALLET,
            glyph,
            awesome,
            _DETAIL_ICON,
            paint,
            offset,
            left,
            center=True,
        )
        if paint and y - offset >= HEADER:
            frame.fingerprint_line(
                y - offset, fingerprint.hex(), text_size=TITLE_SIZE, icon_size=_DETAIL_ICON, left=left,
            )
        y += _DETAIL_ICON + 8
        if has_seed:
            word = next(item.mnemonic[0] for item in record.keys if item.has_seed).lower()
            if paint and HEADER <= y - offset < HEIGHT:
                self._first_word_line(frame, y - offset, word, TITLE_SIZE, _DETAIL_ICON, left)
            y += _DETAIL_ICON + 8
        if paint:
            hit_top = max(HEADER, card_top - offset)
            hit_bottom = y - offset
            if hit_bottom - hit_top >= 8:
                kind = "Seed Key" if has_seed else "External Key"
                frame.hit(
                    (MARGIN, hit_top, WIDTH - MARGIN, hit_bottom),
                    f"wallet-key-{fingerprint.hex()}",
                    f"Go to {kind}",
                )
        options = self.session.account_options(fingerprint, wallet.role)
        if options is not None and len(options) <= 1:
            account = wallet.accounts[fingerprint]
            label = f"{t('Account')}: {_account_label(account)}"
            if paint:
                frame.text(label, left, y - offset, size=TITLE_SIZE, width=right - left)
            y += self._text_height(frame, label, TITLE_SIZE) + 8
        else:
            if paint:
                frame.text("Account", left, y - offset, size=TITLE_SIZE, fill=MUTED)
            y += self._text_height(frame, "Account", TITLE_SIZE)
            if options is None:
                account = wallet.accounts[fingerprint]
                side = 64
                gap = 12
                row = y - offset
                if paint:
                    self._brightness_button(
                        frame, (left, row, left + side, row + 64), "-", account > 0, f"account-dec-{fingerprint.hex()}"
                    )
                    self._brightness_button(
                        frame,
                        (right - side, row, right, row + 64),
                        "+",
                        account < 0x7FFFFFFF,
                        f"account-inc-{fingerprint.hex()}",
                    )
                    box = self._account_textbox(
                        frame,
                        row,
                        str(account),
                        left=left + side + gap,
                        right=right - side - gap,
                    )
                    frame.hit(box, f"account-edit-{fingerprint.hex()}", "Account")
                y += 64 + 16
            else:
                name = f"acct-{fingerprint.hex()}"
                if paint:
                    field = self._dropdown_field(
                        frame,
                        y - offset,
                        name,
                        _account_label(wallet.accounts[fingerprint]),
                        left=left,
                        right=right,
                    )
                    self._wallet_account_field = field
                    y += field[3] - (y - offset) + 16
                else:
                    y += 64 + 16
        if wallet.multisig and wallet.accounts[fingerprint] != 0:
            y = self._nonzero_account_note(frame, y, paint, offset, left, right)
        return y + pad

    def _nonzero_account_note(self, frame: Frame, y: int, paint: bool, offset: int, left: int, right: int) -> int:
        size = ACCOUNT_NONZERO_NOTE_SIZE
        logical = t(ACCOUNT_NONZERO_NOTE)
        face = font(size)
        lines = wrap(frame.draw, logical, face, right - left) or [""]
        reorder = hebrew_layout(logical)
        shown = y - offset
        for line in lines:
            if paint and HEADER <= shown < HEIGHT:
                drawn = display(line) if reorder else line
                draw_x = right - frame.draw.textlength(drawn, font=face) if reorder else left
                frame.draw.text((draw_x, shown), drawn, font=face, fill=WARNING)
                frame.mark(line, frame.draw.textbbox((draw_x, shown), drawn, font=face))
            shown += size + 8
        return y + len(lines) * (size + 8)

    def _ask_wallet_key(self, fingerprint: bytes):
        if self.wallet_index >= len(self.session.wallets):
            return
        wallet = self.session.wallets[self.wallet_index]
        if fingerprint not in wallet.fingerprints:
            return
        record = self.session.fingerprints.get(fingerprint)
        if record is None or not record.keys:
            self.set_error("This key is no longer loaded.")
            return
        index, seed = self._wallet_key_choice(wallet, fingerprint)
        self._wallet_key_target = (fingerprint, index, seed)
        self.confirm = "open-wallet-key"

    def _wallet_key_choice(self, wallet, fingerprint: bytes) -> tuple[int, bool]:
        """The key this wallet uses, and whether that key is a seed."""
        record = self.session.fingerprints[fingerprint]
        for index, key in enumerate(record.keys):
            if key.has_seed:
                return index, True
        account = wallet.accounts[fingerprint]
        for index, key in enumerate(record.keys):
            if getattr(key, "role", None) == wallet.role and key.account == account:
                return index, False
        return 0, False

    def _open_wallet_key(self):
        target = self._wallet_key_target
        self._wallet_key_target = None
        if target is None:
            return
        fingerprint, index, _seed = target
        record = self.session.fingerprints.get(fingerprint)
        if record is None or index < 0 or index >= len(record.keys):
            self.set_error("This key is no longer loaded.")
            return
        self.selected_fp = fingerprint
        self.selected_key_index = index
        self.slip_labels = False
        self.go("key")

    def _warn_before_account_change(self, action: str) -> bool:
        """Hold a multisig account-index click until the one-time warning is confirmed."""
        if self.wallet_index >= len(self.session.wallets):
            return False
        wallet = self.session.wallets[self.wallet_index]
        if not wallet.multisig or wallet.account_index_warned:
            return False
        self._account_warning_action = action
        self.confirm = "account-warning"
        return True

    def _accept_account_warning(self):
        if self.wallet_index < len(self.session.wallets):
            wallet = self.session.wallets[self.wallet_index]
            if wallet.multisig:
                wallet.account_index_warned = True
        action = self._account_warning_action
        self._account_warning_action = None
        if action:
            self._act(action)

    def _step_account(self, fingerprint: bytes, delta: int):
        if self.wallet_index >= len(self.session.wallets):
            return
        wallet = self.session.wallets[self.wallet_index]
        if fingerprint not in wallet.accounts:
            return
        account = wallet.accounts[fingerprint] + delta
        if account < 0 or account > 0x7FFFFFFF:
            return
        try:
            self.session.set_account(self.wallet_index, fingerprint, account)
        except SessionError as exc:
            self.set_error(str(exc))

    def _account_textbox(self, frame: Frame, y: int, value: str, outline=LINE, left: int = MARGIN, right: int | None = None, enabled=True, mark: bool = False):
        height = 64
        box = (left, y, WIDTH - MARGIN if right is None else right, y + height)
        frame.draw.rounded_rectangle(box, radius=14, fill=WHITE if enabled else LINE, outline=outline, width=2)
        face = font(TITLE_SIZE, mono=True)
        _left, top, _right, bottom = frame.draw.textbbox((0, 0), value or "0", font=face)
        text_y = y + (height - (bottom - top)) / 2 - top
        origin = (box[0] + 20, text_y)
        frame.draw.text(origin, value, font=face, fill=INK if enabled else MUTED)
        if mark and value:
            frame.mark(value, frame.draw.textbbox(origin, value, font=face))
        return box

    def _edit_account(self, fingerprint: bytes):
        if self.wallet_index >= len(self.session.wallets):
            return
        wallet = self.session.wallets[self.wallet_index]
        if fingerprint not in wallet.fingerprints:
            return
        if self.session.account_options(fingerprint, wallet.role) is not None:
            return
        self.account_fp = fingerprint
        self.account_text = str(wallet.accounts[fingerprint])
        self.account_for = "wallet"
        self.go("account")

    def _type_account(self, key: str):
        if key == "backspace":
            self.account_text = self.account_text[:-1]
            return
        if not key.isdigit() or len(self.account_text) >= 10:
            return
        self.account_text = key if self.account_text == "0" else self.account_text + key

    def _save_account(self):
        if self.account_fp is None:
            return
        if not self.account_text.isdigit():
            self.set_error(
                "Enter an index." if self.account_for in ("bip85", "gpg-bip85", "gpg-entropy", "address-find", "search-start") else "Enter an account index."
            )
            return
        account = int(self.account_text)
        if self.account_for.startswith("search-"):
            if self._set_search_index(self.account_for[len("search-"):], account):
                self.back_one()
            return
        if self.account_for in ("derive", "bip85", "gpg-bip85", "gpg-entropy", "address-find"):
            if account >= 0x80000000:
                self.set_error(
                    "The index is too large."
                    if self.account_for in ("bip85", "gpg-bip85", "gpg-entropy", "address-find")
                    else "The account index is too large."
                )
                return
            if self.account_for == "bip85":
                self.bip85_index = account
            elif self.account_for == "gpg-bip85":
                self.gpg.bip85_index = account
            elif self.account_for == "gpg-entropy":
                self.gpg.entropy_index = account
            elif self.account_for == "address-find":
                self.address_find_index = account
            else:
                self.derive_account = account
            self.back_one()
            return
        try:
            self.session.set_account(self.wallet_index, self.account_fp, account)
        except SessionError as exc:
            self.set_error(str(exc))
            return
        self.back_one()

    def _pick_account(self, fingerprint: bytes, account: int):
        try:
            self.session.set_account(self.wallet_index, fingerprint, account)
        except SessionError as exc:
            self.set_error(str(exc))

    def _account(self, frame: Frame):
        choosing_index = self.account_for in ("bip85", "gpg-bip85", "gpg-entropy", "address-find", "search-start")
        title = "Index" if choosing_index else "Account"
        save_label = "Use This Index" if choosing_index else "Use This Account"
        frame.header(title, "back")
        record = None if self.account_fp is None else self.session.fingerprints.get(self.account_fp)
        if record is None:
            frame.text("This key is no longer loaded.", MARGIN, 140)
            return
        y = frame.text(title, MARGIN, HEADER + 16, size=TITLE_SIZE, fill=MUTED)
        self._account_textbox(frame, y, self.account_text, outline=BLUE)
        save_y = HEIGHT - 100
        if self.notice:
            _face, _lines, _line_h, _pad, notice_top, _height = self._notice_layout(frame)
            save_y = min(save_y, notice_top - 12 - frame.button_height(save_label))
        self._account_pad(frame, save_y)
        frame.button(save_y, save_label, "account-save")

    def _account_pad(self, frame: Frame, save_y: int, prefix: str = "account-key", dot: bool = False):
        key_h = 64
        gap = 8
        width = (WIDTH - 2 * MARGIN - 2 * gap) // 3
        y = save_y - 16 - (4 * key_h + 3 * gap)
        for row in ("123", "456", "789"):
            for index, digit in enumerate(row):
                x = MARGIN + index * (width + gap)
                self._account_key(frame, (x, y, x + width, y + key_h), digit, digit, prefix)
            y += key_h + gap
        self._account_key(frame, (MARGIN, y, MARGIN + width, y + key_h), "del", "backspace", prefix)
        x = MARGIN + width + gap
        self._account_key(frame, (x, y, x + width, y + key_h), "0", "0", prefix)
        if dot:
            x = MARGIN + 2 * (width + gap)
            self._account_key(frame, (x, y, x + width, y + key_h), ".", ".", prefix)

    def _account_key(self, frame: Frame, box, label: str, key: str, prefix: str = "account-key"):
        fill = BLUE if key == "backspace" else WHITE
        text = WHITE if key == "backspace" else INK
        outline = None if key == "backspace" else LINE
        frame.draw.rounded_rectangle(box, radius=12, fill=fill, outline=outline, width=2)
        face = font(TITLE_SIZE)
        text_width = frame.draw.textlength(label, font=face)
        _left, top, _right, bottom = frame.draw.textbbox((0, 0), label, font=face)
        text_x = box[0] + (box[2] - box[0] - text_width) / 2
        text_y = box[1] + (box[3] - box[1] - (bottom - top)) / 2 - top
        frame.draw.text((text_x, text_y), label, font=face, fill=text)
        frame.hit(box, f"{prefix}-{key}", label)

    def _addresses(self, frame: Frame):
        if self._paint_address_scroll(frame):
            return
        if self._use_address_top():
            saved = self._address_top_for(self.address_branch)
            if saved is not None:
                self._apply_address_top(frame, saved)
                return
        self._paint_addresses(frame)
        if self._use_address_top():
            self._remember_address_top(frame)

    def _use_address_top(self) -> bool:
        return self._press is None and self.scroll.get("addresses", 0) == 0

    def _address_top_for(self, branch: int):
        if self.wallet_index >= len(self.session.wallets):
            return None
        if self._address_top_key != self._address_identity():
            return None
        return self._address_tops.get(branch)

    def _remember_address_top(self, frame: Frame) -> None:
        if self.wallet_index >= len(self.session.wallets):
            return
        identity = self._address_identity()
        if identity != self._address_top_key:
            self._address_tops = {}
            self._address_top_key = identity
        self._address_tops[self.address_branch] = {
            "image": frame.image.copy(),
            "hits": [dict(hit) for hit in frame.hits],
            "marks": [dict(mark) for mark in frame.marks],
            "pages": list(self._address_pages),
            "page_key": self._address_page_key,
            "view_h": self._address_view_h,
            "chrome": self._address_chrome,
            "frame": None if self._address_frame is None else self._address_frame.copy(),
            "fixed_hits": [dict(hit) for hit in self._address_fixed_hits],
            "still": list(self._address_still),
            "list_band": self._address_list_band,
            "scroll_max": self.scroll_max.get("addresses", 0),
        }

    def _apply_address_top(self, frame: Frame, saved: dict) -> None:
        frame.image = saved["image"].copy()
        frame.draw = ImageDraw.Draw(frame.image)
        frame.hits = [dict(hit) for hit in saved["hits"]]
        frame.marks = [dict(mark) for mark in saved["marks"]]
        self._address_pages = list(saved["pages"])
        self._address_page_key = saved["page_key"]
        self._address_view_h = saved["view_h"]
        self._address_chrome = saved["chrome"]
        self._address_frame = None if saved["frame"] is None else saved["frame"].copy()
        self._address_fixed_hits = [dict(hit) for hit in saved["fixed_hits"]]
        self._address_still = list(saved["still"])
        self._still_boxes = list(saved["still"])
        self._address_list_band = saved["list_band"]
        self.scroll["addresses"] = 0
        self.scroll_max["addresses"] = saved["scroll_max"]

    def _warm_address_tops(self) -> None:
        """Paint Receive and Change at the top and keep both bitmaps."""
        if self.wallet_index >= len(self.session.wallets):
            return
        identity = self._address_identity()
        if self._address_top_key == identity and 0 in self._address_tops and 1 in self._address_tops:
            return
        self._address_tops = {}
        self._address_top_key = identity
        for branch in (0, 1):
            self.address_branch = branch
            self.scroll["addresses"] = 0
            frame = Frame()
            self._paint_addresses(frame)
            self._remember_address_top(frame)
        self.address_branch = 0
        self.scroll["addresses"] = 0

    def _paint_addresses(self, frame: Frame):
        frame.header("Addresses", "back")
        if self.wallet_index >= len(self.session.wallets):
            frame.text("This wallet is no longer loaded.", MARGIN, HEADER + 24, size=TITLE_SIZE)
            return
        tabs = self._pair_buttons(
            frame,
            HEADER + 12,
            ("Receive", "address-receive", self.address_branch == 0),
            ("Change", "address-change", self.address_branch == 1),
        )
        tools_h = frame.button_height("Addresses Tools")
        tools_y = HEIGHT - 16 - tools_h
        list_top = tabs
        list_bottom = tools_y - 8
        stride = ADDRESS_ROW + ADDRESS_GAP
        view = max(stride, list_bottom - list_top)
        self._address_view_h = view
        limit = max(0, 0x80000000 * stride - view)
        offset = max(0, min(self.scroll.get("addresses", 0), limit))
        dragging = self._press is not None
        if dragging:
            offset = self._address_scroll_to(offset)
        else:
            # Opening the list derives blocks X and X+1. A return visit also keeps the neighbors.
            self._ensure_address_blocks(offset, prefetch=offset != 0)
        self.scroll["addresses"] = offset
        self.scroll_max["addresses"] = limit
        self._paste_address_blocks(frame, list_top, list_bottom, offset)
        visible = max(1, (view + stride - 1) // stride) + 1
        self._address_row_hits(frame, list_top, list_bottom, offset, stride, offset // stride, visible)
        frame.button(tools_y, "Addresses Tools", "address-tools")
        self._still_boxes.append((0, HEADER, WIDTH, list_top))
        self._still_boxes.append((0, tools_y, WIDTH, HEIGHT))
        frame.header("Addresses", "back")
        chrome = (self.address_branch, self.wallet_index, bool(self.notice), bool(self.menu))
        if dragging and chrome == self._address_chrome and self._address_pages:
            self.dirty = (list_top, list_bottom)
        self._address_chrome = chrome
        self._address_frame = frame.image.copy()
        self._address_fixed_hits = [
            hit for hit in frame.hits if not str(hit["action"]).startswith("open-address-")
        ]
        self._address_still = list(self._still_boxes)
        self._address_list_band = (list_top, list_bottom)

    def _paint_address_scroll(self, frame: Frame) -> bool:
        """A drag stitches the cached blocks. It does not derive addresses."""
        if self._press is None or self._address_frame is None or not self._address_pages_current():
            return False
        chrome = (self.address_branch, self.wallet_index, bool(self.notice), bool(self.menu))
        if chrome != self._address_chrome or self.wallet_index >= len(self.session.wallets):
            return False
        stride = ADDRESS_ROW + ADDRESS_GAP
        offset = self.scroll.get("addresses", 0)
        list_top, list_bottom = self._address_list_band
        if not self._address_blocks_cover(offset):
            return False
        view = max(1, list_bottom - list_top)
        frame.image = self._address_frame.copy()
        frame.draw = ImageDraw.Draw(frame.image)
        frame.hits = list(self._address_fixed_hits)
        self._paste_address_blocks(frame, list_top, list_bottom, offset)
        visible = max(1, (view + stride - 1) // stride) + 1
        self._address_row_hits(frame, list_top, list_bottom, offset, stride, offset // stride, visible)
        self._still_boxes.extend(self._address_still)
        self._address_frame = frame.image
        self.dirty = (list_top, list_bottom)
        return True

    def _address_row_hits(self, frame: Frame, list_top: int, list_bottom: int, offset: int, stride: int, first: int, visible: int) -> None:
        face = font(TITLE_SIZE, mono=True)
        room = WIDTH - 2 * MARGIN - 32
        for index in range(first, first + visible):
            if index > 0x7FFFFFFF:
                break
            row_top = list_top + index * stride - offset
            if row_top >= list_bottom or row_top + ADDRESS_ROW <= list_top:
                continue
            address = self._address_cache.get((self.address_branch, index), "")
            label = _ellipsize(frame.draw, f"{index}. {address}", face, room)
            hit_top = max(list_top, row_top)
            hit_bottom = min(list_bottom, row_top + ADDRESS_ROW)
            if hit_bottom - hit_top >= 8:
                frame.hit((MARGIN, hit_top, WIDTH - MARGIN, hit_bottom), f"open-address-{index}", label)

    def _address_identity(self):
        wallet = self.session.wallets[self.wallet_index]
        accounts = tuple((fingerprint, wallet.accounts[fingerprint]) for fingerprint in wallet.fingerprints)
        return (self.wallet_index, wallet.role, accounts, self.session.network)

    def _address_pages_current(self) -> bool:
        if not self._address_pages or self.wallet_index >= len(self.session.wallets):
            return False
        return self._address_page_key == (self._address_identity(), self.address_branch)

    def _address_block_starts(self, offset: int, prefetch: bool) -> list[int]:
        """Start indexes of the blocks to keep. X is the block under the top pixel.

        The screen can show X and X+1. A scroll also keeps X-1 and X+2.
        """
        stride = ADDRESS_ROW + ADDRESS_GAP
        number = max(0, offset) // (ADDRESS_WINDOW * stride)
        numbers = [number - 1, number, number + 1, number + 2] if prefetch else [number, number + 1]
        starts = []
        for item in numbers:
            if item < 0:
                continue
            start = item * ADDRESS_WINDOW
            if start >= 0x80000000:
                continue
            starts.append(start)
        return starts

    def _address_blocks_cover(self, offset: int) -> bool:
        """The cached blocks contain every pixel of the viewport."""
        if not self._address_pages_current() or self._address_view_h <= 0:
            return False
        stride = ADDRESS_ROW + ADDRESS_GAP
        cursor = offset
        end = offset + self._address_view_h
        for start, image in self._address_pages:
            top = start * stride
            bottom = top + image.height
            if bottom <= cursor:
                continue
            if top > cursor:
                return False
            cursor = bottom
            if cursor >= end:
                return True
        return False

    def _address_scroll_to(self, offset: int) -> int:
        """Move Y only after block X-1 and block X+2 are cached."""
        stride = ADDRESS_ROW + ADDRESS_GAP
        view = self._address_view_h
        if view <= 0:
            return offset
        limit = max(0, 0x80000000 * stride - view)
        offset = max(0, min(offset, limit))
        self._ensure_address_blocks(offset, prefetch=True)
        return offset

    def _ensure_address_blocks(self, offset: int, prefetch: bool) -> None:
        starts = self._address_block_starts(offset, prefetch)
        # Blocks 0 and 1 stay cached so Receive and Change can reopen at the top.
        for pinned in (0, ADDRESS_WINDOW):
            if pinned not in starts:
                starts.append(pinned)
        starts.sort()
        key = (self._address_identity(), self.address_branch)
        have = [start for start, _image in self._address_pages]
        if key == self._address_page_key and have == starts:
            return
        branch = self.address_branch
        if starts:
            self._fill_address_cache(branch, starts)
        stride = ADDRESS_ROW + ADDRESS_GAP
        old = {}
        if key == self._address_page_key:
            old = {
                start: image
                for start, image in self._address_pages
                if image.height == ADDRESS_WINDOW * stride
            }
        self._address_pages = [
            (start, old.get(start) or self._draw_address_rows(branch, start, ADDRESS_WINDOW))
            for start in starts
        ]
        self._address_page_key = key

    def _fill_address_cache(self, branch: int, starts: list[int]):
        """Derive these blocks. Drop this branch's rows that are in none of them."""
        key = self._address_identity()
        if key != self._address_cache_key:
            self._address_cache = {}
            self._address_cache_key = key
        keep = set()
        for start in starts:
            end = min(0x80000000, max(0, start) + ADDRESS_WINDOW)
            keep.update(range(max(0, start), end))
        self._address_cache = {
            item: value
            for item, value in self._address_cache.items()
            if item[0] != branch or item[1] in keep
        }
        missing = sorted(index for index in keep if (branch, index) not in self._address_cache)
        span = None
        for index in missing + [None]:
            if span is not None and (index is None or index != span[1] + 1):
                derived = self.session.addresses(self.wallet_index, branch, span[0], span[1] - span[0] + 1)
                for offset, address in enumerate(derived):
                    self._address_cache[(branch, span[0] + offset)] = address
                span = None
            if index is None:
                break
            if span is None:
                span = [index, index]
            else:
                span[1] = index

    def _draw_address_rows(self, branch: int, start: int, count: int, image: Image.Image | None = None, top: int = 0):
        stride = ADDRESS_ROW + ADDRESS_GAP
        if image is None:
            image = Image.new("RGB", (WIDTH, max(stride, count * stride)), PAPER)
        draw = ImageDraw.Draw(image)
        face = font(TITLE_SIZE, mono=True)
        room = WIDTH - 2 * MARGIN - 32
        for step, index in enumerate(range(start, start + count)):
            address = self._address_cache.get((branch, index), "")
            y = top + step * stride
            label = _ellipsize(draw, f"{index}. {address}", face, room)
            draw.rounded_rectangle((MARGIN, y, WIDTH - MARGIN, y + ADDRESS_ROW), radius=12, fill=WHITE, outline=LINE)
            _left, text_top, _right, text_bottom = draw.textbbox((0, 0), label, font=face)
            text_y = y + (ADDRESS_ROW - (text_bottom - text_top)) / 2 - text_top
            draw.text((MARGIN + 16, text_y), label, font=face, fill=INK)
        return image

    def _paste_address_blocks(self, frame: Frame, list_top: int, list_bottom: int, offset: int) -> None:
        """Draw the blocks that cross this viewport, one after another."""
        stride = ADDRESS_ROW + ADDRESS_GAP
        view = list_bottom - list_top
        if view <= 0:
            return
        visible_bottom = offset + view
        for start, image in self._address_pages:
            top = start * stride
            src_top = max(0, offset - top)
            src_bottom = min(image.height, visible_bottom - top)
            if src_bottom <= src_top:
                continue
            dest_y = list_top + max(0, top - offset)
            frame.image.paste(
                image.crop((0, int(src_top), WIDTH, int(src_bottom))),
                (0, int(dest_y)),
            )

    def _pair_buttons(self, frame: Frame, y: int, left, right) -> int:
        gap = 12
        height = frame.button_height(left[0])
        width = (WIDTH - 2 * MARGIN - gap) // 2
        face = font(BODY_SIZE)
        for index, (label, action, selected) in enumerate((left, right)):
            x = MARGIN + index * (width + gap)
            box = (x, y, x + width, y + height)
            frame.draw.rounded_rectangle(box, radius=14, fill=BLUE if selected else NAVY)
            visible = t(label)
            shown = display(visible)
            text_width = frame.draw.textlength(shown, font=face)
            _left, text_top, _right, text_bottom = frame.draw.textbbox((0, 0), shown, font=face)
            text_y = y + (height - (text_bottom - text_top)) / 2 - text_top
            origin = (x + (width - text_width) / 2, text_y)
            frame.draw.text(origin, shown, font=face, fill=WHITE)
            if hebrew() or shown != visible:
                frame.mark(visible, frame.draw.textbbox(origin, shown, font=face))
            frame.hit(box, action, visible)
        return y + height + 12

    def _address(self, frame: Frame):
        title = _address_screen_title(self.address_branch, self.address_index)
        if self.wallet_index >= len(self.session.wallets):
            frame.header(title, "back")
            frame.text("This wallet is no longer loaded.", MARGIN, HEADER + 24, size=TITLE_SIZE)
            return
        wallet = self.session.wallets[self.wallet_index]
        key = (
            self.wallet_index,
            self.address_branch,
            self.address_index,
            self.session.network,
            wallet.role,
            tuple((fingerprint, wallet.accounts[fingerprint]) for fingerprint in wallet.fingerprints),
        )
        reused = self._address_sheet is not None and self._address_sheet["key"] == key
        if reused:
            sheet = self._address_sheet
        else:
            try:
                address = self.session.addresses(self.wallet_index, self.address_branch, self.address_index, 1)[0]
                paths = self.session.address_paths(self.wallet_index, self.address_branch, self.address_index)
            except SessionError as exc:
                frame.header(title, "back")
                frame.text(str(exc), MARGIN, HEADER + 24, size=TITLE_SIZE)
                return
            label = "Derivation Path:" if len(paths) == 1 else "Derivation Paths:"
            path_lines = [line for path in paths for line in _address_path_lines(path)]
            sheet = self._build_address_sheet(title, address, label, path_lines, key)
        offset = self._scroll_offset("address", sheet["end"], clearance=8)
        self._paste_address_sheet(frame, sheet, offset)
        brightness_y = sheet["brightness_y"] - offset
        if brightness_y + 52 > HEADER and brightness_y < HEIGHT:
            first_hit = len(frame.hits)
            self._brightness_control(frame, brightness_y)
            for hit in frame.hits[first_hit:]:
                hit["box"] = (hit["box"][0], max(HEADER, hit["box"][1]),
                              hit["box"][2], min(HEIGHT, hit["box"][3]))
        frame.header(title, "back")
        self._hit_address_control(frame, sheet.get("button"), offset, "export-address", "Export to File")
        self._hit_address_control(frame, sheet.get("sign"), offset, "address-sign", "Sign Message")
        note = sheet.get("note") or ""
        note_y = sheet.get("note_y")
        if note and note_y is not None:
            self._mark_wrapped(frame, note, MARGIN, note_y - offset, TITLE_SIZE)
        # The body is already drawn. A drag only copies the visible slice.
        if reused and self._press is not None:
            self.dirty = (HEADER, HEIGHT)

    def _build_address_sheet(self, title: str, address: str, label: str, path_lines: list[str], key) -> dict:
        """Draw the body once, including the parts below the screen, and keep that picture."""
        del title
        can_sign = key[4] == SINGLESIG_NATIVE
        note = "" if can_sign else ADDRESS_SIGN_ONLY
        metrics = Frame()
        button_h = metrics.button_height("Export to File")
        sign_h = metrics.button_height("Sign Message")
        note_h = self._text_height(metrics, note, TITLE_SIZE) if note else 0
        end = HEADER + 12 + ADDRESS_QR + 8 + 52 + 12 + self._grouped_address_height(metrics, address) + 8
        end += self._text_height(metrics, label, TITLE_SIZE)
        end += len(path_lines) * (ADDRESS_PATH_SIZE + 8)
        end += 4 + button_h + 12 + sign_h + 12 + note_h
        sheet = Frame()
        sheet.image = Image.new("RGB", (WIDTH, max(end, 1) + 64), PAPER)
        sheet.draw = ImageDraw.Draw(sheet.image)
        sheet.clip_bottom = sheet.image.height
        y = HEADER + 12
        image = _qr_image(address, ADDRESS_QR)
        sheet.image.paste(image, ((WIDTH - image.width) // 2, y))
        brightness_y = y + image.height + 8
        y = brightness_y + 52 + 12
        y = self._grouped_address(sheet, address, y)
        y = sheet.text(label, MARGIN, y + 8, size=TITLE_SIZE, fill=MUTED)
        for line in path_lines:
            y = self._centered_mono(sheet, line, y, ADDRESS_PATH_SIZE, MUTED)
        y = sheet.button(y + 4, "Export to File", "export-address")
        y = sheet.button(y, "Sign Message", "address-sign", enabled=can_sign)
        button = None
        sign_button = None
        for hit in sheet.hits:
            if hit["action"] == "export-address":
                button = hit["box"]
            elif hit["action"] == "address-sign":
                sign_button = hit["box"]
        note_y = None
        if note:
            note_y = y
            y = sheet.text(note, MARGIN, note_y, size=TITLE_SIZE, fill=MUTED)
        self._address_sheet = {
            "key": key,
            "image": sheet.image,
            "end": y,
            "brightness_y": brightness_y,
            "button": button,
            "sign": sign_button,
            "note": note,
            "note_y": note_y,
        }
        return self._address_sheet

    def _hit_address_control(self, frame: Frame, box, offset: int, action: str, label: str):
        if box is None:
            return
        top = box[1] - offset
        bottom = box[3] - offset
        if bottom > HEADER and top < HEIGHT:
            frame.hit((box[0], top, box[2], bottom), action, label)

    def _mark_wrapped(self, frame: Frame, value: str, x: int, y: int, size: int):
        """Record wrapped lines that are already painted, so a scroll does not draw them twice."""
        face = font(size)
        width = WIDTH - x - MARGIN
        for line in wrap(frame.draw, value, face, width):
            if HEADER <= y < HEIGHT:
                frame.mark(line, frame.draw.textbbox((x, y), line, font=face))
            y += size + 8

    def _paste_address_sheet(self, frame: Frame, sheet: dict, offset: int) -> None:
        image = sheet["image"]
        bottom = min(image.height, offset + HEIGHT)
        if bottom > offset:
            frame.image.paste(image.crop((0, offset, WIDTH, bottom)), (0, 0))

    def _grouped_address_height(self, frame: Frame, address: str) -> int:
        return self._grouped_address(frame, address, 0, paint=False)

    def _grouped_address(self, frame: Frame, address: str, y: int, paint: bool = True) -> int:
        """Four groups of four on each centered row. Even groups are grey. The last row is padded to 16 characters."""
        face = font(TITLE_SIZE, mono=True)
        space = frame.draw.textlength(" ", font=face)
        line_h = TITLE_SIZE + 8
        bottom = getattr(frame, "clip_bottom", HEIGHT)
        for row_index, groups in enumerate(_address_rows(address)):
            widths = [frame.draw.textlength(group, font=face) for group in groups]
            total = sum(widths) + space * (len(groups) - 1)
            x = (WIDTH - total) / 2
            clip_top = getattr(frame, "clip_top", HEADER)
            # A tile paints a row that began on the previous tile, including a
            # descender past the line step. A live frame keeps that line step.
            span = ink_span(TITLE_SIZE) if clip_top == 0 else line_h
            if paint and y + span > clip_top and y < bottom:
                for index, (group, group_width) in enumerate(zip(groups, widths)):
                    color = MUTED if (row_index * 4 + index) % 2 else INK
                    frame.draw.text((x, y), group, font=face, fill=color)
                    frame.mark(group, frame.draw.textbbox((x, y), group, font=face))
                    x += group_width
                    if index < len(groups) - 1:
                        x += space
            y += line_h
        return y

    def _centered_mono(self, frame: Frame, text: str, y: int, size: int, fill) -> int:
        face = font(size, mono=True)
        width = frame.draw.textlength(text, font=face)
        bottom = getattr(frame, "clip_bottom", HEIGHT)
        clip_top = getattr(frame, "clip_top", HEADER)
        if y >= clip_top and y < bottom:
            x = (WIDTH - width) / 2
            frame.draw.text((x, y), text, font=face, fill=fill)
            frame.mark(text, frame.draw.textbbox((x, y), text, font=face))
        return y + size + 8

    def _address_tools(self, frame: Frame):
        frame.header("Addresses Tools", "back")
        y = frame.button(HEADER + 24, "Find Address by Index", "address-find")
        frame.button(y, "Verify Address", "address-verify")

    def _address_find(self, frame: Frame):
        frame.header("Find Address", "back")
        y = self._pair_buttons(
            frame,
            HEADER + 16,
            ("Receive", "address-find-receive", self.address_find_branch == 0),
            ("Change", "address-find-change", self.address_find_branch == 1),
        )
        y = self._account_selector(
            frame,
            y,
            self.address_find_index,
            True,
            0,
            caption="Index",
            down="address-find-dec",
            up="address-find-inc",
            edit="address-find-edit",
        )
        frame.button(y + 8, "Show Address", "address-find-show")

    def _edit_address_index(self):
        if self.wallet_index >= len(self.session.wallets):
            self.set_error("This wallet is no longer loaded.")
            return
        wallet = self.session.wallets[self.wallet_index]
        self.account_fp = wallet.fingerprints[0]
        self.account_text = str(self.address_find_index)
        self.account_for = "address-find"
        self.go("account")

    def _address_verify(self, frame: Frame):
        frame.header("Verify Address", "back")
        y = frame.text(
            "Enter an address, scan its QR code, or load it from the SD card.",
            MARGIN,
            HEADER + 24,
            size=TITLE_SIZE,
        )
        y = frame.button(y + 8, "Manual Entry", "address-type", icon=Icons.PENCIL, awesome=True)
        y = frame.button(y, "Scan QR Code", "address-scan", icon=Icons.CAMERA, awesome=True)
        frame.button(y, "Load from File", "address-sd", icon=Icons.FILE, awesome=True)

    def _address_type(self, frame: Frame):
        frame.header("Manual Entry", "back")
        y = HEADER + 16
        box = (MARGIN, y, WIDTH - MARGIN, y + 72)
        self._paint_hscroll_field(frame, box, self.address_text, self.address_cursor, "Type an address")
        self._address_keyboard(frame)
        verify_h = frame.button_height("Verify")
        frame.button(self.keyboard_top - 12 - verify_h, "Verify", "address-verify-text")

    def _address_keyboard(self, frame: Frame):
        """Digits, then lowercase letters. No space and no other modes."""
        rows = ("1234567890", "qwertyuiop", "asdfghjkl", "zxcvbnm")
        key_h = 56
        gap = 8
        y = HEIGHT - 16 - (len(rows) * key_h + (len(rows) - 1) * gap)
        self.keyboard_top = y
        key_w = (WIDTH - 2 * MARGIN - gap * 9) // 10
        face = font(TITLE_SIZE)
        for row_index, letters in enumerate(rows):
            delete = row_index == len(rows) - 1
            del_w = 96 if delete else 0
            row_w = key_w * len(letters) + gap * (len(letters) - 1)
            extra = del_w + (gap if delete else 0)
            x = (WIDTH - row_w - extra) / 2
            for index, char in enumerate(letters):
                box = (x, y, x + key_w, y + key_h)
                frame.draw.rounded_rectangle(box, radius=8, fill=WHITE, outline=LINE)
                text_width = frame.draw.textlength(char, font=face)
                _left, text_top, _right, text_bottom = frame.draw.textbbox((0, 0), char, font=face)
                text_y = y + (key_h - (text_bottom - text_top)) / 2 - text_top
                frame.draw.text((x + (key_w - text_width) / 2, text_y), char, font=face, fill=INK)
                frame.hit(
                    self._key_hit(box, bottom=row_index == len(rows) - 1, left=index == 0 and not delete, right=False),
                    f"passkey-{char}",
                    char,
                )
                x += key_w + gap
            if delete:
                box = (x, y, x + del_w, y + key_h)
                frame.draw.rounded_rectangle(box, radius=8, fill=BLUE)
                text_width = frame.draw.textlength("del", font=face)
                _left, text_top, _right, text_bottom = frame.draw.textbbox((0, 0), "del", font=face)
                text_y = y + (key_h - (text_bottom - text_top)) / 2 - text_top
                frame.draw.text((box[0] + (del_w - text_width) / 2, text_y), "del", font=face, fill=WHITE)
                frame.hit(self._key_hit(box, bottom=True, right=True), "passkey-backspace", "del")
            y += key_h + gap

    def _type_address(self, key: str):
        if key == "backspace":
            if self.address_cursor > 0:
                self.address_text = (
                    self.address_text[: self.address_cursor - 1] + self.address_text[self.address_cursor :]
                )
                self.address_cursor -= 1
            return
        if len(key) != 1 or key not in "0123456789abcdefghijklmnopqrstuvwxyz":
            return
        if len(self.address_text) >= 180:
            return
        self.address_text = (
            self.address_text[: self.address_cursor] + key + self.address_text[self.address_cursor :]
        )
        self.address_cursor += len(key)

    def _verify_entered_address(self, text: str):
        if self.wallet_index >= len(self.session.wallets):
            self.set_error("This wallet is no longer loaded.")
            return
        try:
            address = normalize_address_text(text, self.session.network)
        except SessionError as exc:
            self.set_error(str(exc))
            if self.screen == "address-type":
                return
            self._return_to_verify()
            return
        self._search_address(address, 0)

    def _verify_loaded_address(self, text: str, source: str):
        if self.wallet_index >= len(self.session.wallets):
            self.set_error("This wallet is no longer loaded.")
            return
        try:
            address = read_address(text, self.session.network, source)
        except SessionError as exc:
            self.set_error(str(exc))
            self._return_to_verify()
            return
        self._search_address(address, 0)

    def _return_to_verify(self):
        if self.screen == "address-verify":
            return
        self.back = [
            screen for screen in self.back if screen not in ("scan", "sd", "storage", "address-type", "address-verify-result")
        ]
        if self.back and self.back[-1] == "address-verify":
            self.back.pop()
        self.screen = "address-verify"

    def _advance_address_search(self):
        """The searching frame is already on screen. This render does the lookup."""
        if self.address_search_pending is None or not self.address_search_shown:
            return
        if self.screen != "address-verify-result":
            self.address_search_pending = None
            self.address_search_shown = False
            return
        start = self.address_search_pending
        self.address_search_pending = None
        self.address_search_shown = False
        self._search_address(self.verify_address, start)

    def _search_address(self, address: str, start: int):
        if self.wallet_index >= len(self.session.wallets):
            self.set_error("This wallet is no longer loaded.")
            return
        start = max(0, min(start, 0x7FFFFFFF))
        count = min(ADDRESS_RANGE, 0x80000000 - start)
        self.verify_address = address
        self.verify_start = start
        self.verify_found = self.session.find_address(self.wallet_index, address, start, count)
        if self.verify_found:
            self.back = ["addresses"]
        else:
            self.back = [screen for screen in self.back if screen not in ("scan", "sd", "storage", "address-type")]
            if not self.back or self.back[-1] != "address-verify":
                self.back.append("address-verify")
        self.screen = "address-verify-result"

    def _open_found_address(self):
        found = self.verify_found
        if not found:
            return
        self.address_branch = 0 if found["branch"] == "receive" else 1
        self.address_index = found["index"]
        self.scroll["address"] = 0
        self.back = ["addresses"]
        self.screen = "address"

    def _address_verify_result(self, frame: Frame):
        frame.header("Verify Address", "back")
        found = self.verify_found
        if found:
            kind = "Receive" if found["branch"] == "receive" else "Change"
            frame.text(
                f"This address was found as a {kind} address at index {found['index']}.",
                MARGIN,
                HEADER + 24,
                size=TITLE_SIZE,
            )
            frame.button(HEIGHT - 120, "Go to Address", "address-go")
            return
        start = self.verify_start
        end = start + ADDRESS_RANGE - 1
        y = frame.text(
            f"This address was not found in the index range of {start}-{end}.",
            MARGIN,
            HEADER + 24,
            size=TITLE_SIZE,
        )
        nxt = start + ADDRESS_RANGE
        if nxt <= 0x7FFFFFFF:
            following = min(0x7FFFFFFF, nxt + ADDRESS_RANGE - 1)
            y = frame.text(
                f"Search the next range, {nxt}-{following}?",
                MARGIN,
                y + 8,
                size=TITLE_SIZE,
            )
            if self.address_search_pending is not None:
                frame.button(y + 12, "Searching\u2026", "address-search-wait", enabled=False)
            else:
                frame.button(y + 12, f"Search {nxt}-{following}", f"address-search-{nxt}")

    def _settings(self, frame: Frame):
        frame.header("Settings", "menu")
        y = frame.text("Language:", MARGIN, HEADER + 24, size=TITLE_SIZE)
        language = self._dropdown_field(frame, y + 8, "language", language_name(self.language))
        y = frame.text("High-Fee Warning Limit (BTC):", MARGIN, language[3] + 16, size=TITLE_SIZE)
        field = self._fee_limit_field(frame, y + 8)
        y = frame.button(
            field[3] + 16,
            "Save to SD Card",
            "save-settings",
            enabled=self._settings_dirty(),
        )
        y = frame.text("Network:", MARGIN, y + 8, size=TITLE_SIZE)
        names = {"main": "mainnet", "test": "testnet", "regtest": "regtest"}
        field = self._dropdown_field(frame, y + 8, "network", names[self.session.network])
        frame.text(
            "Switching network removes xpubs and wallets. Seeds stay in memory.",
            MARGIN,
            field[3] + 16,
            size=28,
            fill=MUTED,
        )
        if self.open_dropdown == "language":
            self._language_menu(frame, language)
        if self.open_dropdown == "network":
            self._dropdown_menu(
                frame,
                field,
                "network",
                (("main", "mainnet"), ("test", "testnet"), ("regtest", "regtest")),
                self.session.network,
            )

    def _fee_limit_field(self, frame: Frame, y: int):
        height = 64
        box = (MARGIN, y, WIDTH - MARGIN, y + height)
        frame.draw.rounded_rectangle(box, radius=14, fill=WHITE, outline=LINE, width=2)
        full = format_btc_plain(self.high_fee_sats)
        face = font(TITLE_SIZE, mono=True)
        shown = fit_ellipsis(frame.draw, full, face, box[2] - box[0] - 40)
        _left, top, _right, bottom = frame.draw.textbbox((0, 0), shown, font=face)
        text_y = y + (height - (bottom - top)) / 2 - top
        origin = (box[0] + 20, text_y)
        frame.draw.text(origin, shown, font=face, fill=INK)
        frame.mark(shown, frame.draw.textbbox(origin, shown, font=face))
        frame.hit(box, "edit-fee-limit", full)
        return box

    def _edit_fee_limit(self):
        self.fee_limit_text = btc_entry_text(self.high_fee_sats)
        self.go("fee-limit")

    def _type_fee_limit(self, key: str):
        current = self.fee_limit_text
        if key == "backspace":
            self.fee_limit_text = current[:-1]
            return
        if key == ".":
            if "." in current:
                return
            self.fee_limit_text = (current or "0") + "."
            return
        if not key.isdigit():
            return
        if "." in current:
            _whole, frac = current.split(".", 1)
            if len(frac) >= 8:
                return
            draft = current + key
        elif current in ("", "0"):
            draft = key
        else:
            if len(current) >= 8:
                return
            draft = current + key
        if parse_btc_sats(draft.rstrip(".")) is None:
            return
        self.fee_limit_text = draft

    def _save_fee_limit(self):
        text = self.fee_limit_text.rstrip(".")
        if not text:
            self.set_error("Enter a limit.")
            return
        sats = parse_btc_sats(text)
        if sats is None:
            self.set_error("The limit is too large.")
            return
        self.high_fee_sats = sats
        self.back_one()

    def _fee_limit(self, frame: Frame):
        frame.header("High-Fee Warning Limit", "back")
        y = frame.text("Limit (BTC)", MARGIN, HEADER + 16, size=TITLE_SIZE, fill=MUTED)
        self._account_textbox(frame, y, self.fee_limit_text, outline=BLUE, mark=True)
        save_y = HEIGHT - 100
        if self.notice:
            _face, _lines, _line_h, _pad, notice_top, _height = self._notice_layout(frame)
            save_y = min(save_y, notice_top - 12 - frame.button_height("Use This Limit"))
        self._account_pad(frame, save_y, prefix="fee-limit-key", dot=True)
        frame.button(save_y, "Use This Limit", "fee-limit-save")

    def _about(self, frame: Frame):
        frame.header("About", "menu")
        mark = logo(WIDTH - 80, 220)
        frame.image.paste(mark, ((WIDTH - mark.width) // 2, HEADER + 30), mark)
        y = frame.text(f"BigSigner {__version__}", MARGIN, HEADER + 280, size=TITLE_SIZE)
        y = frame.text("Fork of SeedSigner", MARGIN, y + 8, size=TITLE_SIZE, fill=MUTED)
        y = frame.text("Portrait 480×800 HDMI touchscreen.", MARGIN, y + 8, size=TITLE_SIZE)
        frame.button(y + 24, "Licenses", "open-licenses")

    def _licenses(self, frame: Frame):
        row_h = 16 + TITLE_SIZE + 8 + TITLE_SIZE + 16
        gap = 12
        top = HEADER + 16
        content_end = top + len(NOTICES) * (row_h + gap)
        offset = self._scroll_offset("licenses", content_end, clearance=16)
        y = top - offset
        name_face = font(TITLE_SIZE)
        kind_face = font(TITLE_SIZE)
        for index, notice in enumerate(NOTICES):
            if y + row_h > HEADER and y < HEIGHT:
                box = (MARGIN, y, WIDTH - MARGIN, y + row_h)
                frame.draw.rounded_rectangle(box, radius=12, fill=WHITE, outline=LINE)
                frame.draw.text((MARGIN + 16, y + 16), notice.name, font=name_face, fill=INK)
                frame.draw.text((MARGIN + 16, y + 16 + TITLE_SIZE + 8), notice.license_name, font=kind_face, fill=MUTED)
                frame.hit(box, f"open-license-{index}", notice.name)
            y += row_h + gap
        frame.header("Licenses", "back")

    def _license(self, frame: Frame):
        notice = NOTICES[self.license_index]
        face = font(TITLE_SIZE)
        lines: list[str] = []
        for paragraph in notice.text.split("\n"):
            if paragraph.strip() == "":
                lines.append("")
            else:
                lines.extend(wrap(frame.draw, paragraph, face, WIDTH - 2 * MARGIN))
        line_h = TITLE_SIZE + 10
        name_face = font(TITLE_SIZE)
        name_lines = wrap(frame.draw, notice.name, name_face, WIDTH - 2 * MARGIN)
        kind_h = TITLE_SIZE + 12
        name_h = line_h * len(name_lines)
        body_top = HEADER + 16 + name_h + kind_h
        content_end = body_top + line_h * len(lines)
        offset = self._scroll_offset("license", content_end, clearance=16)
        y = HEADER + 16 - offset
        for line in name_lines:
            if HEADER < y + line_h and y < HEIGHT:
                frame.draw.text((MARGIN, y), line, font=name_face, fill=INK)
            y += line_h
        if HEADER < y + kind_h and y < HEIGHT:
            frame.draw.text((MARGIN, y), notice.license_name, font=font(TITLE_SIZE), fill=MUTED)
        y += kind_h
        for line in lines:
            if HEADER < y + line_h and y < HEIGHT:
                frame.draw.text((MARGIN, y), line, font=face, fill=INK)
            y += line_h
        frame.header("License", "back")

    def _seed(self, frame: Frame):
        if len(self.seed_words) < self.seed_length:
            self.keyboard_top = self._seed_keyboard_top()
        if self._patch_seed_keyboard(frame):
            return
        entered = len(self.seed_words)
        complete = entered >= self.seed_length and entered > 0
        title = "Seed words" if complete else f"Word {entered + 1} of {self.seed_length}"
        frame.header(title, "back")
        field = self._dropdown_field(frame, HEADER + 12, "seed-length", f"{self.seed_length} words")
        content_top = field[3] + 12
        if complete:
            self._seed_entered_grid(frame, content_top, HEIGHT - 120)
            frame.button(HEIGHT - 100, "Continue", "seed-continue")
        else:
            matches = self._seed_matches()
            show_words = 0 < len(matches) <= 6
            keyboard_top = self._seed_keyboard_top()
            lower_top = keyboard_top
            if show_words:
                lower_top = self._seed_word_grid(frame, matches)
            else:
                if self.word_prefix and self.word_prefix in matches:
                    lower_top = keyboard_top - 76
                    frame.button(lower_top, self.word_prefix, f"pick-{self.word_prefix}")
                self._seed_keyboard(frame, self._enabled_letters())
            self._seed_transcript(frame, content_top, lower_top - 8, matches)
            self._seed_title_target(frame, title)
            self._remember_seed_keyboard(frame, show_words, matches)
        if self.open_dropdown == "seed-length":
            self._dropdown_menu(
                frame,
                field,
                "seed-length",
                (("12", "12 words"), ("18", "18 words"), ("24", "24 words")),
                str(self.seed_length),
            )

    def _seed_review(self, frame: Frame):
        frame.header("Seed Words", "back")
        y = frame.text(f"{len(self.seed_words)} Words Seed", MARGIN, HEADER + 12)
        self._seed_entered_grid(frame, y + 12, HEIGHT - 120)
        frame.button(HEIGHT - 100, "Continue", "seed-continue")

    def _act_seed_title(self):
        """Eight taps on the title repeat the one entered word into a 12-word seed."""
        if len(self.seed_words) != 1 or self.seed_length != 12:
            return
        self._seed_title_count += 1
        if self._seed_title_count < 8:
            return
        self._seed_title_count = 0
        self._fill_repeated_seed()

    def _seed_title_target(self, frame: Frame, title: str) -> None:
        """The title counts taps while one word is entered in 12-word mode."""
        if len(self.seed_words) != 1 or self.seed_length != 12:
            return
        frame.hit((84, 0, WIDTH, HEADER), "seed-title", title)

    def _fill_repeated_seed(self) -> bool:
        """Repeat the one entered word and finish the 12-word phrase."""
        if len(self.seed_words) != 1 or self.seed_length != 12:
            return False
        word = self.seed_words[0]
        final = _first_checksum_word([word] * 11)
        if final is None:
            return False
        self.seed_words = [word] * 11 + [final]
        self.word_prefix = ""
        self.word_cursor = 0
        self.seed_grid_stick = True
        self._seed_choice_key = None
        self._seed_choice_words = WORDLIST
        self._seed_picture = None
        return True

    def _seed_entered_grid(self, frame: Frame, top: int, bottom: int) -> int:
        """Draw the accepted words in one column. Returns the y below the grid."""
        return self._draw_indexed_grid(
            frame, self.seed_words, top, bottom, scroll=True,
            columns=SEED_CARD_COLUMNS, gap=SEED_CARD_GAP, inset=MARGIN, pad_x=SEED_CARD_PAD_X,
        )

    def _draw_indexed_grid(
        self,
        frame: Frame,
        words: list[str],
        top: int,
        bottom: int,
        scroll: bool = False,
        columns: int = 3,
        gap: int = 4,
        inset: int = 6,
        pad_x: int = 4,
    ) -> int:
        if not words:
            self.seed_grid_max = 0
            self.seed_grid_box = None
            return top
        pad_y = 14
        cell_w = (WIDTH - 2 * inset - gap * (columns - 1)) // columns
        size = _grid_font_size(frame.draw, cell_w - 2 * pad_x, SEED_CARD_FONT)
        face = font(size, mono=True)
        cell_h = size + 2 * pad_y
        rows = (len(words) + columns - 1) // columns
        content_h = rows * cell_h + (rows - 1) * gap
        viewport = bottom - top
        if not scroll or content_h <= viewport:
            self.seed_grid_max = 0
            self.seed_grid_box = None
            shown = list(enumerate(words, start=1))
            if not scroll and content_h > viewport:
                capacity = max(columns, ((max(viewport, 0) + gap) // (cell_h + gap)) * columns)
                start = max(0, len(words) - capacity)
                shown = list(enumerate(words[start:], start=start + 1))
            y = self._paint_word_cells(
                frame.draw, shown, top, 0, inset, cell_w, cell_h, gap, pad_x, face, columns,
            )
            return y + 8
        max_scroll = content_h - viewport
        self.seed_grid_max = max_scroll
        if self.seed_grid_stick:
            self.seed_grid_scroll = max_scroll
        else:
            self.seed_grid_scroll = max(0, min(self.seed_grid_scroll, max_scroll))
        self.seed_grid_box = (0, top, WIDTH, bottom)
        layer = Image.new("RGB", (WIDTH, viewport), PAPER)
        shown = list(enumerate(words, start=1))
        self._paint_word_cells(
            ImageDraw.Draw(layer),
            shown,
            0,
            self.seed_grid_scroll,
            inset,
            cell_w,
            cell_h,
            gap,
            pad_x,
            face,
            columns,
        )
        frame.image.paste(layer, (0, top))
        return bottom

    def _paint_word_cells(
        self, draw, shown, origin: int, scroll: int, inset: int, cell_w: int, cell_h: int, gap: int, pad_x: int, face, columns: int,
        clip_top: int | None = None, clip_bottom: int | None = None,
    ):
        y = origin
        for offset, (index, word) in enumerate(shown):
            column = offset % columns
            if column == 0 and offset:
                y += cell_h + gap
            row_y = y - scroll
            if clip_top is not None and row_y < clip_top:
                continue
            if clip_bottom is not None and row_y >= clip_bottom:
                continue
            x = inset + column * (cell_w + gap)
            box = (x, row_y, x + cell_w, row_y + cell_h)
            draw.rounded_rectangle(box, radius=10, fill=WHITE, outline=LINE)
            label = f"{index}. {word}"
            _left, text_top, _right, text_bottom = draw.textbbox((0, 0), label, font=face)
            text_y = row_y + (cell_h - (text_bottom - text_top)) / 2 - text_top
            draw.text((x + pad_x, text_y), label, font=face, fill=INK)
        return y + cell_h

    def _set_seed_length(self, length: int):
        """Keep entered words. A shorter seed drops its last word so the checksum can be retyped."""
        self._seed_title_count = 0
        if length < self.seed_length:
            kept = self.seed_words[: length - 1]
            if len(kept) < len(self.seed_words):
                self.word_prefix = ""
                self.word_cursor = 0
            self.seed_words = kept
            self.seed_grid_stick = True
        self.seed_length = length

    def _seed_transcript(self, frame: Frame, top: int, bottom: int, matches: list[str]):
        prefix = self.word_prefix
        input_h = 72
        note_face = font(TITLE_SIZE)
        note_h = TITLE_SIZE + 8
        mismatch = t("No BIP39 word matches this.") if prefix and not matches else ""
        checksum = (
            t("The next word has to match the checksum")
            if len(self.seed_words) + 1 == self.seed_length
            else ""
        )
        mismatch_lines = wrap(frame.draw, mismatch, note_face, WIDTH - 2 * MARGIN) if mismatch else []
        checksum_lines = wrap(frame.draw, checksum, note_face, WIDTH - 2 * MARGIN) if checksum else []
        mismatch_h = note_h * len(mismatch_lines)
        checksum_h = note_h * len(checksum_lines)
        grid_bottom = bottom - input_h - mismatch_h - checksum_h - 8
        y = self._seed_entered_grid(frame, top, grid_bottom)
        rtl_mismatch = hebrew_layout(mismatch)
        for line in mismatch_lines:
            shown = display(line, base="R") if rtl_mismatch else line
            if rtl_mismatch:
                x = WIDTH - MARGIN - frame.draw.textlength(shown, font=note_face)
            else:
                x = MARGIN
            frame.draw.text((x, y), shown, font=note_face, fill=MUTED)
            frame.mark(line, frame.draw.textbbox((x, y), shown, font=note_face))
            y += note_h
        box = (MARGIN, y, WIDTH - MARGIN, y + input_h)
        self._seed_field_box = box
        self._paint_seed_field(frame, box)
        note_y = box[3] + 8
        rtl_note = hebrew_layout(checksum)
        for line in checksum_lines:
            shown = display(line, base="R") if rtl_note else line
            if rtl_note:
                x = WIDTH - MARGIN - frame.draw.textlength(shown, font=note_face)
            else:
                x = MARGIN
            frame.draw.text((x, note_y), shown, font=note_face, fill=MUTED)
            frame.mark(line, frame.draw.textbbox((x, note_y), shown, font=note_face))
            note_y += note_h

    def _paint_seed_field(self, frame: Frame, box):
        prefix = self.word_prefix
        frame.draw.rounded_rectangle(box, radius=12, fill=WHITE, outline=LINE)
        if prefix:
            logical = prefix
            rtl = False
        else:
            logical = t("Type a seed word")
            rtl = hebrew_layout(logical)
        shown = display(logical, base="R") if rtl else logical
        field_face = font(TITLE_SIZE)
        _left, text_top, _right, text_bottom = frame.draw.textbbox((0, 0), shown, font=field_face)
        text_y = box[1] + (72 - (text_bottom - text_top)) / 2 - text_top
        if rtl:
            text_x = box[2] - 16 - frame.draw.textlength(shown, font=field_face)
        else:
            text_x = box[0] + 16
        frame.draw.text((text_x, text_y), shown, font=field_face, fill=INK if prefix else MUTED)
        if not prefix:
            frame.mark(logical, frame.draw.textbbox((text_x, text_y), shown, font=field_face))
        if prefix:
            caret_x = text_x + frame.draw.textlength(prefix[: self.word_cursor], font=field_face)
            frame.draw.line((caret_x, box[1] + 14, caret_x, box[3] - 14), fill=BLUE, width=2)
            self._seed_cursor_hits(frame, box, prefix)
        else:
            frame.hit(box, "cursor-0", "cursor-0")

    def _letter_sprite(self, letter: str, enabled: bool) -> Image.Image:
        key = (letter, enabled)
        sprite = self._letter_sprites.get(key)
        if sprite is not None:
            return sprite
        width, height = 43, 65
        sprite = Image.new("RGB", (width, height), PAPER)
        draw = ImageDraw.Draw(sprite)
        draw.rounded_rectangle((0, 0, 42, 64), radius=10, fill=WHITE if enabled else (228, 230, 234), outline=LINE)
        face = font(TITLE_SIZE)
        text_width = draw.textlength(letter, font=face)
        _left, text_top, _right, text_bottom = draw.textbbox((0, 0), letter, font=face)
        text_y = (64 - (text_bottom - text_top)) / 2 - text_top
        draw.text(((42 - text_width) / 2, text_y), letter, font=face, fill=INK if enabled else MUTED)
        self._letter_sprites[key] = sprite
        return sprite

    def _seed_shell(self, show_words: bool, matches: list[str]):
        has_pick = bool(self.word_prefix) and self.word_prefix in matches
        return (tuple(self.seed_words), self.seed_length, self.seed_grid_scroll, show_words, has_pick)

    def _remember_seed_keyboard(self, frame: Frame, show_words: bool, matches: list[str]):
        """Keep this picture so the next letter can change keys instead of redrawing it."""
        if show_words or self.open_dropdown or self.notice or self.menu or self.confirm:
            self._seed_picture = None
            return
        self._seed_picture = frame.image
        self._seed_shell_key = self._seed_shell(False, matches)
        self._seed_enabled = self._enabled_letters()
        self._seed_fixed_hits = [
            hit for hit in frame.hits
            if not (hit["action"].startswith("key-") and len(hit["action"]) == 5)
            and not hit["action"].startswith("cursor-")
        ]

    def _patch_seed_keyboard(self, frame: Frame) -> bool:
        """Paste changed keys and the word field onto the previous picture."""
        if self._seed_picture is None or self._seed_field_box is None or not self._seed_key_boxes:
            return False
        if self.menu or self.confirm or self.notice or self.open_dropdown:
            return False
        if len(self.seed_words) >= self.seed_length:
            return False
        matches = self._seed_matches()
        if 0 < len(matches) <= 6:
            return False
        if self._seed_shell_key != self._seed_shell(False, matches):
            return False
        enabled = self._enabled_letters()
        image = self._seed_picture
        top = HEIGHT
        bottom = 0
        for letter, box in self._seed_key_boxes.items():
            if (letter in enabled) == (letter in self._seed_enabled):
                continue
            image.paste(self._letter_sprite(letter, letter in enabled), (box[0], box[1]))
            top = min(top, box[1])
            bottom = max(bottom, box[1] + 65)
        field = self._seed_field_box
        frame.image = image
        frame.draw = ImageDraw.Draw(image)
        frame.hits = list(self._seed_fixed_hits)
        self._paint_seed_field(frame, field)
        for letter, box in self._seed_key_boxes.items():
            if letter in enabled:
                frame.hit(
                    self._key_hit(
                        box,
                        bottom=letter in self._seed_bottom_letters,
                        left=letter in self._seed_left_letters,
                        right=letter in self._seed_right_letters,
                    ),
                    f"key-{letter}",
                    letter,
                )
        self._seed_enabled = enabled
        top = min(top, field[1])
        bottom = max(bottom, field[3])
        self.dirty = (max(0, top), min(HEIGHT, bottom))
        return True

    def _seed_cursor_hits(self, frame: Frame, box, prefix: str):
        face = font(TITLE_SIZE)
        text_x = box[0] + 16
        widths = [frame.draw.textlength(prefix[:i], font=face) for i in range(len(prefix) + 1)]
        edges = [box[0]]
        for index in range(len(prefix)):
            edges.append(text_x + (widths[index] + widths[index + 1]) / 2)
        edges.append(box[2])
        for index in range(len(prefix) + 1):
            frame.hit((edges[index], box[1], edges[index + 1], box[3]), f"cursor-{index}", f"cursor-{index}")

    def _seed_word_grid(self, frame: Frame, matches: list[str]) -> int:
        gap = 12
        height = 68
        columns = 2
        width = (WIDTH - 2 * MARGIN - gap) // columns
        rows = (len(matches) + columns - 1) // columns
        back_top = self._seed_keyboard_top() + 2 * (64 + 6)
        grid_bottom = back_top - 12
        grid_top = grid_bottom - rows * height - (rows - 1) * gap
        for index, word in enumerate(matches):
            column = index % columns
            row = index // columns
            x = MARGIN + column * (width + gap)
            y = grid_top + row * (height + gap)
            box = (x, y, x + width, y + height)
            frame.draw.rounded_rectangle(box, radius=14, fill=BLUE)
            face = font(TITLE_SIZE)
            text_width = frame.draw.textlength(word, font=face)
            _left, text_top, _right, text_bottom = frame.draw.textbbox((0, 0), word, font=face)
            text_y = y + (height - (text_bottom - text_top)) / 2 - text_top
            frame.draw.text((x + (width - text_width) / 2, text_y), word, font=face, fill=WHITE)
            frame.hit(box, f"pick-{word}", word)
        self._seed_backspace(frame, (WIDTH - MARGIN - 88, back_top, WIDTH - MARGIN, back_top + 64), to_edge=True)
        return grid_top

    def _edge_key_hit(self, box):
        """The bottom row's target includes the margin below it and the gap above it.

        On this panel a press near the bezel is reported higher than the finger,
        and the glass below the last key is still that key.
        """
        return (box[0] - 3, box[1] - 6, box[2] + 3, HEIGHT)

    def _key_hit(self, box, bottom=False, left=False, right=False):
        """Include the bezel beside a key that sits at the edge of its row.

        A press on the left side of a is reported a few pixels left of the key.
        """
        hit = self._edge_key_hit(box) if bottom else box
        if left:
            hit = (0, hit[1], hit[2], hit[3])
        if right:
            hit = (hit[0], hit[1], WIDTH, hit[3])
        return hit

    def _seed_keyboard(self, frame: Frame, enabled: set[str]):
        rows = ("qwertyuiop", "asdfghjkl", "zxcvbnm")
        key_w, key_h, gap = 42, 64, 6
        y = self._seed_keyboard_top()
        self._seed_key_boxes = {}
        self._seed_bottom_letters = set()
        self._seed_left_letters = set()
        self._seed_right_letters = set()
        for letter in "abcdefghijklmnopqrstuvwxyz":
            self._letter_sprite(letter, True)
            self._letter_sprite(letter, False)
        for row_index, letters in enumerate(rows):
            extra = row_index == len(rows) - 1
            row_w = key_w * len(letters) + gap * (len(letters) - 1)
            if extra:
                row_w += gap + 72
            x = int((WIDTH - row_w) / 2)
            for index, letter in enumerate(letters):
                box = (x, y, x + key_w, y + key_h)
                frame.image.paste(self._letter_sprite(letter, letter in enabled), (x, y))
                self._seed_key_boxes[letter] = box
                left = index == 0
                right = index == len(letters) - 1 and not extra
                if left:
                    self._seed_left_letters.add(letter)
                if right:
                    self._seed_right_letters.add(letter)
                if letter in enabled:
                    frame.hit(self._key_hit(box, bottom=extra, left=left, right=right), f"key-{letter}", letter)
                if extra:
                    self._seed_bottom_letters.add(letter)
                x += key_w + gap
            if extra:
                self._seed_backspace(frame, (x, y, x + 72, y + key_h), to_edge=True)
            y += key_h + gap

    def _seed_backspace(self, frame: Frame, box, to_edge: bool = False):
        frame.draw.rounded_rectangle(box, radius=10, fill=BLUE)
        glyph = "del"
        face = font(TITLE_SIZE)
        left, top, right, bottom = frame.draw.textbbox((0, 0), glyph, font=face)
        cx = (box[0] + box[2]) / 2
        cy = (box[1] + box[3]) / 2
        frame.draw.text((cx - (right - left) / 2 - left, cy - (bottom - top) / 2 - top), glyph, font=face, fill=WHITE)
        frame.hit(self._key_hit(box, bottom=to_edge, right=to_edge), "key-backspace", "backspace")

    def _seed_keyboard_top(self) -> int:
        # The last row stays clear of the bezel. Its touch target still reaches the edge.
        return HEIGHT - 64 - (3 * 64 + 2 * 6)

    def _seed_choices(self) -> list[str]:
        """Words allowed for the word being typed.

        The last word's checksum is decided by the words already entered. That list is
        built once. Checking it again for every letter, through a linear dictionary
        search, is what made each key on this screen wait.
        """
        final = len(self.seed_words) + 1 == self.seed_length and len(self.seed_words) > 0
        key = (tuple(self.seed_words), self.seed_length) if final else None
        if key == self._seed_choice_key:
            return self._seed_choice_words
        if key is None:
            choices = WORDLIST
        else:
            stem = [_WORD_INDEX[word] for word in self.seed_words]
            choices = [word for word in WORDLIST if _phrase_checksum_ok(stem + [_WORD_INDEX[word]])]
        self._seed_choice_key = key
        self._seed_choice_words = choices
        return choices

    def _seed_matches(self, prefix: str | None = None) -> list[str]:
        prefix = self.word_prefix if prefix is None else prefix
        choices = self._seed_choices()
        if choices is WORDLIST:
            start, end = _prefix_bounds(prefix)
            return WORDLIST[start:end]
        return [word for word in choices if word.startswith(prefix)]

    def _enabled_letters(self) -> set[str]:
        head = self.word_prefix[: self.word_cursor]
        tail = self.word_prefix[self.word_cursor :]
        start_at = len(head) + 1
        choices = self._seed_choices()
        if choices is WORDLIST:
            words = WORDLIST[slice(*_prefix_bounds(head))]
        else:
            words = choices
        enabled = set()
        for word in words:
            if len(word) < start_at + len(tail) or not word.startswith(head):
                continue
            if word[start_at : start_at + len(tail)] == tail:
                enabled.add(word[len(head)])
        return enabled

    def _seed_key(self, key: str):
        self._seed_title_count = 0
        if key == "backspace":
            if self.word_cursor > 0:
                self.word_prefix = self.word_prefix[: self.word_cursor - 1] + self.word_prefix[self.word_cursor :]
                self.word_cursor -= 1
            elif self.seed_words:
                self.seed_words.pop()
            return
        if key not in self._enabled_letters():
            return
        self.word_prefix = self.word_prefix[: self.word_cursor] + key + self.word_prefix[self.word_cursor :]
        self.word_cursor += 1

    def _passphrase_ask(self, frame: Frame):
        frame.header("Passphrase", "back")
        y = frame.text(
            "A passphrase is optional. It behaves like an extra seed word, but it should contain random letters and digits, not a word picked from the dictionary. A different passphrase creates a different key, even if the seed words are the same.",
            MARGIN,
            HEADER + 24,
            size=TITLE_SIZE,
        )
        y = frame.button(y + 20, "No Passphrase", "passphrase-no")
        frame.button(y, "Enter a Passphrase", "passphrase-yes")

    def _passphrase_view(self, frame: Frame):
        record = self.session.fingerprints.get(self.selected_fp)
        if record is None or not record.keys or not record.keys[0].passphrase:
            frame.header("Passphrase", "back")
            frame.text("No passphrase is used.", MARGIN, HEADER + 24, size=TITLE_SIZE, fill=MUTED)
            return
        phrase = record.keys[0].passphrase
        lines = wrap(frame.draw, phrase, font(TITLE_SIZE, mono=True), WIDTH - 2 * MARGIN)
        end = HEADER + 32 + (TITLE_SIZE + 8) * len(lines)
        offset = self._scroll_offset("passphrase-view", end, clearance=16)
        frame.text(phrase, MARGIN, HEADER + 32 - offset, size=TITLE_SIZE, fill=MUTED, mono=True)
        frame.header("Passphrase", "back")

    def _passphrase(self, frame: Frame):
        if self._patch_passphrase(frame):
            return
        frame.header("Passphrase", "back")
        warnings = _passphrase_warnings(self.passphrase_text)
        y = HEADER + 16
        box = (MARGIN, y, WIDTH - MARGIN, y + 72)
        self._paint_passphrase_field(frame, box)
        y = box[3] + (8 if warnings else 0)
        for warning in warnings:
            y = frame.text(warning, MARGIN, y, size=TITLE_SIZE, fill=RED)
        frame.button(y + 12, "Save Passphrase", "passphrase-save")
        self._passphrase_keyboard(frame)
        self._remember_passphrase(frame, warnings, box)

    def _passphrase_shell(self, warnings):
        return (self.passphrase_mode, tuple(warnings))

    def _remember_passphrase(self, frame: Frame, warnings, box):
        """Keep this picture so the next letter changes the field, not the keys."""
        if self.menu or self.notice or self.confirm:
            self._pass_picture = None
            return
        self._pass_picture = frame.image
        self._pass_field_box = box
        self._pass_shell = self._passphrase_shell(warnings)
        self._pass_fixed_hits = [hit for hit in frame.hits if not hit["action"].startswith("passcur-")]

    def _patch_passphrase(self, frame: Frame) -> bool:
        """Paste the passphrase text onto the previous picture."""
        if self._pass_picture is None or self._pass_field_box is None:
            return False
        if self.menu or self.notice or self.confirm:
            return False
        warnings = _passphrase_warnings(self.passphrase_text)
        if self._pass_shell != self._passphrase_shell(warnings):
            return False
        image = self._pass_picture
        frame.image = image
        frame.draw = ImageDraw.Draw(image)
        frame.hits = list(self._pass_fixed_hits)
        self._paint_passphrase_field(frame, self._pass_field_box)
        self.keyboard_top = 470
        box = self._pass_field_box
        self.dirty = (max(0, box[1]), min(HEIGHT, box[3]))
        return True

    def _paint_passphrase_field(self, frame: Frame, box):
        self._paint_hscroll_field(
            frame, box, self.passphrase_text, self.passphrase_cursor, "Type a passphrase",
        )

    def _paint_hscroll_field(self, frame: Frame, box, text: str, cursor: int, placeholder: str):
        """One line of text. A finger drags it sideways when it is wider than the field."""
        frame.draw.rounded_rectangle(box, radius=12, fill=WHITE, outline=LINE)
        text_x = box[0] + 16
        room = max(1, box[2] - 12 - text_x)
        face = font(TITLE_SIZE, mono=True)
        box_h = box[3] - box[1]
        if not text:
            self.hscroll = 0
            self.hscroll_max = 0
            self._hscroll_key = ("", 0)
            self._hscroll_box = None
            shown = placeholder
            if hebrew_layout(placeholder):
                face = font(TITLE_SIZE)
                shown = display(placeholder)
                text_x = box[2] - 16 - frame.draw.textlength(shown, font=face)
            _left, text_top, _right, text_bottom = frame.draw.textbbox((0, 0), shown, font=face)
            text_y = box[1] + (box_h - (text_bottom - text_top)) / 2 - text_top
            frame.draw.text((text_x, text_y), shown, font=face, fill=MUTED)
            frame.mark(placeholder, frame.draw.textbbox((text_x, text_y), shown, font=face))
            return
        cursor = max(0, min(cursor, len(text)))
        ink_w = _text_ink_width(frame.draw, text, face)
        content_w = ink_w + 2
        max_scroll = max(0, content_w - room)
        caret = _text_ink_width(frame.draw, text[:cursor], face)
        key = (text, cursor)
        if key != self._hscroll_key:
            scroll = self.hscroll
            if caret < scroll:
                scroll = caret
            elif caret > scroll + room - 2:
                scroll = caret - (room - 2)
            self.hscroll = max(0, min(max_scroll, int(scroll)))
            self._hscroll_key = key
        else:
            self.hscroll = max(0, min(max_scroll, int(self.hscroll)))
        self.hscroll_max = max_scroll
        self._hscroll_box = box if max_scroll else None
        _left, text_top, _right, text_bottom = frame.draw.textbbox((0, 0), text, font=face)
        text_y = (box_h - (text_bottom - text_top)) / 2 - text_top
        strip = Image.new("RGB", (max(room, content_w), box_h), WHITE)
        draw = ImageDraw.Draw(strip)
        draw.text((0, text_y), text, font=face, fill=INK)
        draw.line((caret, 14, caret, box_h - 14), fill=BLUE, width=2)
        left = self.hscroll
        frame.image.paste(strip.crop((left, 0, left + room, box_h)), (text_x, box[1]))
        frame.draw.rounded_rectangle(box, radius=12, outline=LINE)
        self._hscroll_cursor_hits(frame, box, text, text_x, face)

    def _hscroll_cursor_hits(self, frame: Frame, box, text: str, text_x: int, face):
        widths = [_text_ink_width(frame.draw, text[:index], face) for index in range(len(text) + 1)]
        positions = [text_x + width - self.hscroll for width in widths]
        for index in range(len(text) + 1):
            if index == 0:
                left = box[0]
            else:
                left = (positions[index - 1] + positions[index]) / 2
            if index == len(text):
                right = box[2]
            else:
                right = (positions[index] + positions[index + 1]) / 2
            hit_left = max(box[0], left)
            hit_right = min(box[2], right)
            if hit_right - hit_left < 1:
                continue
            frame.hit((hit_left, box[1], hit_right, box[3]), f"passcur-{index}", f"passcur-{index}")

    def _passphrase_keyboard(self, frame: Frame):
        y = KEYBOARD_TOP
        self.keyboard_top = y
        if self.screen in ("message-edit", "fs-edit"):
            frame.hit((0, y, WIDTH, HEIGHT), "fs-keyboard" if self.screen == "fs-edit" else "message-keyboard", "keyboard")
        modes = (("abc", "lower"), ("ABC", "upper"), (".?123", "digit"), ("#+=", "symbol"))
        gap = 8
        width = (WIDTH - 2 * MARGIN - gap * 3) // 4
        for index, (label, mode) in enumerate(modes):
            x = MARGIN + index * (width + gap)
            box = (x, y, x + width, y + 44)
            frame.draw.rounded_rectangle(box, radius=10, fill=BLUE if self.passphrase_mode == mode else NAVY)
            face = font(TITLE_SIZE)
            text_width = frame.draw.textlength(label, font=face)
            _left, text_top, _right, text_bottom = frame.draw.textbbox((0, 0), label, font=face)
            text_y = y + (44 - (text_bottom - text_top)) / 2 - text_top
            frame.draw.text((x + (width - text_width) / 2, text_y), label, font=face, fill=WHITE)
            frame.hit(box, f"passmode-{mode}", label)
        rows = {
            "lower": ("qwertyuiop", "asdfghjkl", "zxcvbnm"),
            "upper": ("QWERTYUIOP", "ASDFGHJKL", "ZXCVBNM"),
            "digit": ("1234567890", "-_.,'\"", ""),
            "symbol": ("!@#$%^&*()", "+=?/\\|:;", "<>[]{}"),
        }[self.passphrase_mode]
        key_h = 52
        y = 526
        for letters in rows:
            if not letters:
                continue
            key_w = min(42, (WIDTH - 2 * MARGIN - 6 * (len(letters) - 1)) // len(letters))
            row_w = key_w * len(letters) + 6 * (len(letters) - 1)
            x = (WIDTH - row_w) / 2
            for index, char in enumerate(letters):
                box = (x, y, x + key_w, y + key_h)
                frame.draw.rounded_rectangle(box, radius=8, fill=WHITE, outline=LINE)
                face = font(TITLE_SIZE)
                text_width = frame.draw.textlength(char, font=face)
                _left, text_top, _right, text_bottom = frame.draw.textbbox((0, 0), char, font=face)
                text_y = y + (key_h - (text_bottom - text_top)) / 2 - text_top
                frame.draw.text((x + (key_w - text_width) / 2, text_y), char, font=face, fill=INK)
                frame.hit(
                    self._key_hit(box, left=index == 0, right=index == len(letters) - 1),
                    f"passkey-{char}",
                    char,
                )
                x += key_w + 6
            y += key_h + 6
        delete = (WIDTH - MARGIN - 88, y, WIDTH - MARGIN, y + key_h)
        if self.screen in ("message-edit", "fs-edit"):
            enter_w = 120
            gap = 12
            enter = (delete[0] - gap - enter_w, y, delete[0] - gap, y + key_h)
            space = (MARGIN, y, enter[0] - gap, y + key_h)
        else:
            enter = None
            space = (MARGIN, y, WIDTH - MARGIN - 100, y + key_h)
        frame.draw.rounded_rectangle(space, radius=8, fill=WHITE, outline=LINE)
        frame.draw.text((space[0] + 16, y + 8), "space", font=font(TITLE_SIZE), fill=INK)
        frame.hit(self._key_hit(space, bottom=True, left=True), "passkey- ", "space")
        if enter is not None:
            frame.draw.rounded_rectangle(enter, radius=8, fill=WHITE, outline=LINE)
            label = "enter"
            face = font(TITLE_SIZE)
            text_width = frame.draw.textlength(label, font=face)
            _left, text_top, _right, text_bottom = frame.draw.textbbox((0, 0), label, font=face)
            text_y = y + (key_h - (text_bottom - text_top)) / 2 - text_top
            frame.draw.text((enter[0] + (enter_w - text_width) / 2, text_y), label, font=face, fill=INK)
            frame.hit(self._key_hit(enter, bottom=True), "passkey-enter", label)
        frame.draw.rounded_rectangle(delete, radius=8, fill=BLUE)
        frame.draw.text((delete[0] + 16, y + 8), "del", font=font(TITLE_SIZE), fill=WHITE)
        frame.hit(self._key_hit(delete, bottom=True, right=True), "passkey-backspace", "backspace")

    def _passphrase_key(self, key: str):
        if self.screen == "fs-edit":
            self.fs.editor.type(key)
            return
        if self.screen in ("export-name", "fs-name"):
            self._type_filename(key)
            return
        if self.screen == "address-type":
            self._type_address(key)
            return
        if self.screen == "message-edit":
            self._type_message(key)
            return
        if self.screen == "gpg-bip85-text":
            self.gpg.type_bip85(key)
            return
        if self.screen == "gpg-encrypt-name":
            self.gpg.type_encrypt_name(key)
            return
        if self.screen == "gpg-aes-type":
            self.gpg.type_aes_password(key)
            return
        if self.screen == "gpg-decrypt-type":
            self.gpg.type_decrypt_password(key)
            return
        if key == "backspace":
            if self.passphrase_cursor > 0:
                self.passphrase_text = (
                    self.passphrase_text[: self.passphrase_cursor - 1]
                    + self.passphrase_text[self.passphrase_cursor :]
                )
                self.passphrase_cursor -= 1
            return
        if len(self.passphrase_text) >= PASSPHRASE_MAX:
            return
        self.passphrase_text = (
            self.passphrase_text[: self.passphrase_cursor] + key + self.passphrase_text[self.passphrase_cursor :]
        )
        self.passphrase_cursor += len(key)

    def _type_filename(self, key: str):
        if key == "backspace":
            if self.filename_cursor > 0:
                self.filename = self.filename[: self.filename_cursor - 1] + self.filename[self.filename_cursor :]
                self.filename_cursor -= 1
            return
        if len(self.filename) >= 64:
            return
        self.filename = self.filename[: self.filename_cursor] + key + self.filename[self.filename_cursor :]
        self.filename_cursor += len(key)

    def _start_passphrase_copy(self):
        record = self.session.fingerprints.get(self.selected_fp)
        if record is None or not record.keys or not record.keys[0].has_seed:
            self.set_error("That key does not have a seed.")
            return
        self.seed_words = list(record.keys[0].mnemonic)
        self.seed_length = len(self.seed_words)
        self.passphrase_text = ""
        self.passphrase_cursor = 0
        self.passphrase_mode = "lower"
        self.go("passphrase")

    def _save_entered_seed(self, passphrase: str | None):
        if len(self.seed_words) not in (12, 18, 24):
            self.set_error("A seed must be 12, 18, or 24 words.")
            return
        try:
            added = self.session.add_mnemonic(self.seed_words, passphrase)
        except SessionError as exc:
            self.set_error(str(exc))
            return
        self.pending_mnemonic = ""
        self.entropy_digits = ""
        self.seed_words = []
        self.word_prefix = ""
        self.passphrase_text = ""
        self.selected_fp = added["fingerprint"]
        message = added["message"]
        if added.get("warnings"):
            message = f"{message} {' '.join(added['warnings'])}"
        self.set_notice(message)
        self.back = ["keys"]
        self.scroll["key"] = 0
        self.screen = "key"
        self._ask_seed_wallet()

    def _ask_seed_wallet(self) -> None:
        """Offer a singlesig wallet when a newly added seed has none."""
        record = None if self.selected_fp is None else self.session.fingerprints.get(self.selected_fp)
        if record is None or not any(key.has_seed for key in record.keys):
            return
        if any(self.selected_fp in wallet.fingerprints for wallet in self.session.wallets):
            return
        self.confirm = "create-wallet"

    def _wallet_type(self, frame: Frame):
        frame.header("SingleSig Wallet", "back")
        y = frame.text(
            "Which type of SingleSig wallet do you want to create?",
            MARGIN,
            HEADER + 24,
            size=TITLE_SIZE,
        )
        y = frame.button(y + 20, "Native-Segwit", "wallet-native")
        frame.button(y, "Taproot", "wallet-taproot")

    def _review(self, frame: Frame):
        frame.header("Transaction", "back")
        if not self.review:
            frame.text("No transaction is loaded.", MARGIN, 140)
            return
        end = self._review_flow(frame, paint=False, offset=0)
        offset = self._scroll_offset("review", end, clearance=16)
        self._review_flow(frame, paint=True, offset=offset)
        frame.header("Transaction", "back")

    def _review_flow(self, frame: Frame, paint: bool, offset: int) -> int:
        review = self.review
        y = HEADER + 16
        size = TITLE_SIZE
        y = self._flow_text(
            frame, y, f"PSBT v{review['psbt_version']}  tx v{review['tx_version']}", paint, offset, size,
        )
        y = self._flow_text(frame, y, review["txid"], paint, offset, size, mono=True)
        btc = review["external_amount"] / 1e8
        fee = review["fee"] / 1e8
        y = self._flow_text(frame, y, f"Sent {btc:.8f} BTC", paint, offset, size)
        y = self._flow_text(
            frame, y, f"Fee {fee:.8f} BTC at {review['fee_rate']} sat/vB", paint, offset, size,
        )
        for warning in review["warnings"]:
            y = self._flow_text(frame, y, warning, paint, offset, size, fill=RED)
        for item in review["external"]:
            if item["op_return"]:
                text = item["payload"].decode("utf-8") if _is_text(item["payload"]) else item["payload"].hex()
                y = self._flow_text(frame, y, f"OP_RETURN {text}", paint, offset, size, mono=True)
            else:
                y = self._flow_text(
                    frame, y, f"{item['amount'] / 1e8:.8f} BTC", paint, offset, size,
                )
                if paint:
                    y = self._grouped_address(frame, item["address"], y - offset) + offset
                else:
                    y += self._grouped_address_height(frame, item["address"])
        return y

    def _qr(self, frame: Frame):
        if self.qr_kind == "file":
            self.fs.qr(frame)
            return
        if self.qr_kind in ("key", "descriptor"):
            if self.qr_zoom is not None:
                self._draw_zoom(frame)
                return
            if self.qr_kind == "key":
                self._draw_key_qr(frame)
            else:
                self._draw_descriptor_qr(frame)
            return
        frame.draw.rectangle((0, 0, WIDTH, HEIGHT), fill=WHITE)
        if self.qr_zoom is None:
            payload = self._qr_payload()
            image = _qr_image(payload, 400)
            frame.image.paste(image, ((WIDTH - image.width) // 2, 48))
            frame.button(HEIGHT - 100, "Zoom In", "zoom-in")
            frame.hit((0, 0, 80, 80), "back", "back")
            frame.glyph(Icons.BACK, 40, 40, 40, INK)
            return
        self._draw_zoom(frame)

    def _seed_show(self, frame: Frame):
        if self.qr_zoom is not None and SEED_FORMATS[self.seed_format] != "words":
            self._draw_zoom(frame)
            return
        frame.header("Seed", "back")
        name = SEED_FORMAT_NAMES[self.seed_format]
        if SEED_FORMATS[self.seed_format] == "words":
            words = self.qr_text.split()
            name = f"{len(words)} Words"
            self._draw_indexed_grid(
                frame, words, HEADER + 16, HEIGHT - 110,
                scroll=True, columns=SEED_CARD_COLUMNS, gap=SEED_CARD_GAP,
                inset=MARGIN, pad_x=SEED_CARD_PAD_X,
            )
        else:
            self.seed_grid_box = None
            self.seed_grid_max = 0
            light = _qr_light(QR_BRIGHTNESS_DEFAULT)
            frame.draw.rectangle((0, HEADER, WIDTH, HEIGHT), fill=light)
            image = _qr_image(self._seed_qr_payload(), 360, light)
            frame.image.paste(image, ((WIDTH - image.width) // 2, HEADER + 12))
            self._brightness_control(frame, HEIGHT - 252)
            frame.button(HEIGHT - 188, "Zoom In", "zoom-in")
        self._format_switcher(frame, name)

    def _brightness_control(self, frame: Frame, y: int):
        side = 64
        height = 52
        left = (MARGIN, y, MARGIN + side, y + height)
        right = (WIDTH - MARGIN - side, y, WIDTH - MARGIN, y + height)
        self._brightness_button(frame, left, "-", self.qr_brightness > 0, "brightness-down")
        self._brightness_button(frame, right, "+", self.qr_brightness < QR_BRIGHTNESS_MAX, "brightness-up")
        face = font(TITLE_SIZE)
        label = t("Brightness")
        shown = display(label)
        text_width = frame.draw.textlength(shown, font=face)
        text_left, text_top, _text_right, text_bottom = frame.draw.textbbox((0, 0), shown, font=face)
        text_y = y + (height - (text_bottom - text_top)) / 2 - text_top
        x = (WIDTH - text_width) / 2 - text_left
        frame.draw.text((x, text_y), shown, font=face, fill=INK)
        frame.mark(label, frame.draw.textbbox((x, text_y), shown, font=face))

    def _choice_control(self, frame: Frame, y: int, name: str, previous: str, following: str):
        """A named choice in the same row shape as Brightness, sitting above it."""
        side = 64
        height = 52
        left = (MARGIN, y, MARGIN + side, y + height)
        right = (WIDTH - MARGIN - side, y, WIDTH - MARGIN, y + height)
        self._brightness_button(frame, left, "<", True, previous)
        self._brightness_button(frame, right, ">", True, following)
        face = font(TITLE_SIZE)
        text_width = frame.draw.textlength(name, font=face)
        text_left, text_top, _text_right, text_bottom = frame.draw.textbbox((0, 0), name, font=face)
        text_y = y + (height - (text_bottom - text_top)) / 2 - text_top
        x = (WIDTH - text_width) / 2 - text_left
        frame.draw.text((x, text_y), name, font=face, fill=INK)
        frame.mark(name, frame.draw.textbbox((x, text_y), name, font=face))

    def _brightness_button(self, frame: Frame, box, label: str, enabled: bool, action: str):
        fill = BLUE if enabled else (186, 190, 196)
        text = WHITE if enabled else (132, 136, 142)
        frame.draw.rounded_rectangle(box, radius=12, fill=fill)
        frame.mark(label, box)
        rendered = glyph_sprite(label, 32, text, text=True)
        if rendered is not None:
            glyph, (center_x, center_y) = rendered
            cx = (box[0] + box[2]) / 2
            cy = (box[1] + box[3]) / 2
            frame.image.paste(glyph, (round(cx - center_x), round(cy - center_y)), glyph)
        if enabled:
            frame.hit(box, action, label)

    def _format_switcher(self, frame: Frame, name: str, previous: str = "seed-format-prev", following: str = "seed-format-next"):
        y = HEIGHT - 88
        side = 72
        left = (MARGIN, y, MARGIN + side, y + 64)
        right = (WIDTH - MARGIN - side, y, WIDTH - MARGIN, y + 64)
        for box, label, action in (
            (left, "<", previous),
            (right, ">", following),
        ):
            frame.draw.rounded_rectangle(box, radius=14, fill=BLUE)
            face = font(32)
            text_width = frame.draw.textlength(label, font=face)
            frame.draw.text((box[0] + (side - text_width) / 2, y + 14), label, font=face, fill=WHITE)
            frame.hit(box, action, label)
        logical = t(name)
        shown = display(logical)
        limit = (WIDTH - MARGIN - 72) - (MARGIN + 72) - 16
        size = TITLE_SIZE
        face = font(size)
        while size > 22 and frame.draw.textlength(shown, font=face) > limit:
            size -= 1
            face = font(size)
        text_width = frame.draw.textlength(shown, font=face)
        text_left, text_top, _text_right, text_bottom = frame.draw.textbbox((0, 0), shown, font=face)
        text_y = y + (64 - (text_bottom - text_top)) / 2 - text_top
        origin = ((WIDTH - text_width) / 2 - text_left, text_y)
        frame.draw.text(origin, shown, font=face, fill=INK)
        frame.mark(logical, frame.draw.textbbox(origin, shown, font=face))

    def _step_seed_format(self, delta: int):
        self.seed_format = (self.seed_format + delta) % len(SEED_FORMATS)
        self.qr_zoom = None

    def _seed_qr_payload(self):
        words = self.qr_text.strip()
        if SEED_FORMATS[self.seed_format] == "text":
            return words.upper()
        return compact_bytes(words)

    def _open_seed_show(self):
        record = self.session.fingerprints.get(self.selected_fp)
        if record is None or not record.keys or not record.keys[0].has_seed:
            self.set_error("That key does not have a seed.")
            return
        self.qr_text = " ".join(record.keys[0].mnemonic)
        self.seed_format = 0
        self.qr_zoom = None
        self.seed_grid_scroll = 0
        self.seed_grid_stick = False
        self.go("seed-show")

    def _draw_zoom(self, frame: Frame):
        modules = _qr_modules(self._qr_payload())
        size = len(modules)
        origin_x, origin_y = self.qr_zoom
        cell = QR_ZOOM_CELL
        count = QR_ZOOM_COUNT
        left, top, grid_bottom = _zoom_grid_box()
        light = (
            _qr_light(QR_BRIGHTNESS_DEFAULT)
            if self.screen == "seed-show" or self.qr_kind in ("key", "descriptor")
            else WHITE
        )
        frame.draw.rectangle((0, 0, WIDTH, HEIGHT), fill=light)
        frame.header("Zoomed QR", "zoom-close")
        for row in range(count):
            for col in range(count):
                module_x = origin_x + col
                module_y = origin_y + row
                dark = 0 <= module_x < size and 0 <= module_y < size and modules[module_y][module_x]
                color = INK if dark else light
                x = left + col * cell
                y = top + row * cell
                frame.draw.rectangle((x, y, x + cell - 1, y + cell - 1), fill=color, outline=LINE)
        self._zoom_indexes(frame, left, top, origin_x, origin_y)
        self._zoom_pad(frame, grid_bottom, origin_x, origin_y, size)

    def _zoom_indexes(self, frame: Frame, left: int, top: int, origin_x: int, origin_y: int):
        """Absolute row and column numbers, counting from 1 at the top-left module."""
        cell = QR_ZOOM_CELL
        slot_w = cell - 6
        slot_h = min(QR_ZOOM_BAND - 4, cell - 8)
        two = _zoom_index_size(frame.draw, 2, slot_w, slot_h)
        three = _zoom_index_size(frame.draw, 3, slot_w, slot_h)
        for col in range(QR_ZOOM_COUNT):
            label = str(origin_x + col + 1)
            self._zoom_index(
                frame,
                label,
                three if len(label) >= 3 else two,
                left + col * cell + cell / 2,
                HEADER + QR_ZOOM_BAND / 2,
                align="center",
            )
        for row in range(QR_ZOOM_COUNT):
            label = str(origin_y + row + 1)
            self._zoom_index(
                frame,
                label,
                three if len(label) >= 3 else two,
                left - 4,
                top + row * cell + cell / 2,
                align="right",
            )

    def _zoom_index(self, frame: Frame, label: str, size: int, anchor_x: float, anchor_y: float, align: str):
        face = font(size, mono=True)
        bbox = frame.draw.textbbox((0, 0), label, font=face)
        text_w = bbox[2] - bbox[0]
        text_h = bbox[3] - bbox[1]
        x = anchor_x - text_w if align == "right" else anchor_x - text_w / 2
        y = anchor_y - text_h / 2 - bbox[1]
        frame.draw.text((x, y), label, font=face, fill=INK)

    def _zoom_pad(self, frame: Frame, grid_bottom: int, origin_x: int, origin_y: int, size: int):
        """Up, Left, Right, and Down sit on the cross of a 3×3 pad."""
        gap = 10
        side = 16
        pad_top = grid_bottom + QR_ZOOM_CELL
        inner_h = HEIGHT - side - pad_top - 2 * gap
        cell_h = inner_h // 3
        span = WIDTH - 2 * side - 2 * gap
        cell_w = span // 3
        origin = side + (span - cell_w * 3) // 2
        limit = max(0, size - QR_ZOOM_COUNT)
        spots = (
            (1, 0, "Up", "zoom-up", origin_y > 0),
            (0, 1, "Left", "zoom-left", origin_x > 0),
            (2, 1, "Right", "zoom-right", origin_x < limit),
            (1, 2, "Down", "zoom-down", origin_y < limit),
        )
        for col, row, label, action, enabled in spots:
            x = origin + col * (cell_w + gap)
            y = pad_top + row * (cell_h + gap)
            self._zoom_button(frame, (x, y, x + cell_w, y + cell_h), label, enabled, action)

    def _zoom_button(self, frame: Frame, box, label: str, enabled: bool, action: str):
        fill = BLUE if enabled else (186, 190, 196)
        ink = WHITE if enabled else (132, 136, 142)
        frame.draw.rounded_rectangle(box, radius=14, fill=fill)
        visible = t(label)
        room_w = box[2] - box[0] - 12
        room_h = box[3] - box[1] - 8
        size = TITLE_SIZE
        face = font(size)
        shown = display(visible)
        while size > 18:
            bbox = frame.draw.textbbox((0, 0), shown, font=face)
            if bbox[2] - bbox[0] <= room_w and bbox[3] - bbox[1] <= room_h:
                break
            size -= 1
            face = font(size)
            shown = display(visible)
        bbox = frame.draw.textbbox((0, 0), shown, font=face)
        text_w = bbox[2] - bbox[0]
        text_h = bbox[3] - bbox[1]
        x = box[0] + (box[2] - box[0] - text_w) / 2
        y = box[1] + (box[3] - box[1] - text_h) / 2 - bbox[1]
        frame.draw.text((x, y), shown, font=face, fill=ink)
        frame.mark(visible, frame.draw.textbbox((x, y), shown, font=face))
        if enabled:
            frame.hit(box, action, visible)

    def _drawer(self, frame: Frame):
        overlay = Image.new("RGBA", (WIDTH, HEIGHT), (0, 0, 0, 90))
        base = frame.image.convert("RGBA")
        frame.image = Image.alpha_composite(base, overlay).convert("RGB")
        frame.draw = __import__("PIL.ImageDraw", fromlist=["Draw"]).Draw(frame.image)
        frame.draw.rectangle((0, 0, 320, HEIGHT), fill=WHITE)
        mark = logo(260, 88)
        frame.image.paste(mark, ((320 - mark.width) // 2, 28), mark)
        y = 28 + mark.height + 20
        face = font(30)
        row_h = 80
        section = self._menu_section()
        frame.draw.line((20, y, 300, y), fill=LINE, width=2)
        for label, action in (
            ("Bitcoin Keys", "nav-keys"),
            ("Bitcoin Wallets", "nav-wallets"),
            ("File System", "nav-filesystem"),
            ("GPG", "nav-gpg"),
            ("Settings", "nav-settings"),
            ("About", "nav-about"),
        ):
            next_y = y + row_h
            if action == f"nav-{section}":
                frame.draw.rectangle((0, y + 1, 320, next_y), fill=(228, 230, 234))
            shown_label = t(label)
            row_face = face
            shown = display(shown_label)
            size = 30
            while size > 18 and frame.draw.textlength(shown, font=row_face) > 320 - 56:
                size -= 1
                row_face = font(size)
                shown = display(shown_label)
            _left, top, _right, bottom = frame.draw.textbbox((0, 0), shown, font=row_face)
            text_y = y + (row_h - (bottom - top)) / 2 - top
            text_width = frame.draw.textlength(shown, font=row_face)
            # Every side-menu row is right-aligned in Hebrew, including a label that stays in English.
            text_x = 320 - 28 - text_width if hebrew() else 28
            frame.draw.text((text_x, text_y), shown, font=row_face, fill=INK)
            if hebrew():
                frame.mark(shown_label, frame.draw.textbbox((text_x, text_y), shown, font=row_face))
            frame.hit((0, y, 320, next_y), action, shown_label)
            y = next_y
            frame.draw.line((20, y, 300, y), fill=LINE, width=2)
        frame.hit((320, 0, WIDTH, HEIGHT), "close-menu", "close")

    def _menu_section(self) -> str:
        """The side-menu page where this screen's back stack begins."""
        for screen in (*self.back, self.screen):
            if screen in {"keys", "wallets", "filesystem", "gpg", "settings", "about"}:
                return screen
        return ""

    def _confirm_message(self) -> str:
        if self.confirm == "fs-discard":
            return "Your changes will not be saved. Discard changes?"
        if self.confirm == "fs-delete":
            return f'Delete "{Path(self.fs.path).name}"?'
        if self.confirm == "fs-burn-skip":
            return "Skipping verification writes this image with no signature check. The SD card's current contents will be erased."
        if self.confirm == "seed-warning":
            return self._seed_warning_message
        if self.confirm in ("show-seed", "show-passphrase"):
            return "Make sure nobody is looking over your shoulder!"
        if self.confirm == "create-wallet":
            return "Do you want to create a SingleSig wallet for this seed?"
        if self.confirm == "delete-key" and self.selected_fp is not None:
            try:
                return self.session.deletion_message(self.selected_fp, self.selected_key_index)
            except SessionError:
                return "Delete this key?"
        if self.confirm == "delete-wallet":
            return "Delete this wallet? Its keys stay loaded."
        if self.confirm == "replace-file":
            return f'Replace "{Path(self.export_path).name}"?'
        if self.confirm == "gpg-sign-subfolders":
            return "This folder contains subfolders. Files inside them are not included."
        if self.confirm == "gpg-sign-replace":
            return self.gpg.overwrite_message()
        if self.confirm == "gpg-encrypt-replace":
            return self.gpg.encrypt_overwrite_message()
        if self.confirm == "gpg-delete":
            return "Delete this GPG key and its subkeys?"
        if self.confirm == "open-wallet-key" and self._wallet_key_target is not None:
            return "Go to Seed Key?" if self._wallet_key_target[2] else "Go to External Key?"
        if self.confirm == "account-warning":
            return ACCOUNT_INDEX_WARNING
        if self.confirm == "network-warning":
            return _network_warning(self._pending_network or "")
        if self.confirm == "message-more":
            return MESSAGE_MORE
        if self.confirm == "psbt-found" and self.psbt_search_hit:
            return self._found_address_message()
        return "Delete this key?"

    def _found_address_message(self) -> str:
        hit = self.psbt_search_hit
        if hit["wallet_index"] != self.wallet_index:
            return f"Address was found in wallet {hit['name']}"
        wallet = self.session.wallets[self.wallet_index]
        indexes = [int(index) for index in hit.get("account_indexes") or []]
        accounts = self.psbt_accounts if self.psbt_accounts is not None else wallet.accounts
        spending = [int(accounts[fingerprint]) for fingerprint in wallet.fingerprints]
        if indexes == spending:
            kind = "Receive" if hit.get("branch") == 0 else "Change"
            return f"Address found in {kind} addresses: #{hit['address_index']}"
        if len(indexes) > 1:
            return "Address found in account-sequence " + ", ".join(str(index) for index in indexes)
        number = indexes[0] if indexes else 0
        return f"Address found in account #{number}"

    def _confirm(self, frame: Frame):
        overlay = Image.new("RGBA", (WIDTH, HEIGHT), (0, 0, 0, 110))
        base = frame.image.convert("RGBA")
        frame.image = Image.alpha_composite(base, overlay).convert("RGB")
        frame.draw = ImageDraw.Draw(frame.image)
        frame.hit((0, 0, WIDTH, HEIGHT), "confirm-no", "outside")
        message = t(self._confirm_message())
        face = font(BODY_SIZE)
        if self.confirm == "psbt-found":
            lines = _wrap_name(frame.draw, message, face, WIDTH - 88) or [""]
        else:
            lines = wrap(frame.draw, message, face, WIDTH - 88)
        line_h = BODY_SIZE + 8
        button_h = BODY_SIZE + 36
        text_top = 268
        button_top = text_top + line_h * max(1, len(lines)) + 16
        box_bottom = button_top + button_h + 24
        box_top = 230
        if box_bottom > HEIGHT - 16:
            shift = box_bottom - (HEIGHT - 16)
            text_top -= shift
            button_top -= shift
            box_top -= shift
            box_bottom -= shift
        box = (24, box_top, WIDTH - 24, box_bottom)
        frame.draw.rounded_rectangle(box, radius=18, fill=WHITE, outline=LINE)
        frame.hit(box, "confirm-stay", "dialog")
        y = text_top
        rtl = hebrew_layout(message)
        for line in lines:
            shown = display(line, base="R") if rtl else line
            if rtl:
                x = box[2] - 20 - frame.draw.textlength(shown, font=face)
            else:
                x = 44
            frame.draw.text((x, y), shown, font=face, fill=INK)
            frame.mark(line, frame.draw.textbbox((x, y), shown, font=face))
            y += line_h
        self._confirm_buttons(frame, box)

    def _confirm_buttons(self, frame: Frame, box):
        if self.confirm in ("message-more", "psbt-found"):
            height = BODY_SIZE + 36
            y = box[3] - 24 - height
            left = box[0] + 20
            right = box[2] - 20
            action = "psbt-search-confirm" if self.confirm == "psbt-found" else "confirm-no"
            self._dialog_button(frame, (left, y, right, y + height), "OK", action, BLUE)
            return
        gap = 12
        height = BODY_SIZE + 36
        y = box[3] - 24 - height
        left = box[0] + 20
        right = box[2] - 20
        width = (right - left - gap) // 2
        cancel = (left, y, left + width, y + height)
        confirm = (left + width + gap, y, right, y + height)
        no, yes = ("No", "Yes") if self.confirm == "create-wallet" else ("Cancel", "Confirm")
        if self.confirm == "seed-warning":
            yes = "OK"
        self._dialog_button(frame, cancel, no, "confirm-no", (132, 138, 148))
        color = RED if self.confirm in (
            "delete-key", "delete-wallet", "replace-file", "fs-delete", "fs-burn-skip", "gpg-delete",
        ) else BLUE
        self._dialog_button(frame, confirm, yes, "confirm-yes", color)

    def _dialog_button(self, frame: Frame, box, text: str, action: str, color):
        frame.draw.rounded_rectangle(box, radius=14, fill=color)
        face = font(BODY_SIZE)
        text = t(text)
        shown = display(text)
        left, top, right, bottom = frame.draw.textbbox((0, 0), shown, font=face)
        cx = (box[0] + box[2]) / 2
        cy = (box[1] + box[3]) / 2
        frame.draw.text(
            (cx - (right - left) / 2 - left, cy - (bottom - top) / 2 - top),
            shown,
            font=face,
            fill=WHITE,
        )
        frame.hit(box, action, text)

    def _confirm_yes(self):
        kind = self.confirm
        self.confirm = None
        if kind == "fs-discard":
            self.fs.discard()
        elif kind == "fs-delete":
            self.fs.act("fs-delete-confirm")
        elif kind == "fs-burn-skip":
            self.fs.begin_burn()
        elif kind == "seed-warning":
            pending = self._pending_seed_warning
            self._pending_seed_warning = None
            self._seed_warning_message = ""
            if pending is None:
                return
            self.seed_words = list(pending)
            self._continue_seed(warning_confirmed=True)
        elif kind == "show-seed":
            self._open_seed_show()
        elif kind == "create-wallet":
            self.go("wallet-type")
        elif kind == "show-passphrase":
            self.go("passphrase-view")
        elif kind == "delete-key":
            self._delete_selected_key()
        elif kind == "delete-wallet":
            self._delete_selected_wallet()
        elif kind == "open-wallet-key":
            self._open_wallet_key()
        elif kind == "account-warning":
            self._accept_account_warning()
        elif kind == "network-warning":
            network = self._pending_network
            self._pending_network = None
            if network and network != self.session.network:
                self.set_notice(self.session.set_network(network))
        elif kind == "replace-file":
            self._write_export()
        elif kind == "gpg-sign-subfolders":
            self.gpg.overwrite_or_time()
        elif kind == "gpg-sign-replace":
            self.gpg.open_sign_time()
        elif kind == "gpg-encrypt-replace":
            self.gpg.open_encrypt_time("key")
        elif kind == "gpg-delete":
            self.gpg.delete_selected()

    def _descriptor_choice_message(self) -> str:
        if self.descriptor_choice and self.descriptor_choice.get("multisig"):
            return (
                "This is a multisig wallet descriptor. "
                "Do you want to load the wallet and all the keys, or only a specific key?"
            )
        return (
            "This is a singlesig wallet descriptor. "
            "Do you want to load both the wallet and the key, or only the key?"
        )

    def _descriptor_choice(self, frame: Frame):
        frame.header("Wallet Descriptor", "back")
        choice = self.descriptor_choice
        if not choice:
            frame.text("This descriptor is no longer waiting to be loaded.", MARGIN, HEADER + 24, size=BODY_SIZE)
            return
        y = frame.text(self._descriptor_choice_message(), MARGIN, HEADER + 24, size=BODY_SIZE)
        if choice["multisig"]:
            y = frame.button(y + 20, "Load Both Wallet and All Keys", "descriptor-both")
            frame.button(y, "Load Only a Single External Key", "descriptor-one")
            return
        frame.button(HEIGHT - 190, "Both Wallet and Key", "descriptor-both")
        frame.button(HEIGHT - 110, "Only the Key", "descriptor-key")

    def _open_descriptor_keys(self):
        if not self.descriptor_choice or not self.descriptor_choice.get("multisig"):
            return
        self.open_dropdown = None
        self.scroll["descriptor-keys"] = 0
        self.go("descriptor-keys")

    def _descriptor_key_rows(self) -> list[tuple[str, str]]:
        """Fingerprint and extended public key, in descriptor order."""
        rows = []
        for expression in (self.descriptor_choice or {}).get("expressions") or []:
            fingerprint, _, rest = expression[1:].partition("/")
            xpub = rest.split("]", 1)[-1].split("/", 1)[0]
            rows.append((fingerprint, xpub))
        return rows

    def _descriptor_key_card_height(self) -> int:
        line = max(TITLE_SIZE, _DETAIL_ICON)
        return 16 + line + 12 + TITLE_SIZE + 16

    def _descriptor_keys(self, frame: Frame):
        rows = self._descriptor_key_rows()
        if not rows:
            frame.header("Select an External Key", "back")
            frame.text("This descriptor is no longer waiting to be loaded.", MARGIN, HEADER + 24, size=TITLE_SIZE)
            return
        row_h = self._descriptor_key_card_height()
        gap = 12
        list_top = HEADER + 16
        content_end = list_top + len(rows) * row_h + gap * max(0, len(rows) - 1)
        offset = self._scroll_offset("descriptor-keys", content_end, clearance=24)
        y = list_top - offset
        for index, (fingerprint, xpub) in enumerate(rows):
            clip = self._list_card_clip(frame, y, row_h, HEADER, HEIGHT)
            if clip is not None:
                self._paint_descriptor_key_card(frame, y, row_h, fingerprint, xpub)
                self._restore_list_card_clip(frame, clip)
                frame.hit(clip["hit"], f"descriptor-pick-{index}", fingerprint)
            y += row_h + gap
        frame.header("Select an External Key", "back")

    def _paint_descriptor_key_card(self, frame: Frame, y: int, row_h: int, fingerprint: str, xpub: str):
        frame.draw.rounded_rectangle((MARGIN, y, WIDTH - MARGIN, y + row_h), radius=16, fill=WHITE, outline=LINE)
        inset = MARGIN + 16
        text_y = y + 16
        hex_x = frame.leading_icon(
            Icons.FINGERPRINT, inset, text_y, TITLE_SIZE, MUTED, icon_size=_DETAIL_ICON,
        )
        frame.text(fingerprint, hex_x, text_y, size=TITLE_SIZE, fill=INK, mono=True)
        xpub_y = text_y + max(TITLE_SIZE, _DETAIL_ICON) + 12
        shown = _one_line(frame, xpub, TITLE_SIZE, WIDTH - MARGIN - 16 - inset, mono=True)
        frame.text(shown, inset, xpub_y, size=TITLE_SIZE, fill=INK, mono=True)

    def _load_chosen_descriptor_key(self):
        choice = self.descriptor_choice
        if not choice:
            return
        expressions = choice["expressions"]
        index = min(self.descriptor_key_index, len(expressions) - 1) if choice["multisig"] else 0
        try:
            key = self.session.prepare_external_key(expressions[index])
        except SessionError as exc:
            self._show_load_error(str(exc), "key")
            return
        self.wallet_plan = None
        self.pending_external = key
        self.external_format = "xpub"
        self.open_dropdown = None
        self.scroll["external-review"] = 0
        self.go("external-review")

    def _commit_external_key(self):
        key = self.pending_external
        if key is None:
            self.set_error("There is no external key to load.")
            return
        try:
            added = self.session.commit_external_key(key)
        except SessionError as exc:
            self.set_error(str(exc))
            return
        self.pending_external = None
        self.open_dropdown = None
        self._show_imported(added, prefer_key=True)

    def _start_wallet_import(self, text: str):
        try:
            plan = self.session.plan_wallet_import(text)
        except SessionError as exc:
            self._show_load_error(str(exc), "descriptor")
            return
        self.wallet_plan = plan
        self.wallet_plan_pos = 0
        self.external_format = "xpub"
        self.open_dropdown = None
        self.back = ["wallets"]
        self.menu = False
        self.add_menu = False
        if plan["parsed"].multisig and (plan["new_keys"] or plan["existing"] is None):
            self.pending_external = plan["new_keys"][0] if plan["new_keys"] else None
            self.scroll["external-review"] = 0
            self.screen = "external-review"
            return
        if plan["new_keys"]:
            self.pending_external = plan["new_keys"][0]
            self.scroll["external-review"] = 0
            self.screen = "external-review"
            return
        if plan["existing"] is not None:
            self.screen = "wallet-import-note"
            return
        self.pending_external = None
        self.scroll["external-review"] = 0
        self.screen = "external-review"

    def _advance_wallet_import(self):
        plan = self.wallet_plan
        if plan is None:
            return
        self.wallet_plan_pos += 1
        self.external_format = "xpub"
        self.external_note_open = False
        self.open_dropdown = None
        if self.wallet_plan_pos < len(plan["new_keys"]):
            self.pending_external = plan["new_keys"][self.wallet_plan_pos]
            self.scroll["external-details"] = 0
            self.back = ["wallets"]
            self.screen = "external-details"
            return
        self.pending_external = None
        if plan["existing"] is not None:
            self.back = ["wallets"]
            self.screen = "wallet-import-note"
            return
        self._finish_wallet_import()

    def _finish_wallet_import(self):
        plan = self.wallet_plan
        self.wallet_plan = None
        self.pending_external = None
        self.open_dropdown = None
        if plan is None:
            self._show_load_error("There is no wallet waiting to be loaded.", "descriptor")
            return
        try:
            wallet = self.session.apply_wallet_plan(plan)
        except SessionError as exc:
            self._show_load_error(str(exc), "descriptor")
            return
        self.wallet_index = self.session.wallets.index(wallet)
        if plan["existing"] is None:
            message = "The multisig wallet was added successfully." if plan["parsed"].multisig else "The wallet was added successfully."
            self.set_notice(message)
        else:
            self.set_notice("")
        self.back = ["wallets"]
        self.scroll["wallet"] = 0
        self.screen = "wallet"
        self.menu = False
        self.add_menu = False
        self._remember_wallet_accounts()

    def _wallet_import_message(self) -> str:
        plan = self.wallet_plan
        name = self.session.wallet_short_name_of(plan["existing"])
        accounts = self._wallet_import_accounts()
        if plan["new_keys"]:
            return f'Wallet "{name}" was already loaded. You can now also use {accounts}.'
        return f'Wallet "{name}" was already loaded. This descriptor points to {accounts}.'

    def _wallet_import_accounts(self) -> str:
        plan = self.wallet_plan
        existing = plan["existing"]
        by_fingerprint = {key.fingerprint: key.account for key in plan["parsed"].keys}
        order = existing.fingerprints if existing is not None else [key.fingerprint for key in plan["parsed"].keys]
        return account_index_phrase(order, by_fingerprint)

    def _wallet_import_note(self, frame: Frame):
        plan = self.wallet_plan
        if plan is None or plan["existing"] is None:
            frame.header("Load Wallet", "back")
            frame.text("This wallet is no longer waiting to be loaded.", MARGIN, HEADER + 24)
            return
        message = self._wallet_import_message()
        frame.header("Load Wallet", "back")
        frame.text(message, MARGIN, HEADER + 28, size=BODY_SIZE)
        frame.button(HEIGHT - 110, "Go to Wallet", "wallet-import-continue")

    def _external_format_options(self, key):
        network = self.session.network
        canonical = "xpub" if network == "main" else "tpub"
        options = [("xpub", canonical)]
        slip = display_form(key.canonical, network, key.role)
        if slip is not None:
            options.append(("slip", f"{label_of(slip)} (SLIP-132)"))
        options.append(("expression", "Full Key Expression"))
        return options

    def _external_format_label(self, key) -> str:
        return dict(self._external_format_options(key))[self.external_format]

    def _external_preview(self, key) -> str:
        path = format_path(list(key.path))[2:]
        prefix = f"[{key.fingerprint.hex()}/{path}]"
        if self.external_format == "slip":
            slip = display_form(key.canonical, self.session.network, key.role)
            return prefix + (slip or key.canonical)
        if self.external_format == "expression":
            return f"{prefix}{key.canonical}/<0;1>/*"
        return prefix + key.canonical

    def _continue_loaded_multisig(self):
        plan = self.wallet_plan
        if plan is None:
            return
        self.pending_external = None
        if plan["existing"] is not None:
            self.back = ["wallets"]
            self.screen = "wallet-import-note"
            return
        self._finish_wallet_import()

    def _importing_multisig_wallet(self) -> bool:
        plan = self.wallet_plan
        return plan is not None and plan["parsed"].multisig

    def _multisig_key_counts(self) -> tuple[int, int]:
        plan = self.wallet_plan
        total = len(plan["parsed"].keys)
        known = total - len(plan["new_keys"])
        return known, total

    def _known_key_kinds(self) -> tuple[int, int]:
        """How many already-loaded keys are seeds, and how many are external keys."""
        plan = self.wallet_plan
        fresh = {(key.fingerprint, tuple(key.path)) for key in plan["new_keys"]}
        seeds = externals = 0
        for key in plan["parsed"].keys:
            if (key.fingerprint, tuple(key.path)) in fresh:
                continue
            if self.session._seed_for(key.fingerprint) is not None:
                seeds += 1
            else:
                externals += 1
        return seeds, externals

    def _known_keys_sentence(self) -> str:
        known, total = self._multisig_key_counts()
        kinds = _loaded_kinds_phrase(*self._known_key_kinds())
        wallet = "multisig" if self._importing_multisig_wallet() else "singlesig"
        if total == 1:
            return f"The {wallet} wallet's key was already loaded: {kinds}."
        if known == total:
            return f"All of the {wallet} wallet's {total} keys were already loaded: {kinds}."
        verb = "was" if known == 1 else "were"
        return f"{known} of the {wallet} wallet's {total} keys {verb} already loaded: {kinds}."

    def _wallet_key_warning(self) -> str | None:
        """The warning used while importing a wallet. A lone external key keeps its own text."""
        plan = self.wallet_plan
        if plan is None:
            return None
        if plan["parsed"].multisig:
            new = len(plan["new_keys"])
            if new == 1:
                return (
                    "You are about to load 1 external key for a MultiSig wallet. "
                    "Your co-signer must verify on their hardware wallet one of the following:"
                )
            return (
                f"You are about to load {new} external keys for a MultiSig wallet. "
                "Your co-signers must verify on their hardware wallets one of the following:"
            )
        return self._lone_key_warning()

    def _lone_key_warning(self) -> str:
        """Warning for one key expression loaded from Bitcoin Keys."""
        key = self.pending_external
        if key is not None and getattr(key, "role", None) == MULTISIG_NATIVE:
            return (
                "You are about to load an external key for a MultiSig wallet. "
                "Your co-signer must verify on their hardware wallet one of the following:"
            )
        return (
            "You are about to load an external key for a SingleSig wallet. "
            "Before sending any funds to the wallet addresses, the wallet owner must verify "
            "on their hardware wallet one of the following:"
        )

    def _external_details_title(self) -> str:
        title = "Extended Public Key Details"
        plan = self.wallet_plan
        if plan is None:
            return title
        count = len(plan["new_keys"])
        if count < 2:
            return title
        return f"{title} {self.wallet_plan_pos + 1}/{count}"

    def _external_warning(self, frame: Frame):
        multisig = self._importing_multisig_wallet()
        plan = self.wallet_plan
        known_singlesig = (
            plan is not None
            and not plan["parsed"].multisig
            and not plan["new_keys"]
            and plan["existing"] is None
        )
        if self.pending_external is None and not multisig and not known_singlesig:
            frame.header("Load External Key", "back")
            frame.text("This external key is no longer waiting to be loaded.", MARGIN, HEADER + 24)
            return
        frame.header(
            "Load SingleSig Wallet" if known_singlesig else "Load MultiSig Wallet" if multisig else "Load External Key",
            "back",
        )

        if known_singlesig:
            frame.text(self._known_keys_sentence(), MARGIN, HEADER + 16, size=TITLE_SIZE)
            self._pin_buttons(frame, [("Continue", "external-known")])
            return
        if not multisig:
            if self._new_key_choices():
                self._draw_new_key_warning(frame, known=False)
                return
            self._centered_text(frame, "Warning", HEADER + 28, 34, RED)
            message = self._wallet_key_warning() or self._lone_key_warning()
            frame.text(message, MARGIN, HEADER + 88, size=TITLE_SIZE, fill=RED)
            self._review_buttons(frame)
            return
        known, total = self._multisig_key_counts()
        y = HEADER + 16
        if known and known >= total:
            y = frame.text(self._known_keys_sentence(), MARGIN, y, size=TITLE_SIZE)
            y += 16
        if known < total:
            if self._new_key_choices():
                self._draw_new_key_warning(frame, known=bool(known))
                return
            if known:
                y = frame.text(self._known_keys_sentence(), MARGIN, y, size=TITLE_SIZE)
                y += 16
            y = self._centered_text(frame, "Warning", y, 34, RED)
            frame.text(self._wallet_key_warning(), MARGIN, y, size=TITLE_SIZE, fill=RED)
            self._review_buttons(frame)
            return
        self._pin_buttons(frame, [("Continue", "external-known")])

    def _choice_buttons(self):
        return [
            ("Verify the First Receive Address", "verify-receive"),
            (self._verify_keys_label(), "external-next"),
        ]

    def _draw_new_key_warning(self, frame: Frame, known: bool):
        """The warning stays above the two choices. Those buttons stay at the bottom."""
        button_top = min(top for top, _label, _action in self._button_stack(frame, self._choice_buttons()))
        limit = button_top - 8
        message = self._wallet_key_warning() or self._lone_key_warning()
        sentence = self._known_keys_sentence() if known else ""

        def lines(value: str) -> int:
            shown = t(value) if value else ""
            return len(wrap(frame.draw, shown, font(TITLE_SIZE), WIDTH - 2 * MARGIN) or [""])

        def span(step: int, gap: int) -> int:
            y = HEADER + 16 if known else HEADER + 28
            if known:
                y += lines(sentence) * step + gap
            y += 34 + 8
            y += lines(message) * step
            return y

        step = TITLE_SIZE + 8
        gap = 16
        if span(step, gap) > limit:
            step = TITLE_SIZE + 4
            gap = 8
        frame.clip_bottom = limit
        offset = self._scroll_offset("external-review", span(step, gap), clearance=HEIGHT - button_top + 8)
        y = (HEADER + 16 if known else HEADER + 28) - offset
        if known:
            y = self._wrapped_text(frame, sentence, MARGIN, y, TITLE_SIZE, INK, step) + gap
        if HEADER <= y < frame.clip_bottom:
            self._centered_text(frame, "Warning", y, 34, RED)
        y += 34 + 8
        self._wrapped_text(frame, message, MARGIN, y, TITLE_SIZE, RED, step)
        frame.clip_bottom = HEIGHT
        self._pin_buttons(frame, self._choice_buttons())
        self._still_boxes.append((0, 0, WIDTH, HEADER))
        self._still_boxes.append((0, button_top, WIDTH, HEIGHT))

    def _wrapped_text(self, frame: Frame, value: str, x: int, y: int, size: int, fill, step: int) -> int:
        logical = t(value)
        face = font(size)
        limit = max(1, WIDTH - x - MARGIN)
        reorder = hebrew_layout(logical)
        for line in wrap(frame.draw, logical, face, limit) or [""]:
            if y < frame.clip_bottom and y + size > getattr(frame, "clip_top", HEADER):
                shown = display(line) if reorder else line
                draw_x = x
                if reorder and x <= MARGIN + 16:
                    draw_x = WIDTH - MARGIN - frame.draw.textlength(shown, font=face)
                frame.draw.text((draw_x, y), shown, font=face, fill=fill)
                frame.mark(line, frame.draw.textbbox((draw_x, y), shown, font=face))
            y += step
        return y

    def _new_key_choices(self) -> bool:
        plan = self.wallet_plan
        return plan is not None and bool(plan["new_keys"])

    def _verify_keys_label(self) -> str:
        count = len(self.wallet_plan["new_keys"])
        if count == 1:
            return "Verify New External Key (xpub)"
        return "Verify New External Keys (xpubs)"

    def _review_buttons(self, frame: Frame):
        self._pin_buttons(frame, [("Show Extended Public Key Details", "external-next")])

    def _button_stack(self, frame: Frame, buttons):
        """Tops from the lowest button upward. The lowest keeps a one-line button's bottom gap."""
        gap = 12
        bottom_gap = 110 - frame.button_height("OK")
        y = HEIGHT - bottom_gap
        placed = []
        for label, action in reversed(buttons):
            y -= frame.button_height(label)
            placed.append((y, label, action))
            y -= gap
        return placed

    def _pin_buttons(self, frame: Frame, buttons):
        for top, label, action in self._button_stack(frame, buttons):
            frame.button(top, label, action)

    def _open_receive_check(self):
        if self.wallet_plan is None:
            return
        self.scroll["receive-check"] = 0
        self.go("receive-check")

    def _accept_receive_address(self):
        """Continue from the address check the way the last Confirm Key continues."""
        plan = self.wallet_plan
        if plan is None or self.screen != "receive-check":
            return
        self.wallet_plan_pos = len(plan["new_keys"]) - 1
        self._advance_wallet_import()

    def _other_hardware_wallets(self) -> int:
        """Descriptor keys whose seed is not loaded. A loaded seed already matched the xpub."""
        parsed = self.wallet_plan["parsed"]
        seeds = sum(self.session._seed_for(key.fingerprint) is not None for key in parsed.keys)
        return len(parsed.keys) - seeds

    def _receive_verify_intro(self) -> str:
        parsed = self.wallet_plan["parsed"]
        count = len(parsed.keys)
        if parsed.multisig:
            others = self._other_hardware_wallets()
            if others == 1:
                return (
                    "Verify on the other hardware wallet that it participates "
                    f"in a multisig of exactly {parsed.threshold}-of-{count}, and its first Receive Address is:"
                )
            return (
                f"Verify on all {others} other hardware wallets that they participate "
                f"in a multisig of exactly {parsed.threshold}-of-{count}, and their first Receive Address is:"
            )
        if parsed.role == SINGLESIG_TAPROOT:
            return (
                "Verify on the other hardware wallet that it is a SingleSig wallet, "
                "not a MultiSig wallet, and its first Receive Address is:"
            )
        return "Verify the first receive address on the other hardware wallet:"

    def _receive_confirm_label(self) -> str:
        parsed = self.wallet_plan["parsed"]
        if not parsed.multisig:
            return "Confirmed"
        others = self._other_hardware_wallets()
        if others == 1:
            return "Confirmed On Other Hardware Wallet"
        return f"Confirmed On {others} Other Hardware Wallets"

    def _first_receive_address(self) -> str:
        parsed = self.wallet_plan["parsed"]
        parts = []
        for key in parsed.keys:
            origin = format_path(list(key.path))[2:]
            parts.append(f"[{key.fingerprint.hex()}/{origin}]{key.canonical}/<0;1>/*")
        if parsed.role == SINGLESIG_NATIVE:
            body = f"wpkh({parts[0]})"
        elif parsed.role == SINGLESIG_TAPROOT:
            body = f"tr({parts[0]})"
        else:
            body = f"wsh(sortedmulti({parsed.threshold},{','.join(parts)}))"
        descriptor = Descriptor.from_string(f"{body}#{checksum(body)}")
        names = {"main": "main", "test": "test", "regtest": "regtest"}
        return descriptor.derive(0, branch_index=0).address(network=NETWORKS[names[self.session.network]])

    def _receive_check(self, frame: Frame):
        if self.wallet_plan is None:
            frame.header("Verify Address", "back")
            frame.text("This wallet is no longer waiting to be loaded.", MARGIN, HEADER + 24, size=TITLE_SIZE)
            return
        frame.header("Verify Address", "back")
        y = frame.text(self._receive_verify_intro(), MARGIN, HEADER + 24, size=TITLE_SIZE)
        self._grouped_address(frame, self._first_receive_address(), y + 16)
        self._pin_buttons(frame, [(self._receive_confirm_label(), "receive-continue")])

    def _external_details(self, frame: Frame):
        key = self.pending_external
        if key is None:
            frame.header("Load External Key", "back")
            frame.text("This external key is no longer waiting to be loaded.", MARGIN, HEADER + 24)
            return
        subtitle = self._external_details_title()
        prompt = "Verify this Extended Public Key on the other hardware wallet:"
        preview = self._external_preview(key)
        detail = TITLE_SIZE
        y = HEADER + 16
        y += self._text_height(frame, subtitle, detail)
        y += 8
        y += self._text_height(frame, prompt, detail)
        y += 8
        y += self._text_height(frame, "Format:", detail)
        y += 8
        y += 64 + 16
        y += len(_fixed_lines(preview)) * (detail + 8)
        y += 16
        y += self._format_prompt_height(frame)
        if self.external_note_open:
            y += 8 + self._text_height(frame, key_format_note(key.fingerprint.hex()), detail)
        y += 16
        y += frame.button_height("Verify QR Code", icon=True) + 8
        y += self._text_height(frame, KEY_SCAN_NOTE, detail)
        y += 28
        y += frame.button_height("Confirm Key")
        content_end = y + 24
        offset = self._scroll_offset("external-details", content_end, clearance=12)
        y = HEADER + 16 - offset
        y = self._centered_block(frame, subtitle, y, detail, INK)
        y += 8
        y = frame.text(prompt, MARGIN, y, size=detail)
        y = frame.text("Format:", MARGIN, y + 8, size=detail, fill=MUTED)
        field = self._dropdown_field(frame, y + 8, "external-format", self._external_format_label(key))
        y = self._draw_fixed(frame, preview, field[3] + 16, detail)
        y = self._format_prompt(frame, y + 16)
        if self.external_note_open:
            y = frame.text(key_format_note(key.fingerprint.hex()), MARGIN, y + 8, size=detail, fill=MUTED)
        y = frame.button(y + 16, "Verify QR Code", "external-verify", icon=Icons.CAMERA, awesome=True)
        y = frame.text(KEY_SCAN_NOTE, MARGIN, y - 4, size=detail)
        frame.button(y + 28, "Confirm Key", "external-continue")
        frame.header("Load External Key", "back")
        if self.open_dropdown == "external-format":
            self._dropdown_menu(
                frame,
                field,
                "external-format",
                self._external_format_options(key),
                self.external_format,
            )

    def _toggle_external_note(self):
        self.external_note_open = not self.external_note_open

    def _format_prompt_width(self) -> int:
        return WIDTH - MARGIN - (MARGIN + 40)

    def _format_prompt_lines(self, frame: Frame) -> list[str]:
        face = font(TITLE_SIZE)
        return wrap(frame.draw, KEY_FORMAT_PROMPT, face, self._format_prompt_width()) or [""]

    def _format_prompt_height(self, frame: Frame) -> int:
        return len(self._format_prompt_lines(frame)) * (TITLE_SIZE + 8)

    def _format_prompt(self, frame: Frame, y: int) -> int:
        face = font(TITLE_SIZE)
        lines = self._format_prompt_lines(frame)
        line_h = TITLE_SIZE + 8
        height = line_h * len(lines)
        if y < HEIGHT and y + height > HEADER:
            _left, ink_top, _right, ink_bottom = frame.draw.textbbox((0, 0), lines[0], font=face)
            _section_chevron(frame, self.external_note_open, MARGIN + 16, y + (ink_top + ink_bottom - 1) / 2)
            text_y = y
            for line in lines:
                if HEADER <= text_y < HEIGHT:
                    frame.draw.text((MARGIN + 40, text_y), line, font=face, fill=INK)
                    frame.mark(line, frame.draw.textbbox((MARGIN + 40, text_y), line, font=face))
                text_y += line_h
            frame.hit((MARGIN, y, WIDTH - MARGIN, y + height), "external-toggle-note", KEY_FORMAT_PROMPT)
        return y + height

    def _centered_text(self, frame: Frame, value: str, y: int, size: int, fill) -> int:
        logical = t(value)
        shown = display(logical)
        face = font(size)
        width = frame.draw.textlength(shown, font=face)
        origin = ((WIDTH - width) / 2, y)
        frame.draw.text(origin, shown, font=face, fill=fill)
        if hebrew_layout(logical):
            frame.mark(logical, frame.draw.textbbox(origin, shown, font=face))
        return y + size + 8

    def _centered_block(self, frame: Frame, value: str, y: int, size: int, fill) -> int:
        logical = t(value)
        face = font(size)
        reorder = hebrew_layout(logical)
        for line in wrap(frame.draw, logical, face, WIDTH - 2 * MARGIN) or [""]:
            shown = display(line) if reorder else line
            if y >= HEADER:
                width = frame.draw.textlength(shown, font=face)
                origin = ((WIDTH - width) / 2, y)
                frame.draw.text(origin, shown, font=face, fill=fill)
                frame.mark(line, frame.draw.textbbox(origin, shown, font=face))
            y += size + 8
        return y

    def _text_height(self, frame: Frame, value: str, size: int, mono: bool = False, content: bool = False) -> int:
        if not mono and not content:
            value = t(value)
        face = font(size, mono=mono)
        lines = wrap(frame.draw, value, face, WIDTH - 2 * MARGIN) or [""]
        return len(lines) * (size + 8)

    def _draw_fixed(self, frame: Frame, value: str, y: int, size: int, fill=INK) -> int:
        """Draw `value` in monospace, 22 characters to a line, dropping nothing."""
        face = font(size, mono=True)
        for line in _fixed_lines(value):
            if HEADER <= y < HEIGHT:
                frame.draw.text((MARGIN, y), line, font=face, fill=fill)
                frame.mark(line, frame.draw.textbbox((MARGIN, y), line, font=face))
            y += size + 8
        return y

    def _accept_key_verification(self, text: str):
        key = self.pending_external
        if key is None:
            verdict = KeyQrVerdict("error", "This external key is no longer waiting to be loaded.")
        else:
            verdict = verify_key_qr(text, key, self.session.network)
        self.key_qr = verdict
        self.scroll["external-verify"] = 0
        self.go("external-verify")

    def _external_verify(self, frame: Frame):
        verdict = self.key_qr
        if verdict is None:
            frame.header("Verify QR Code", "back")
            frame.text("Scan a key expression QR code first.", MARGIN, HEADER + 24, size=TITLE_SIZE)
            return
        fill = {"error": RED, "warning": WARNING, "success": GREEN}[verdict.status]
        show_continue = verdict.status in ("warning", "success")
        y = HEADER + 16
        y += self._text_height(frame, verdict.message, TITLE_SIZE)
        if verdict.scanned:
            y += 16 + self._text_height(frame, "Scanned:", TITLE_SIZE)
            y += len(_fixed_lines(verdict.scanned)) * (TITLE_SIZE + 8)
        if verdict.expected:
            y += 16 + self._text_height(frame, "Expected:", TITLE_SIZE)
            y += len(_fixed_lines(verdict.expected)) * (TITLE_SIZE + 8)
        if show_continue:
            y += 16 + frame.button_height("Continue")
        offset = self._scroll_offset("external-verify", y + 24, clearance=12)
        y = HEADER + 16 - offset
        y = frame.text(verdict.message, MARGIN, y, size=TITLE_SIZE, fill=fill)
        if verdict.scanned:
            y = frame.text("Scanned:", MARGIN, y + 16, size=TITLE_SIZE, fill=MUTED)
            y = self._draw_fixed(frame, verdict.scanned, y, TITLE_SIZE, fill)
        if verdict.expected:
            y = frame.text("Expected:", MARGIN, y + 16, size=TITLE_SIZE, fill=MUTED)
            y = self._draw_fixed(frame, verdict.expected, y, TITLE_SIZE, fill)
        if show_continue:
            frame.button(y + 16, "Continue", "external-continue")
        frame.header("Verify QR Code", "back")

    def _notice_text(self) -> str:
        return translate_notice(self.notice)

    def _notice_layout(self, frame: Frame):
        face = font(TITLE_SIZE)
        text_width = WIDTH - 2 * MARGIN - 32
        lines = wrap(frame.draw, self._notice_text(), face, text_width) or [""]
        line_h = TITLE_SIZE + 8
        pad = 16
        height = pad * 2 + line_h * len(lines) - 8
        if self.notice_error:
            height += 12 + frame.button_height(t("Dismiss"))
        top = HEIGHT - 24 - height
        return face, lines, line_h, pad, top, height

    def _toast(self, frame: Frame):
        if self.screen == "warning":
            with english_layout():
                self._paint_toast(frame)
        else:
            self._paint_toast(frame)

    def _paint_toast_line(self, frame: Frame, line: str, y: int, face, fill):
        rtl = hebrew_layout(self._notice_text())
        shown = display(line, base="R") if rtl else line
        if rtl:
            x = WIDTH - MARGIN - 16 - frame.draw.textlength(shown, font=face)
        else:
            x = MARGIN + 16
        frame.draw.text((x, y), shown, font=face, fill=fill)
        frame.mark(line, frame.draw.textbbox((x, y), shown, font=face))

    def _paint_toast(self, frame: Frame):
        face, lines, line_h, pad, top, height = self._notice_layout(frame)
        if not self.notice_error:
            frame.draw.rounded_rectangle((MARGIN, top, WIDTH - MARGIN, top + height), radius=16, fill=NAVY)
            y = top + pad
            for line in lines:
                self._paint_toast_line(frame, line, y, face, WHITE)
                y += line_h
            return
        overlay = Image.new("RGBA", (WIDTH, HEIGHT), (0, 0, 0, 110))
        frame.image = Image.alpha_composite(frame.image.convert("RGBA"), overlay).convert("RGB")
        frame.draw = ImageDraw.Draw(frame.image)
        frame.draw.rounded_rectangle(
            (MARGIN, top, WIDTH - MARGIN, top + height), radius=16, fill=WHITE, outline=LINE, width=2
        )
        y = top + pad
        for line in lines:
            self._paint_toast_line(frame, line, y, face, RED)
            y += line_h
        button_h = frame.button_height(t("Dismiss"))
        button_top = y + 4
        box = (MARGIN + 16, button_top, WIDTH - MARGIN - 16, button_top + button_h)
        frame.draw.rounded_rectangle(box, radius=14, fill=BLUE)
        label = t("Dismiss")
        shown = display(label)
        button_face = font(BODY_SIZE)
        text_width = frame.draw.textlength(shown, font=button_face)
        _left, text_top, _right, text_bottom = frame.draw.textbbox((0, 0), shown, font=button_face)
        text_y = button_top + (button_h - (text_bottom - text_top)) / 2 - text_top
        frame.draw.text(((box[0] + box[2] - text_width) / 2, text_y), shown, font=button_face, fill=WHITE)
        frame.hit(box, "dismiss-notice", label)

    def _speed_dial(self, frame: Frame, items):
        overlay = Image.new("RGBA", (WIDTH, HEIGHT), (0, 0, 0, 80))
        base = frame.image.convert("RGBA")
        frame.image = Image.alpha_composite(base, overlay).convert("RGB")
        frame.draw = ImageDraw.Draw(frame.image)
        frame.hit((0, 0, WIDTH, HEIGHT), "close-add", "close-add")
        face = font(BODY_SIZE)
        line_h = BODY_SIZE + 8
        gap = 12
        text_width = 380
        prepared = []
        icon_size = BODY_SIZE
        icon_gap = 12
        for label, action, icon in items:
            label = t(label)
            label_width = text_width - (icon_size + icon_gap if icon else 0)
            lines = wrap(frame.draw, label, face, label_width)
            height = max(BODY_SIZE + 28, 16 + line_h * len(lines))
            prepared.append((action, lines, height, label, icon))
        rows = []
        y = HEIGHT - _PLUS_CLEARANCE - 16
        for action, lines, height, label, icon in reversed(prepared):
            y -= height
            box = (WIDTH - 24 - (text_width + 36), y, WIDTH - 24, y + height)
            frame.draw.rounded_rectangle(box, radius=16, fill=WHITE)
            _left, top, _right, bottom = frame.draw.textbbox((0, 0), lines[0], font=face)
            block = (bottom - top) + line_h * (len(lines) - 1)
            text_y = y + (height - block) / 2 - top
            if hebrew_layout(label):
                text_right = box[2] - 18 - (icon_size + icon_gap if icon else 0)
                if icon:
                    frame.glyph(icon, box[2] - 18 - icon_size / 2, y + height / 2, icon_size, INK, awesome=True)
                for line in lines:
                    shown = display(line, base="R")
                    width = frame.draw.textlength(shown, font=face)
                    origin = (text_right - width, text_y)
                    frame.draw.text(origin, shown, font=face, fill=INK)
                    frame.mark(line, frame.draw.textbbox(origin, shown, font=face))
                    text_y += line_h
            else:
                text_x = box[0] + 18
                if icon:
                    frame.glyph(icon, text_x + icon_size / 2, y + height / 2, icon_size, INK, awesome=True)
                    text_x += icon_size + icon_gap
                for line in lines:
                    frame.draw.text((text_x, text_y), line, font=face, fill=INK)
                    text_y += line_h
            rows.append((y, y + height, action, label))
            y -= gap
        # The grey page behind the rows closes the menu. The top row sits in
        # that grey, so a touch slightly above its white pill was an outside
        # tap and the menu vanished. Each row owns the gap around it, and the
        # top row owns a band above the pill.
        rows.reverse()
        plus_top = HEIGHT - 28 - _PLUS_DIAMETER
        for index, (top, bottom, action, label) in enumerate(rows):
            if index == 0:
                above = max(HEADER, top - 72)
            else:
                above = (rows[index - 1][1] + top) // 2
            if index == len(rows) - 1:
                below = min(plus_top, bottom + 16)
            else:
                below = (bottom + rows[index + 1][0]) // 2
            frame.hit((0, above, WIDTH, below), action, label)

    def _plus(self, frame: Frame, action: str, icon: str):
        diameter = _PLUS_DIAMETER
        box = (WIDTH - 24 - diameter, HEIGHT - 28 - diameter, WIDTH - 24, HEIGHT - 28)
        frame.draw.ellipse(box, fill=BLUE)
        cx = (box[0] + box[2]) / 2
        cy = (box[1] + box[3]) / 2
        frame.glyph(icon, cx, cy, _PLUS_GLYPH, WHITE)
        frame.hit(box, action, "plus")

    def _pick_word(self, word: str):
        if word not in self._seed_matches(""):
            self.set_error("That is not a valid word for this seed.")
            return
        self.seed_words.append(word)
        self.word_prefix = ""
        self.word_cursor = 0
        self.seed_grid_stick = True

    def _seed_wallet_index(self, role: str):
        if self.selected_fp is None:
            return None
        for index, wallet in enumerate(self.session.wallets):
            if wallet.role == role and self.selected_fp in wallet.fingerprints and not wallet.multisig:
                return index
        return None

    def _seed_wallet_label(self, role: str, script: str) -> str:
        verb = "Go to" if self._seed_wallet_index(role) is not None else "Create a"
        return f"{verb} {script} SingleSig Wallet"

    def _make_wallet(self, kind: str, account: int = 0):
        role = SINGLESIG_NATIVE if kind == "wpkh" else SINGLESIG_TAPROOT
        existing = self._seed_wallet_index(role)
        if existing is not None:
            self._show_wallet(existing)
            return
        record = self.session.fingerprints.get(self.selected_fp)
        if record is None or not record.keys[0].has_seed:
            self.set_error("Load a seed before creating this wallet.")
            return
        if account < 0 or account >= 0x80000000:
            self.set_error("The account index is too large.")
            return
        derived = _public_for(self.session, self.selected_fp, role, account)
        origin = format_path(list(derived.path))[2:]
        text = f"{kind}([{self.selected_fp.hex()}/{origin}]{derived.xpub.to_string()}/<0;1>/*)"
        try:
            added = self.session.add_text(text)
        except SessionError as exc:
            self.set_error(str(exc))
            return
        self.set_notice(added["message"])
        self._show_wallet(len(self.session.wallets) - 1)

    def _show_wallet(self, index: int):
        """Open a wallet with Bitcoin Wallets as the only screen behind it."""
        self.wallet_index = index
        self.scroll["wallet"] = 0
        self.back = ["wallets"]
        self.screen = "wallet"
        self.menu = False
        self.add_menu = False
        self.open_dropdown = None
        self._remember_wallet_accounts()

    def _remember_wallet_accounts(self):
        """The account a singlesig wallet had when it was opened. Leaving puts it back."""
        if self.wallet_index >= len(self.session.wallets):
            self._wallet_account_visit = None
            return
        wallet = self.session.wallets[self.wallet_index]
        if wallet.multisig:
            self._wallet_account_visit = None
            return
        self._wallet_account_visit = (id(wallet), dict(wallet.accounts))

    def _restore_wallet_accounts(self):
        visit = self._wallet_account_visit
        self._wallet_account_visit = None
        if visit is None or self.wallet_index >= len(self.session.wallets):
            return
        wallet = self.session.wallets[self.wallet_index]
        marker, saved = visit
        if marker != id(wallet) or wallet.multisig:
            return
        for fingerprint, account in saved.items():
            if fingerprint in wallet.accounts:
                wallet.accounts[fingerprint] = account

    def _make_xpub_wallet(self):
        record, key = self._stored_key()
        if record is None or key is None or key.xpub is None:
            self.set_error("This key is no longer loaded.")
            return
        if key.role not in (SINGLESIG_NATIVE, SINGLESIG_TAPROOT):
            return
        existing = self._seed_wallet_index(key.role)
        if existing is not None:
            self._show_wallet(existing)
            return
        kind = "tr" if key.role == SINGLESIG_TAPROOT else "wpkh"
        origin = format_path(list(key.path))[2:]
        text = f"{kind}([{record.fingerprint.hex()}/{origin}]{key.xpub.to_string()}/<0;1>/*)"
        try:
            added = self.session.add_text(text)
        except SessionError as exc:
            self.set_error(str(exc))
            return
        self.set_notice(added["message"])
        wallet = added.get("wallet")
        if wallet is not None and wallet in self.session.wallets:
            index = self.session.wallets.index(wallet)
        else:
            index = len(self.session.wallets) - 1
        self._show_wallet(index)

    def _delete_selected_wallet(self):
        try:
            self.session.delete_wallet(self.wallet_index)
        except SessionError as exc:
            self.set_error(str(exc))
            return
        if self.wallet_index >= len(self.session.wallets):
            self.wallet_index = max(0, len(self.session.wallets) - 1)
        _forget_qr_codes()
        self.back = []
        self.open_dropdown = None
        self.screen = "wallets"
        self.set_notice("The wallet was deleted.")

    def _delete_selected_key(self):
        if self.selected_fp is None:
            return
        came_from_wallet = bool(self.back) and self.back[-1] == "wallet"
        wallet = None
        if came_from_wallet and self.wallet_index < len(self.session.wallets):
            wallet = self.session.wallets[self.wallet_index]
        try:
            self.set_notice(self.session.delete_key(self.selected_fp, self.selected_key_index))
        except SessionError as exc:
            self.set_error(str(exc))
            return
        _forget_qr_codes()
        self.selected_fp = None
        if wallet is not None and wallet in self.session.wallets:
            self.wallet_index = self.session.wallets.index(wallet)
            self.back_one()
            return
        if came_from_wallet:
            self.back = []
        self.screen = "keys"

    def _current_export(self) -> str:
        record, key = self._stored_key()
        if self.screen == "wallet" and self.session.wallets:
            return self.session.descriptor_text(self.wallet_index).split("#")[0]
        if key is not None and key.has_seed:
            return " ".join(key.mnemonic)
        if key is not None and key.xpub:
            return key.xpub.to_string()
        return "BigSigner"

    def _show_qr(self):
        if self.screen != "wallet":
            record, key = self._stored_key()
            if key is not None and key.has_seed:
                self._open_seed_show()
                return
            if key is not None and key.xpub is not None:
                self.qr_source = "stored"
                self._open_key_qr()
                return
        self._open_qr(self._current_export())

    def _open_descriptor_qr(self):
        if self.wallet_index >= len(self.session.wallets):
            self.set_error("This wallet is no longer loaded.")
            return
        self.qr_text = self.session.descriptor_text(self.wallet_index)
        self.qr_kind = "descriptor"
        self.descriptor_format = 0
        self.descriptor_ur_part = 0
        self._descriptor_qr_at = None
        self.qr_scroll = 0
        self.qr_zoom = None
        self.qr_hint_until = time.monotonic() + QR_HINT_HOLD
        self.go("qr")

    def _open_key_qr(self):
        self.qr_kind = "key"
        self.key_qr_index = 0
        self.qr_scroll = 0
        self.qr_zoom = None
        self.qr_hint_until = time.monotonic() + QR_HINT_HOLD
        self.go("qr")

    def _key_qr_formats(self) -> list[tuple[str, str]]:
        record = self.session.fingerprints.get(self.selected_fp)
        if self.qr_source == "derive":
            key = self._derived_key()
            if record is None or key is None or key.xpub is None:
                return []
        else:
            record, key = self._stored_key()
            if record is None or key is None or key.xpub is None:
                return []
        canonical = key.xpub.to_string()
        origin = format_path(list(key.path))[2:]
        expression = f"[{record.fingerprint.hex()}/{origin}]{canonical}"
        formats = [("Key Expression", expression), (f"{label_of(canonical)} only", canonical)]
        alternate = display_form(canonical, self.session.network, key.role)
        if alternate:
            formats.append((label_of(alternate), alternate))
        return formats

    def _step_qr_format(self, delta: int):
        if self.qr_kind == "descriptor":
            self.descriptor_format = (self.descriptor_format + delta) % len(DESCRIPTOR_FORMATS)
            self.descriptor_ur_part = 0
            self._descriptor_qr_at = None
            self.qr_scroll = 0
            self.qr_zoom = None
            return
        self._step_key_qr(delta)

    def _descriptor_ur_animates(self) -> bool:
        return (
            self.screen == "qr"
            and self.qr_kind == "descriptor"
            and self.qr_zoom is None
            and DESCRIPTOR_FORMATS[self.descriptor_format] == "ur"
            and len(self._descriptor_ur_parts_cache) > 1
        )

    def _descriptor_qr_paused(self) -> bool:
        """The sequence holds still while the scroll hint is up or the page is moving."""
        if self.qr_hint_until is not None and time.monotonic() < self.qr_hint_until:
            return True
        return self._scroll_at is not None and time.monotonic() - self._scroll_at < SCROLL_QUIET

    def _advance_descriptor_qr(self):
        parts = self._descriptor_ur_parts_cache
        if not self._descriptor_ur_animates() or len(parts) < 2:
            return
        now = time.monotonic()
        if self._descriptor_qr_paused():
            self._descriptor_qr_at = now
            return
        if self._descriptor_qr_at is None:
            self._descriptor_qr_at = now
            return
        if now - self._descriptor_qr_at >= 0.5:
            self.descriptor_ur_part = (self.descriptor_ur_part + 1) % len(parts)
            self._descriptor_qr_at = now

    def _descriptor_qr_picture(self, payload: str, size: int, light) -> Image.Image:
        key = (payload, size)
        image = self._descriptor_qr_images.get(key)
        if image is None:
            image = _qr_image(payload, size, light)
            self._descriptor_qr_images[key] = image
        return image

    def _descriptor_ur_parts(self) -> list[str]:
        if self.wallet_index >= len(self.session.wallets):
            return []
        text = self.session.descriptor_text(self.wallet_index)
        key = (self.wallet_index, text)
        if self._descriptor_ur_key != key:
            self._descriptor_ur_parts_cache = [
                part.upper() for part in descriptor_ur_parts(self.session, self.wallet_index)
            ]
            self._descriptor_ur_key = key
            self.descriptor_ur_part = 0
            self._descriptor_qr_images = {}
            self._descriptor_qr_at = None
        return self._descriptor_ur_parts_cache

    def _descriptor_qr_payload(self) -> str:
        text = self.session.descriptor_text(self.wallet_index)
        self.qr_text = text
        if DESCRIPTOR_FORMATS[self.descriptor_format] == "plain":
            return text
        parts = self._descriptor_ur_parts()
        if not parts:
            return ""
        return parts[self.descriptor_ur_part % len(parts)]

    def _step_key_qr(self, delta: int):
        count = len(self._key_qr_formats())
        if count == 0:
            return
        self.key_qr_index = (self.key_qr_index + delta) % count
        self.qr_zoom = None
        self.qr_scroll = 0

    def qr_strip_due(self) -> bool:
        return self._qr_strip_due

    def qr_hint_holding(self) -> bool:
        layout = self._qr_scroll_layout()
        return layout is not None and self._qr_hint_active(layout)

    def preview_qr_frame(self) -> Image.Image | None:
        """The chevrons, or a loading line, while the scroll picture is not ready."""
        layout = self._qr_scroll_layout()
        if layout is None or self._qr_strip_matches(layout):
            self._qr_strip_due = False
            return None
        self._qr_strip_due = True
        self.dirty = None
        self.keyboard_top = None
        self._still_boxes = []
        self._expire_notice()
        frame = Frame()
        body = "hint" if self._qr_hint_active(layout) else "loading"
        self._paint_qr_page(frame, layout, body)
        if self.notice:
            self._toast(frame)
        self.hits = frame.hits
        self.texts = list(frame.marks)
        return frame.image

    def build_qr_strip(self):
        """Draw the QR and its text once. Later scrolls crop this picture."""
        layout = self._qr_scroll_layout()
        self._qr_strip_due = False
        if layout is None or self._qr_strip_matches(layout):
            return
        face = font(TITLE_SIZE, mono=True)
        visible = layout.payload if layout.shown is None else layout.shown
        scratch = ImageDraw.Draw(Image.new("RGB", (1, 1)))
        if layout.shown is None:
            lines = wrap(scratch, visible, face, WIDTH - 2 * MARGIN)
        else:
            lines = _wrap_indented(scratch, visible, face, WIDTH - 2 * MARGIN)
        note_face = font(TITLE_SIZE)
        note_lines = wrap(scratch, layout.note, note_face, WIDTH - 2 * MARGIN) if layout.note else []
        unavailable_lines = (
            wrap(scratch, PLAIN_QR_UNAVAILABLE, note_face, WIDTH - 2 * MARGIN) if layout.unavailable else []
        )
        note_gap = 16 if note_lines else 0
        qr_block = 0 if layout.unavailable else layout.qr_size + layout.text_gap
        unavailable_gap = layout.text_gap if unavailable_lines else 0
        content_h = (
            qr_block
            + layout.line_h * len(unavailable_lines)
            + unavailable_gap
            + layout.line_h * len(lines)
            + note_gap
            + layout.line_h * len(note_lines)
            + layout.tail
        )
        height = max(content_h, layout.view_h)
        strip = Image.new("RGB", (WIDTH, height), layout.light)
        text_y = 0
        if not layout.unavailable:
            if layout.part_count > 1:
                code = self._descriptor_qr_picture(layout.payload, layout.qr_size, layout.light)
            else:
                code = _qr_image(layout.payload, layout.qr_size, layout.light)
            strip.paste(code, ((WIDTH - layout.qr_size) // 2, 0))
            text_y = layout.qr_size + layout.text_gap
        draw = ImageDraw.Draw(strip)
        self.qr_line_marks = []
        self.qr_strip_size = 0 if layout.unavailable else layout.qr_size
        for line in unavailable_lines:
            self.qr_line_marks.append({"text": line, "y": text_y, "h": layout.line_h})
            draw.text((MARGIN, text_y), line, font=note_face, fill=MUTED)
            text_y += layout.line_h
        text_y += unavailable_gap
        for line in lines:
            self.qr_line_marks.append({"text": line, "y": text_y, "h": layout.line_h})
            draw.text((MARGIN, text_y), line, font=face, fill=INK)
            text_y += layout.line_h
        if note_lines:
            text_y += note_gap
            for line in note_lines:
                draw.text((MARGIN, text_y), line, font=note_face, fill=MUTED)
                text_y += layout.line_h
        self._qr_strip = strip
        self._qr_strip_key = self._qr_strip_identity(layout)
        self._qr_strip_part = layout.payload
        self.qr_scroll_max = max(0, content_h - layout.view_h)
        self.qr_scroll = max(0, min(self.qr_scroll, self.qr_scroll_max))

    def _draw_key_qr(self, frame: Frame):
        formats = self._key_qr_formats()
        if not formats:
            light = _qr_light(QR_BRIGHTNESS_DEFAULT)
            frame.draw.rectangle((0, 0, WIDTH, HEIGHT), fill=light)
            frame.header("QR", "back")
            frame.text("This key is no longer loaded.", MARGIN, 140)
            return
        self._draw_scrolled_qr(frame)

    def _draw_descriptor_qr(self, frame: Frame):
        if self.wallet_index >= len(self.session.wallets):
            frame.header("Descriptor", "back")
            frame.text("This wallet is no longer loaded.", MARGIN, 140)
            return
        self._draw_scrolled_qr(frame)

    def _draw_scrolled_qr(self, frame: Frame):
        layout = self._qr_scroll_layout()
        if layout is None:
            return
        if self._qr_hint_active(layout):
            self._paint_qr_page(frame, layout, "hint")
            return
        if not self._qr_strip_matches(layout):
            self.build_qr_strip()
        self._paint_qr_page(frame, layout, "strip")

    def _qr_scroll_layout(self):
        if self.screen != "qr" or self.qr_zoom is not None or self.qr_kind not in ("key", "descriptor"):
            return None
        if self.qr_kind == "key":
            formats = self._key_qr_formats()
            if not formats:
                return None
            format_name, payload = formats[self.key_qr_index % len(formats)]
            shown = None
            note = None
            title = "QR & content"
            show_zoom = True
            unavailable = False
            part_count = 1
        else:
            if self.wallet_index >= len(self.session.wallets):
                return None
            payload = self._descriptor_qr_payload()
            shown = _pretty_descriptor(self.qr_text)
            wallet = self.session.wallets[self.wallet_index]
            note = MULTISIG_DESCRIPTOR_NOTE if wallet.multisig else None
            format_name = DESCRIPTOR_FORMAT_NAMES[self.descriptor_format]
            title = "Descriptor"
            show_zoom = False
            unavailable = (
                DESCRIPTOR_FORMATS[self.descriptor_format] == "plain" and len(payload) > PLAIN_QR_MAX
            )
            part_count = 1
            if DESCRIPTOR_FORMATS[self.descriptor_format] == "ur":
                part_count = max(1, len(self._descriptor_ur_parts()))
        if show_zoom:
            zoom_y = HEIGHT - 88 - 12 - 64 if format_name else HEIGHT - 100
            bright_y = zoom_y - 12 - 52
        else:
            zoom_y = 0
            bright_y = HEIGHT - 88 - 12 - 52
        view_top = HEADER + 8
        view_bottom = bright_y - 4
        view_h = view_bottom - view_top
        line_h = TITLE_SIZE + 8
        text_gap = 4
        # The first text line is fully visible, and part of the next line is cut off.
        second_peek = 16
        qr_size = min(WIDTH - 2 * MARGIN, view_h - text_gap - line_h - second_peek)
        # A blank line after the key text, so scrolling to the end leaves empty space.
        tail = line_h if format_name else 0
        return SimpleNamespace(
            title=title,
            payload=payload,
            shown=shown,
            note=note,
            format_name=format_name,
            show_zoom=show_zoom,
            light=_qr_light(QR_BRIGHTNESS_DEFAULT),
            view_top=view_top,
            view_bottom=view_bottom,
            view_h=view_h,
            qr_size=qr_size,
            zoom_y=zoom_y,
            bright_y=bright_y,
            line_h=line_h,
            text_gap=text_gap,
            tail=tail,
            unavailable=unavailable,
            part_count=part_count,
        )

    def _qr_strip_identity(self, layout):
        # The animated parts share one text picture. Only the code at the top changes.
        payload = None if layout.part_count > 1 else layout.payload
        return (
            payload,
            layout.shown,
            layout.note,
            layout.light,
            layout.qr_size,
            layout.tail,
            layout.unavailable,
            layout.part_count,
        )

    def _qr_strip_matches(self, layout) -> bool:
        return self._qr_strip is not None and self._qr_strip_key == self._qr_strip_identity(layout)

    def _qr_hint_active(self, layout) -> bool:
        if self.qr_hint_until is None or time.monotonic() >= self.qr_hint_until:
            return False
        # The chevrons stay up while the picture is built. A page that does not
        # scroll drops them once that picture exists.
        if not self._qr_strip_matches(layout):
            return True
        return self.qr_scroll_max > 0

    def _paint_qr_page(self, frame: Frame, layout, body: str):
        frame.draw.rectangle((0, 0, WIDTH, HEIGHT), fill=layout.light)
        frame.header(layout.title, "back")
        hint = body == "hint"
        if hint:
            self._draw_scroll_hint(frame, layout.view_top, layout.view_bottom)
        elif body == "loading":
            frame.text("Preparing the QR code.", MARGIN, layout.view_top + 48, size=TITLE_SIZE)
        elif self._qr_strip is not None:
            self._show_cached_descriptor_qr(layout)
            top = self.qr_scroll
            window = self._qr_strip.crop((0, top, WIDTH, top + layout.view_h))
            frame.image.paste(window, (0, layout.view_top))
        self.qr_scroll_box = (
            None
            if hint or body == "loading" or self.qr_scroll_max <= 0
            else (0, layout.view_top, WIDTH, layout.view_bottom)
        )
        self._brightness_control(frame, layout.bright_y)
        if layout.show_zoom:
            frame.button(layout.zoom_y, "Zoom In", "zoom-in")
        if layout.format_name:
            self._format_switcher(frame, layout.format_name, "qr-form-prev", "qr-form-next")

    def _show_cached_descriptor_qr(self, layout):
        if layout.part_count <= 1 or layout.unavailable or self._qr_strip is None:
            return
        if self._qr_strip_part == layout.payload:
            return
        image = self._descriptor_qr_picture(layout.payload, layout.qr_size, layout.light)
        self._qr_strip.paste(image, ((WIDTH - layout.qr_size) // 2, 0))
        self._qr_strip_part = layout.payload

    def _draw_scroll_hint(self, frame: Frame, top: int, bottom: int):
        face = font(36)
        lines = wrap(frame.draw, "Scroll to see more content", face, WIDTH - 2 * MARGIN)
        line_h = 46
        icon = 72
        gap = 20
        block = icon + gap + line_h * len(lines) + gap + icon
        y = top + max(0, (bottom - top - block) // 2)
        frame.glyph(Icons.CHEVRON_UP, WIDTH / 2, y + icon / 2, icon, INK)
        y += icon + gap
        for line in lines:
            width = frame.draw.textlength(line, font=face)
            frame.draw.text(((WIDTH - width) / 2, y), line, font=face, fill=INK)
            y += line_h
        frame.glyph(Icons.CHEVRON_DOWN, WIDTH / 2, y + gap + icon / 2, icon, INK)

    def _qr_payload(self):
        if self.screen == "seed-show":
            return self._seed_qr_payload()
        if self.qr_kind == "key":
            formats = self._key_qr_formats()
            if formats:
                return formats[self.key_qr_index % len(formats)][1]
        if self.qr_kind == "descriptor" and self.wallet_index < len(self.session.wallets):
            return self._descriptor_qr_payload()
        return self.qr_text

    def _open_qr(self, text: str | bytes):
        self.qr_text = text
        self.qr_kind = "plain"
        self.qr_zoom = None
        self.go("qr")

    def _move_zoom(self, direction: str):
        if direction == "in":
            self.qr_zoom = (0, 0)
            return
        x, y = self.qr_zoom or (0, 0)
        limit = max(0, len(_qr_modules(self._qr_payload())) - QR_ZOOM_COUNT)
        if direction == "left":
            x = max(0, x - 1)
        elif direction == "right":
            x = min(limit, x + 1)
        elif direction == "up":
            y = max(0, y - 1)
        elif direction == "down":
            y = min(limit, y + 1)
        self.qr_zoom = (x, y)

    def _shown_to_a_camera(self) -> bool:
        """True when this picture is meant to be read by another device's camera."""
        if self.screen == "message-signed":
            return bool(self.message_signature)
        if self.screen == "seed-show":
            return SEED_FORMATS[self.seed_format] != "words"
        if self.screen in ("address", "psbt-qr", "psbt-input-qr", "gpg-key-qr", "fs-sha256"):
            return True
        return self.screen == "qr" and self.qr_kind in ("key", "descriptor", "file")

    def _message_wallet(self):
        if self.wallet_index >= len(self.session.wallets):
            return None
        wallet = self.session.wallets[self.wallet_index]
        if wallet.role != SINGLESIG_NATIVE or wallet.multisig:
            return None
        return wallet

    def _can_sign_transaction(self, wallet) -> bool:
        return any(self.session._seed_for(fingerprint) is not None for fingerprint in wallet.fingerprints)

    def _open_sign_transaction(self):
        if self.wallet_index >= len(self.session.wallets):
            self.set_error("This wallet is no longer loaded.")
            return
        wallet = self.session.wallets[self.wallet_index]
        if not self._can_sign_transaction(wallet):
            return
        self.psbt_parts.reset()
        self.qr_sequence.reset()
        self.go("load-psbt")

    def _load_psbt(self, frame: Frame):
        frame.header("Load Transaction", "back")
        y = frame.button(HEADER + 24, "Scan QR Code", "psbt-scan", icon=Icons.CAMERA, awesome=True)
        frame.button(y, "Load from File", "psbt-sd", icon=Icons.FILE, awesome=True)

    def _open_psbt_scan(self):
        self.scan_kind = "psbt"
        self.qr_sequence.reset()
        self.psbt_parts.reset()
        self.go("scan")

    def _return_to_load_psbt(self):
        self.back = [screen for screen in self.back if screen not in ("scan", "sd", "storage")]
        if self.back and self.back[-1] == "load-psbt":
            self.back.pop()
        self.screen = "load-psbt"
        self.menu = False
        self.add_menu = False

    def _accept_psbt_qr(self, text: str | bytes):
        try:
            payload = self._take_psbt_qr(text)
        except SessionError as exc:
            self.qr_sequence.reset()
            self.psbt_parts.reset()
            self.set_error(str(exc))
            self._return_to_load_psbt()
            return
        if payload is None:
            return
        self.qr_sequence.reset()
        self.psbt_parts.reset()
        self._accept_psbt_text(payload, "QR code")

    def _take_psbt_qr(self, text: str | bytes) -> str | bytes | None:
        if isinstance(text, bytes) and is_binary_psbt(text):
            return text
        match = None
        compact = " ".join(str(text).split())
        if compact.lower().startswith("p") and "of" in compact.lower():
            parts = compact.split(" ", 1)
            if len(parts) == 2 and parts[0].lower().startswith("p") and "of" in parts[0].lower():
                match = parts
        if match is not None:
            prefix, chunk = match
            number, count = prefix[1:].lower().split("of", 1)
            if number.isdigit() and count.isdigit():
                joined = self.psbt_parts.add(int(number), int(count), chunk)
                self.qr_sequence.received = self.psbt_parts.received
                self.qr_sequence.expected = self.psbt_parts.count
                return joined
        if text.strip().lower().startswith("ur:") or text.strip().upper().startswith("B$"):
            payload = self.qr_sequence.take(text, self.session.network, "QR code", "psbt")
            return payload
        return text

    def _accept_psbt_text(self, text: str | bytes, source: str, *, output_info=None, accounts=None):
        wallet = self.session.wallets[self.wallet_index]
        self.psbt_accounts = dict(wallet.accounts if accounts is None else accounts)
        self.psbt_output_info = dict(output_info or {})
        self._begin_psbt_progress("Reading transaction\u2026")
        if self.defer_psbt_progress:
            # Browser: show progress, then each delay-0 frame advances the check.
            self._psbt_load_text = text
            self._psbt_load_source = source
            self._psbt_check_gen = None
            self._psbt_progress_shown = False
            return
        self._finish_psbt_text(text, source)

    def _psbt_progress_pending(self) -> bool:
        return self._psbt_load_text is not None or self._psbt_check_gen is not None

    def _advance_psbt_check(self):
        """After progress is on screen, keep checking until the review is ready."""
        if not self.defer_psbt_progress or not self._psbt_progress_shown:
            return
        if self.screen != "psbt-progress":
            self._clear_psbt_progress_work()
            return
        if self._psbt_check_gen is None:
            if self._psbt_load_text is None:
                return
            text = self._psbt_load_text
            try:
                psbt_bytes(text)
                payload = psbt_text(text)
            except SessionError as exc:
                self._fail_psbt_text(exc, text, self._psbt_load_source)
                return
            self._psbt_check_gen = iter_check_loaded_psbt(
                self.session, self.wallet_index, payload,
                output_info=self.psbt_output_info, accounts=self.psbt_accounts,
            )
        try:
            while True:
                message, done, total = next(self._psbt_check_gen)
                self.psbt_progress_check_total = total
                painted = self._set_psbt_progress(message, done, total + 1)
                if painted:
                    return
        except StopIteration as stop:
            self._psbt_check_gen = None
            self._psbt_load_text = None
            self._open_checked_psbt(stop.value)
        except SessionError as exc:
            text = self._psbt_load_text
            source = self._psbt_load_source
            self._clear_psbt_progress_work()
            self._fail_psbt_text(exc, text, source)
        except ReviewError as exc:
            self._clear_psbt_progress_work()
            self._fail_psbt_review(exc)

    def _finish_psbt_text(self, text: str | bytes, source: str):
        """Panel and tests: run the whole check inside this call."""
        try:
            psbt_bytes(text)
            checked = check_loaded_psbt(
                self.session,
                self.wallet_index,
                psbt_text(text),
                progress=self._on_psbt_check_progress,
                output_info=self.psbt_output_info,
                accounts=self.psbt_accounts,
            )
        except SessionError as exc:
            self._fail_psbt_text(exc, text, source)
            return
        except ReviewError as exc:
            self._fail_psbt_review(exc)
            return
        self._open_checked_psbt(checked)

    def _fail_psbt_text(self, exc: SessionError, text, source: str):
        message = str(exc)
        if message == UNREADABLE and isinstance(text, str):
            message = explain_not_psbt(text, source, self.session.network)
            if message.startswith("This is a transaction"):
                message = UNREADABLE
        self.set_error(message if message != TOO_LARGE else TOO_LARGE)
        self._leave_psbt_progress()
        self._return_to_load_psbt()

    def _fail_psbt_review(self, exc: ReviewError):
        message = str(exc)
        if message == UNREADABLE:
            self.set_error(message)
            self._leave_psbt_progress()
            self._return_to_load_psbt()
            return
        self._leave_psbt_progress()
        self._show_psbt_error(message)

    def _open_checked_psbt(self, checked):
        check_total = max(1, self.psbt_progress_check_total)
        self._set_psbt_progress("Preparing review\u2026", check_total, check_total + 1, force=True)
        self.psbt_loaded = checked.serialize()
        self.psbt_checked = checked
        self.psbt_view = describe_psbt(
            self.session, self.wallet_index, checked,
            output_info=self.psbt_output_info, accounts=self.psbt_accounts,
            high_fee_sats=self.high_fee_sats,
        )
        self._psbt_heights = {}
        self._psbt_sheet = None
        self.psbt_outputs_open = True
        self.psbt_inputs_open = self.psbt_view["inputs_open"]
        self.psbt_change_open = bool(self.psbt_view["change_open"])
        self.psbt_more_open = False
        self.psbt_txid_open = False
        self.psbt_continue = False
        self.psbt_found = {}
        self.psbt_search = None
        self.psbt_search_hit = None
        self.signed_psbt = None
        self.scroll["psbt-yaml"] = 0
        self._set_psbt_progress("Preparing review\u2026", check_total + 1, check_total + 1, force=True)
        self._leave_psbt_progress()
        self._return_to_load_psbt()
        self.go("psbt-yaml")

    def _clear_psbt_progress_work(self):
        self._psbt_load_text = None
        self._psbt_load_source = ""
        self._psbt_check_gen = None
        self._psbt_progress_shown = False

    def _leave_psbt_progress(self):
        """A touch that began on the progress screen must not click the next one."""
        self._clear_psbt_progress_work()
        self._press = None
        self._discard_queued_touch = True

    def _begin_psbt_progress(self, message: str):
        """Replace the load screen with progress. Clicks do nothing until it leaves."""
        self.menu = False
        self.add_menu = False
        self.confirm = None
        self.open_dropdown = None
        self.notice = ""
        self.notice_until = None
        self.notice_error = False
        self.psbt_progress_check_total = 0
        self.screen = "psbt-progress"
        self._set_psbt_progress(message, 0, 1, force=True)

    def _on_psbt_check_progress(self, message: str, done: int, total: int):
        self.psbt_progress_check_total = total
        self._set_psbt_progress(message, done, total + 1)

    def _set_psbt_progress(self, message: str, done: int, total: int, force: bool = False) -> bool:
        """Update the bar. True when this call should end the current frame."""
        self.psbt_progress_text = message
        self.psbt_progress_done = max(0, int(done))
        self.psbt_progress_total = max(1, int(total))
        self.screen = "psbt-progress"
        now = time.monotonic()
        if (
            not force
            and now - self._psbt_progress_painted_at < PSBT_PROGRESS_PAINT_S
            and done < total
        ):
            return False
        self._psbt_progress_painted_at = now
        if self.flush_display is not None:
            self.flush_display()
            return False
        # Browser: return so render can paint, then notice_delay 0 asks again.
        return self.defer_psbt_progress

    def _psbt_progress_screen(self, frame: Frame):
        """Status and a bar only. No title, and no controls to tap.

        The status is centered vertically. The bar stays a fixed distance from
        the bottom so wrapping text does not move it.
        """
        message = t(self.psbt_progress_text or "Loading transaction\u2026")
        face = font(BODY_SIZE)
        lines = wrap(frame.draw, message, face, WIDTH - 2 * MARGIN) or [""]
        rtl = hebrew_layout(message)
        bar_h = 28
        bar_bottom = HEIGHT - 110
        bar_top = bar_bottom - bar_h
        text_h = len(lines) * (BODY_SIZE + 8)
        y = max(MARGIN, (HEIGHT - text_h) // 2)
        for line in lines:
            shown = display(line, base="R") if rtl else line
            width = frame.draw.textlength(shown, font=face)
            x = (WIDTH - width) / 2
            frame.draw.text((x, y), shown, font=face, fill=INK)
            frame.mark(line, frame.draw.textbbox((x, y), shown, font=face))
            y += BODY_SIZE + 8
        left = MARGIN
        right = WIDTH - MARGIN
        frame.draw.rounded_rectangle((left, bar_top, right, bar_bottom), radius=10, outline=LINE, width=2, fill=WHITE)
        span = right - left - 8
        filled = 0 if self.psbt_progress_total <= 0 else int(span * min(1.0, self.psbt_progress_done / self.psbt_progress_total))
        if filled > 0:
            frame.draw.rounded_rectangle(
                (left + 4, bar_top + 4, left + 4 + filled, bar_bottom - 4),
                radius=6,
                fill=BLUE,
            )

    def _show_psbt_error(self, message: str):
        """A failed PSBT check replaces the popup, so the refusal is the whole screen."""
        self.psbt_error = message
        self.notice = ""
        self.notice_until = None
        self.notice_error = False
        self.confirm = None
        self.menu = False
        self.add_menu = False
        self.open_dropdown = None
        self.scroll["psbt-error"] = 0
        self._return_to_load_psbt()
        self.go("psbt-error")

    def _close_psbt_error(self):
        self.psbt_error = ""
        self.back_one()

    def _psbt_error(self, frame: Frame):
        frame.header("Error loading PSBT")
        message = t(self.psbt_error or "This PSBT could not be loaded.")
        button_top = HEIGHT - 110
        text_top = HEADER + 28
        lines = wrap(frame.draw, message, font(BODY_SIZE), WIDTH - 2 * MARGIN)
        content_end = text_top + len(lines) * (BODY_SIZE + 8)
        limit = button_top - 16
        offset = self._scroll_offset("psbt-error", content_end, clearance=HEIGHT - limit)
        frame.clip_bottom = limit
        y = text_top - offset
        for line in lines:
            y = frame.text(line, MARGIN, y, size=BODY_SIZE, fill=RED)
        frame.button(button_top, "OK", "psbt-error-ok")

    def _psbt_yaml(self, frame: Frame):
        paint_signing(self, frame)

    def _psbt_opreturn(self, frame: Frame):
        paint_opreturn(self, frame)

    def _psbt_share(self, frame: Frame):
        paint_share(self, frame)

    def _psbt_export_format(self, frame: Frame):
        paint_export_format(self, frame)

    def _psbt_qr(self, frame: Frame):
        paint_qr(self, frame)

    def _psbt_input_qr(self, frame: Frame):
        paint_input_qr(self, frame)

    def _open_input_qr(self, index: int):
        self.input_qr_index = index
        self.input_qr_format = 0
        self.input_explorer = 0
        self._input_qr_images = {}
        self.go("psbt-input-qr")

    def _step_input_qr(self, delta: int):
        self.input_qr_format = (self.input_qr_format + delta) % 3

    def _step_input_explorer(self, delta: int):
        from ..psbt_view import EXPLORER_NETWORKS

        self.input_explorer = (self.input_explorer + delta) % len(EXPLORER_NETWORKS)

    def _toggle_psbt_outputs(self):
        self.psbt_outputs_open = not self.psbt_outputs_open

    def _toggle_psbt_inputs(self):
        self.psbt_inputs_open = not self.psbt_inputs_open

    def _toggle_psbt_change(self):
        self.psbt_change_open = not self.psbt_change_open

    def _toggle_psbt_more(self):
        self.psbt_more_open = not self.psbt_more_open

    def _toggle_psbt_txid(self):
        self.psbt_txid_open = not self.psbt_txid_open

    def _begin_psbt_search(self, text: str):
        index = int(text.partition("-")[0])
        card = next((item for item in (self.psbt_view or {}).get("outputs", []) if item["index"] == index), None)
        if card is None or not card.get("address"):
            return
        self._stop_psbt_search()
        self.psbt_search_output = index
        self.psbt_search_hit = None
        wallet = self.session.wallets[self.wallet_index]
        self.psbt_search_last_checked = None
        accounts = self.psbt_accounts if self.psbt_accounts is not None else wallet.accounts
        self.psbt_search_first = max(0, min(accounts.values()) - 2)
        self.psbt_search_last = min(MAX_INDEX, self.psbt_search_first + 5)
        self.psbt_search_start = 0
        self.go("address-search")

    def _set_search_index(self, field: str, value: int) -> bool:
        if self.psbt_search_active():
            return False
        if not 0 <= value <= MAX_INDEX:
            self.set_error(f"The index must be between 0 and {MAX_INDEX}.")
            return False
        if field == "last" and value < self.psbt_search_first:
            self.set_error("The account range end must be at least its start.")
            return False
        if field in ("first", "last") and value != getattr(self, "psbt_search_" + field):
            self.psbt_search_last_checked = None
        setattr(self, "psbt_search_" + field, value)
        if field == "first":
            self.psbt_search_last = max(self.psbt_search_last, value)
        return True

    def _edit_search_index(self, field: str):
        wallet = self.session.wallets[self.wallet_index]
        self.account_fp = wallet.fingerprints[0]
        self.account_for = "search-" + field
        self.account_text = str(getattr(self, "psbt_search_" + field))
        self.go("account")

    def psbt_search_active(self) -> bool:
        return self.psbt_search is not None

    def _start_psbt_search(self):
        if self.screen != "address-search" or self.psbt_search_active():
            return
        self.psbt_search_last_checked = None
        card = next((item for item in (self.psbt_view or {}).get("outputs", [])
                     if item["index"] == self.psbt_search_output), None)
        if card is None:
            return
        try:
            self.psbt_search = AddressSearch(
                self.session, card["address"], self.psbt_search_first,
                self.psbt_search_last, self.psbt_search_start,
            )
        except SessionError as exc:
            self.set_error(str(exc))

    def _stop_psbt_search(self):
        if self.psbt_search is not None:
            self.psbt_search_last_checked = self.psbt_search.last_index
            self.psbt_search.close()
            self.psbt_search = None

    def _psbt_address_search(self, frame: Frame):
        frame.header("Address Search", "back")
        y = frame.text("Search loaded wallets by account index:", MARGIN, HEADER + 16)
        active = self.psbt_search_active()
        for field, caption in (("first", "From Account Index"), ("last", "To Account Index"),
                               ("start", "Starting Address Index")):
            y = self._account_selector(
                frame, y, getattr(self, "psbt_search_" + field), True, 0, caption,
                down=f"search-field-{field}-dec", up=f"search-field-{field}-inc",
                edit=f"search-field-{field}-edit", enabled=not active,
                minimum=self.psbt_search_first if field == "last" else 0,
            )
        label = "Stop Search" if active else "Start Search"
        button_y = HEIGHT - 16 - frame.button_height(label)
        progress_label = None
        progress_index = self.psbt_search_last_checked
        if active:
            search = self.psbt_search
            if search.phase == "preparing":
                frame.text("Preparing address search…", MARGIN, y)
            else:
                progress_label = "Searching Address Index:"
                progress_index = search.address_index
            self._psbt_search_painted = (search.phase, search.address_index)
            self._psbt_search_painted_at = time.monotonic()
        elif progress_index is not None:
            progress_label = "Last Searched Address Index:"
        if progress_label:
            size = TITLE_SIZE
            while frame.draw.textlength(progress_label, font=font(size)) > WIDTH - 2 * MARGIN:
                size -= 1
            width = frame.draw.textlength(progress_label, font=font(size))
            y = frame.text(progress_label, (WIDTH - width) / 2, y, size=size, width=WIDTH - 2 * MARGIN)
            self._centered_mono(frame, str(progress_index), y, BODY_SIZE, INK)
        frame.button(button_y, label, "psbt-search-stop" if active else "psbt-search-start",
                     color=RED if active else BLUE)

    def _advance_psbt_search(self) -> bool:
        """One creator per call; the display host polls input before the next call."""
        search = self.psbt_search
        if search is None:
            return False
        if self.screen != "address-search":
            self._stop_psbt_search()
            return True
        try:
            search.step()
        except Exception as exc:
            self._stop_psbt_search()
            self.set_error(f"Address search failed: {exc}")
            self._arm_search_touch_quiet()
            return True
        if search.done:
            found = search.result
            self._stop_psbt_search()
            if found:
                wallet = self.session.wallets[found["wallet_index"]]
                accounts = dict(zip(wallet.fingerprints, found["account_indexes"]))
                found.update(
                    index=self.psbt_search_output, name=self.session.wallet_short_name_of(wallet),
                    account_line=account_line(wallet.fingerprints, accounts),
                    place=place_line(found["branch"], found["address_index"]),
                )
                found["output_info"] = self._found_output_info(found)
                self.psbt_search_hit = found
                self.confirm = "psbt-found"
            else:
                self.set_error("Address not found before the maximum address index.")
            self._arm_search_touch_quiet()
            return True
        progress = (search.phase, search.address_index)
        # Poll each creator, but avoid re-rendering/encoding unchanged frames.
        return progress != self._psbt_search_painted and (
            search.phase != (self._psbt_search_painted or (None,))[0]
            or time.monotonic() - self._psbt_search_painted_at >= 0.1
        )

    def _open_psbt_opreturn(self, index: int):
        card = next((item for item in (self.psbt_view or {}).get("outputs", []) if item["index"] == index), None)
        if card is None or card["kind"] != "op_return":
            return
        self.psbt_op_index = index
        self.psbt_op_mode = "ascii" if card["ascii"] else "hex"
        self.scroll["psbt-opreturn"] = 0
        self.go("psbt-opreturn")

    def _step_psbt_op(self, delta: int):
        self.psbt_op_mode = "hex" if self.psbt_op_mode == "ascii" else "ascii"
        self.scroll["psbt-opreturn"] = 0
        del delta

    def _begin_psbt_signing(self, fingerprint: bytes | None):
        """Show Signing… on the button. The next render does the heavy sign."""
        if self.screen != "psbt-yaml" or self._psbt_signing:
            return
        self._psbt_signing = True
        self._psbt_signing_shown = False
        self._psbt_signing_fp = fingerprint

    def _clear_psbt_signing(self):
        self._psbt_signing = False
        self._psbt_signing_shown = False
        self._psbt_signing_fp = None

    def _advance_psbt_signing(self):
        """Signing… is already on screen. Sign, then open the result or update the rows."""
        if not self._psbt_signing or not self._psbt_signing_shown:
            return
        if self.screen != "psbt-yaml":
            self._clear_psbt_signing()
            return
        fingerprint = self._psbt_signing_fp
        try:
            if fingerprint is None:
                self._sign_reviewed_psbt()
            else:
                self._sign_one_seed(fingerprint)
        finally:
            self._clear_psbt_signing()
            # Same flush and gap as after Searching addresses: taps during the
            # sign must not click Sign Transaction result or Continue.
            self._arm_search_touch_quiet()

    def _sign_reviewed_psbt(self):
        checked = self.psbt_checked
        if checked is None or self.wallet_index >= len(self.session.wallets):
            self.set_error("This transaction is no longer loaded.")
            return
        from embit.psbt import PSBT

        signed = PSBT.parse(checked.serialize())
        wallet = self.session.wallets[self.wallet_index]
        try:
            for fingerprint in wallet.fingerprints:
                if self.session._seed_for(fingerprint) is None:
                    continue
                sign_with(self.session, self.wallet_index, signed, fingerprint)
        except (ReviewError, SessionError) as exc:
            self.set_error(str(exc))
            return
        self._offer_signed_psbt(signed)

    def _sign_one_seed(self, fingerprint: bytes):
        checked = self.psbt_checked
        if checked is None or self.wallet_index >= len(self.session.wallets):
            self.set_error("This transaction is no longer loaded.")
            return
        from embit.psbt import PSBT

        from ..psbt_check import multisig_signature_note, seed_sign_rows

        signed = PSBT.parse(checked.serialize())
        try:
            sign_with(self.session, self.wallet_index, signed, fingerprint)
        except (ReviewError, SessionError) as exc:
            self.set_error(str(exc))
            return
        self.psbt_checked = signed
        wallet = self.session.wallets[self.wallet_index]
        self.psbt_view["signers"] = seed_sign_rows(self.session, wallet, signed)
        self.psbt_view["signature_note"] = multisig_signature_note(wallet, signed)
        self.psbt_continue = True

    def _confirm_psbt_search(self):
        """Reload the entire review with the accumulated, still-untrusted origins."""
        hit = self.psbt_search_hit
        if self.confirm != "psbt-found" or hit is None or self.psbt_checked is None:
            return
        extra = dict(self.psbt_output_info)
        extra[hit["index"]] = hit["output_info"]
        raw = self.psbt_checked.serialize()
        self.psbt_search_hit = None
        self.back = [screen for screen in self.back if screen not in ("address-search", "psbt-yaml")]
        self._accept_psbt_text(raw, "file", output_info=extra, accounts=self.psbt_accounts)

    def _found_output_info(self, hit):
        """Keep discovered public keys and full paths outside the original PSBT."""
        from embit.psbt import DerivationPath, OutputScope

        from ..paths import SINGLESIG_TAPROOT
        from ..session import _public_for

        wallet = self.session.wallets[hit["wallet_index"]]
        scope = OutputScope(unknown={}, vout=self.psbt_checked.tx.vout[hit["index"]])
        branch = int(hit["branch"])
        address_index = int(hit["address_index"])
        for fingerprint, account in zip(wallet.fingerprints, hit["account_indexes"]):
            stored = _public_for(self.session, fingerprint, wallet.role, int(account))
            child = stored.xpub.derive(f"m/{branch}/{address_index}")
            origin = DerivationPath(fingerprint, list(stored.path) + [branch, address_index])
            if wallet.role == SINGLESIG_TAPROOT:
                scope.taproot_bip32_derivations[child.key] = ([], origin)
            else:
                scope.bip32_derivations[child.key] = origin
        return scope

    def _restore_loaded_psbt(self):
        """Back from the signed result shows the PSBT that was loaded, not the one just signed."""
        if self.psbt_loaded is None or self.wallet_index >= len(self.session.wallets):
            return
        from embit.psbt import PSBT

        from ..psbt_check import multisig_signature_note, seed_sign_rows

        restored = PSBT.parse(self.psbt_loaded)
        self.psbt_checked = restored
        self.psbt_continue = False
        if not self.psbt_view:
            return
        wallet = self.session.wallets[self.wallet_index]
        self.psbt_view["signers"] = seed_sign_rows(self.session, wallet, restored)
        self.psbt_view["signature_note"] = multisig_signature_note(wallet, restored)

    def _continue_signed_psbt(self):
        if not self.psbt_continue or self.psbt_checked is None:
            return
        self._offer_signed_psbt(self.psbt_checked)

    def _offer_signed_psbt(self, signed):
        self.signed_psbt = signed
        self.psbt_qr_format = 0
        self.psbt_qr_part = 0
        self._psbt_qr_at = None
        self._psbt_qr_key = None
        self._psbt_qr_parts_cache = []
        self._psbt_qr_images = {}
        self.go("psbt-share")

    def _back_signed_to_wallet(self):
        """Leave the signed-PSBT flow and open the spending wallet alone."""
        if self.wallet_index >= len(self.session.wallets):
            self.back = []
            self.screen = "wallets"
            self.menu = False
            self.add_menu = False
            self.open_dropdown = None
            return
        self._show_wallet(self.wallet_index)

    def _open_psbt_qr(self):
        if self.signed_psbt is None:
            self.set_error("This transaction has not been signed.")
            return
        self.psbt_qr_part = 0
        self._psbt_qr_at = None
        self.scroll["psbt-qr"] = 0
        self.go("psbt-qr")

    def _open_psbt_export(self):
        if self.signed_psbt is None:
            self.set_error("This transaction has not been signed.")
            return
        self.go("psbt-export-format")

    def _choose_psbt_export(self, binary: bool):
        import base64

        raw = self.signed_psbt.serialize()
        self.export_label = "PSBT"
        self.export_binary = binary
        self.export_bytes = raw if binary else b""
        self.export_text = "" if binary else base64.b64encode(raw).decode("ascii")
        self.export_return = "psbt-share"
        self.export_back = list(self.back)
        self.sd_mode = "export"
        self.sd_dir = ""
        self.scroll["sd"] = 0
        self.go("storage")

    def _step_psbt_qr(self, delta: int):
        self.psbt_qr_format = (self.psbt_qr_format + delta) % 5
        self.psbt_qr_part = 0
        self._psbt_qr_at = None
        self._psbt_qr_key = None
        self._psbt_qr_images = {}

    def _psbt_qr_parts(self) -> list[str]:
        if self.signed_psbt is None:
            return []
        kind = ("animated-ur", "ur", "base64", "specter", "bbqr")[self.psbt_qr_format]
        key = (id(self.signed_psbt), kind)
        if self._psbt_qr_key != key:
            self._psbt_qr_parts_cache = psbt_qr_parts(self.signed_psbt.serialize(), kind)
            self._psbt_qr_key = key
            self._psbt_qr_images = {}
        return self._psbt_qr_parts_cache

    def _advance_psbt_qr(self):
        parts = self._psbt_qr_parts_cache
        if self.screen != "psbt-qr" or len(parts) < 2:
            return
        now = time.monotonic()
        if self._psbt_qr_at is None:
            self._psbt_qr_at = now
            return
        if now - self._psbt_qr_at >= 0.5:
            self.psbt_qr_part = (self.psbt_qr_part + 1) % len(parts)
            self._psbt_qr_at = now

    def _open_sign_message(self):
        wallet = self._message_wallet()
        if wallet is None:
            self.set_error("This wallet is no longer loaded.")
            return
        if self.session._seed_for(wallet.fingerprints[0]) is None:
            return
        self.message_return_back = list(self.back)
        self.go("message-source")

    def _open_address_sign(self):
        if self._message_wallet() is None:
            return
        self._capture_address_message()
        if "wallet" in self.back:
            index = len(self.back) - 1 - self.back[::-1].index("wallet")
            self.message_return_back = self.back[:index]
        else:
            self.message_return_back = list(self.back)
        self.go("address-message")

    def _capture_address_message(self):
        """Remember the open address. Later edits do not change which key signs."""
        wallet = self.session.wallets[self.wallet_index]
        fingerprint = wallet.fingerprints[0]
        account = wallet.accounts[fingerprint]
        self.message_branch = self.address_branch
        self.message_index = self.address_index
        self.message_steps = [
            84 | HARDENED,
            coin_type(self.session.network) | HARDENED,
            account | HARDENED,
            self.address_branch,
            self.address_index,
        ]

    def _address_message(self, frame: Frame):
        frame.header("Sign Message", "back")
        y = frame.button(HEADER + 24, "Manual Entry", "address-message-manual", icon=Icons.PENCIL, awesome=True)
        y = frame.button(y, "Scan QR Code", "address-message-scan", icon=Icons.CAMERA, awesome=True)
        frame.button(y, "Load from File", "address-message-sd", icon=Icons.FILE, awesome=True)

    def _open_address_message_scan(self):
        self.scan_kind = "address-message"
        self.qr_sequence.reset()
        self.go("scan")

    def _return_to_address_message(self):
        self.back = [screen for screen in self.back if screen not in ("scan", "sd", "storage")]
        if self.back and self.back[-1] == "address-message":
            self.back.pop()
        self.screen = "address-message"
        self.menu = False
        self.add_menu = False

    def _begin_address_message(self, text: str):
        if self._message_wallet() is None:
            self.set_error("This wallet is no longer loaded.")
            self._return_to_address_message()
            return
        try:
            message = address_message_text(text)
        except SessionError as exc:
            self.set_error(str(exc))
            self._return_to_address_message()
            return
        if not self.message_steps:
            self._capture_address_message()
        self.set_notice("")
        self.message_text = message
        self.message_cursor = 0
        self.message_scroll = 0
        self.message_keyboard = message == ""
        self.message_reached_end = False
        self.message_end_dirty = True
        self.message_reveal = False
        self.message_signature = ""
        self.message_from_address = True
        self.passphrase_mode = "lower"
        self._return_to_address_message()
        self.go("message-edit")

    def _open_message_scan(self):
        self.scan_kind = "message"
        self.qr_sequence.reset()
        self.go("scan")

    def _return_to_message_source(self):
        self.back = [screen for screen in self.back if screen not in ("scan", "sd", "storage")]
        if self.back and self.back[-1] == "message-source":
            self.back.pop()
        self.screen = "message-source"
        self.menu = False
        self.add_menu = False

    def _load_sign_message(self, text: str, source: str):
        wallet = self._message_wallet()
        if wallet is None:
            self.set_error("This wallet is no longer loaded.")
            self._return_to_message_source()
            return
        fingerprint = wallet.fingerprints[0]
        account = wallet.accounts[fingerprint]
        try:
            command = read_sign_command(text, source, self.session.network)
            path_text, message = parse_sign_command(command)
            branch, index, steps = native_sign_path(path_text, self.session.network, account)
        except SessionError as exc:
            self.set_error(str(exc))
            self._return_to_message_source()
            return
        self.set_notice("")
        self.message_text = message
        self.message_cursor = 0
        self.message_scroll = 0
        self.message_keyboard = message == ""
        self.message_reached_end = False
        self.message_end_dirty = True
        self.message_reveal = False
        self.message_branch = branch
        self.message_index = index
        self.message_steps = steps
        self.message_from_address = False
        self.passphrase_mode = "lower"
        self._return_to_message_source()
        self.go("message-edit")

    def _message_source(self, frame: Frame):
        frame.header("Sign Message", "back")
        y = frame.button(HEADER + 24, "Scan QR Code", "message-scan", icon=Icons.CAMERA, awesome=True)
        y = frame.button(y, "Load from File", "message-sd", icon=Icons.FILE, awesome=True)
        frame.text(MESSAGE_ADDRESS_HINT, MARGIN, y + 8, size=MESSAGE_HINT_SIZE, fill=MUTED)

    def _message_is_address_command(self) -> bool:
        return self.message_from_address and starts_with_signmessage_command(self.message_text)

    def _message_note(self, keyboard: bool) -> tuple[str, tuple]:
        if self._message_is_address_command():
            return MESSAGE_ADDRESS_COMMAND, RED
        if not self.message_text:
            if keyboard:
                return "", MUTED
            return MESSAGE_EMPTY, RED
        ending = message_ending(self.message_text)
        if ending == "space":
            return MESSAGE_ENDS_SPACE, WARNING
        if ending == "newline":
            return MESSAGE_ENDS_NEWLINE, WARNING
        return "", MUTED

    def _message_metrics(self, frame: Frame, keyboard: bool) -> dict:
        note, note_fill = self._message_note(keyboard)
        note_h = self._text_height(frame, note, MESSAGE_HINT_SIZE) if note else 0
        pad = 12
        top = HEADER + 16
        if keyboard:
            button_h = frame.button_height("Hide Keyboard", icon=True)
            hide_top = KEYBOARD_TOP - 12 - button_h
            bottom = hide_top - 12 - (note_h + 12 if note else 0)
        else:
            button_h = frame.button_height("Continue")
            continue_top = HEIGHT - 16 - button_h
            bottom = continue_top - 12 - (note_h + 12 if note else 0)
        bottom = max(bottom, top + MESSAGE_NOTE_SIZE + pad * 2)
        box = (MARGIN, top, WIDTH - MARGIN, bottom)
        face = font(TITLE_SIZE, mono=True)
        room = box[2] - box[0] - pad * 2
        columns = 1
        while columns < 80 and frame.draw.textlength("0" * (columns + 1), font=face) <= room:
            columns += 1
        char_w = frame.draw.textlength("0", font=face) or 1
        line_h = TITLE_SIZE + 8
        lines = message_lines(self.message_text, columns)
        content_h = pad + len(lines) * line_h
        return {
            "box": box,
            "pad": pad,
            "face": face,
            "char_w": char_w,
            "line_h": line_h,
            "lines": lines,
            "content_h": content_h,
            "warning": note,
            "warning_h": note_h,
            "warning_fill": note_fill,
            "keyboard": keyboard,
        }

    def _message_edit(self, frame: Frame):
        keyboard = self.message_keyboard
        metrics = self._message_metrics(frame, keyboard)
        box = metrics["box"]
        pad = metrics["pad"]
        line_h = metrics["line_h"]
        lines = metrics["lines"]
        max_scroll = max(0, metrics["content_h"] - (box[3] - box[1]))
        if self.message_reveal:
            self.message_reveal = False
            cursor_line = 0
            for index, (start, visible) in enumerate(lines):
                if start <= self.message_cursor:
                    cursor_line = index
            target = pad + cursor_line * line_h
            view_h = box[3] - box[1]
            if target < self.message_scroll:
                self.message_scroll = target
            elif target + line_h > self.message_scroll + view_h:
                self.message_scroll = target + line_h - view_h
        self.message_scroll = max(0, min(self.message_scroll, max_scroll))
        self.message_scroll_max = max_scroll
        if self.message_scroll >= max_scroll:
            self.message_reached_end = True
        elif self.message_end_dirty:
            self.message_reached_end = False
        self.message_end_dirty = False
        if keyboard:
            frame.hit((0, 0, WIDTH, HEIGHT), "message-hide", "outside")
        self._paint_message_box(frame, metrics)
        warning_y = box[3] + 12
        if metrics["warning"]:
            frame.text(
                metrics["warning"], MARGIN, warning_y, size=MESSAGE_HINT_SIZE, fill=metrics["warning_fill"],
            )
            warning_y += metrics["warning_h"] + 12
        else:
            warning_y = box[3] + 12
        if keyboard:
            frame.button(warning_y, "Hide Keyboard", "message-hide", icon=Icons.CHEVRON_DOWN)
            self._passphrase_keyboard(frame)
            frame.header("Sign Message", "message-hide")
        else:
            frame.button(
                HEIGHT - 16 - frame.button_height("Continue"),
                "Continue",
                "message-continue",
                enabled=bool(self.message_text) and not self._message_is_address_command(),
            )
            frame.header("Sign Message", "back")

    def _paint_message_box(self, frame: Frame, metrics: dict):
        box = metrics["box"]
        pad = metrics["pad"]
        face = metrics["face"]
        line_h = metrics["line_h"]
        char_w = metrics["char_w"]
        lines = metrics["lines"]
        width = box[2] - box[0]
        height = box[3] - box[1]
        layer = Image.new("RGB", (max(width, 1), max(height, 1)), WHITE)
        draw = ImageDraw.Draw(layer)
        y = pad - self.message_scroll
        cursor_line = 0
        cursor_col = 0
        for index, (start, visible) in enumerate(lines):
            if start <= self.message_cursor:
                cursor_line = index
                cursor_col = min(len(visible), self.message_cursor - start)
            if y + line_h > 0 and y < height:
                draw.text((pad, y), visible, font=face, fill=INK)
                frame.mark(visible, (box[0] + pad, box[1] + y, box[0] + pad + int(draw.textlength(visible, font=face)), box[1] + y + line_h))
            y += line_h
        caret_y = pad + cursor_line * line_h - self.message_scroll
        if 0 <= caret_y < height:
            caret_x = pad + cursor_col * char_w
            draw.line((caret_x, caret_y + 4, caret_x, min(height - 4, caret_y + line_h - 4)), fill=BLUE, width=2)
        frame.image.paste(layer, (box[0], box[1]))
        frame.draw = ImageDraw.Draw(frame.image)
        frame.draw.rounded_rectangle(box, radius=12, outline=LINE, width=2)
        frame.hit(box, "message-focus", "Message")
        self.message_box = box
        self.message_layout = {
            "box": box,
            "pad": pad,
            "scroll": self.message_scroll,
            "line_h": line_h,
            "char_w": char_w,
            "lines": lines,
        }

    def _focus_message(self):
        x, y = getattr(self, "_last_tap", (0, 0))
        layout = self.message_layout
        if layout is None:
            self.message_keyboard = True
            self.message_reveal = True
            return
        box = layout["box"]
        lines = layout["lines"]
        local_y = y - box[1] + layout["scroll"] - layout["pad"]
        if not lines or local_y < 0:
            index = 0
        else:
            line_index = int(local_y // layout["line_h"])
            if line_index >= len(lines):
                index = len(self.message_text)
            else:
                start, visible = lines[line_index]
                column = int((x - box[0] - layout["pad"] + layout["char_w"] / 2) // layout["char_w"])
                column = max(0, min(len(visible), column))
                index = start + column
        self.message_cursor = max(0, min(len(self.message_text), index))
        self.message_keyboard = True
        self.message_reveal = True

    def _hide_message_keyboard(self):
        self.message_keyboard = False

    def _type_message(self, key: str):
        if key == "backspace":
            if self.message_cursor <= 0:
                return
            self.message_text = (
                self.message_text[: self.message_cursor - 1] + self.message_text[self.message_cursor :]
            )
            self.message_cursor -= 1
        else:
            if key == "enter":
                key = "\n"
            if len(self.message_text.encode("utf-8")) + len(key.encode("utf-8")) > MESSAGE_MAX_BYTES:
                return
            self.message_text = (
                self.message_text[: self.message_cursor] + key + self.message_text[self.message_cursor :]
            )
            self.message_cursor += len(key)
        self.message_end_dirty = True
        self.message_reveal = True

    def _message_closed_fits(self) -> bool:
        metrics = self._message_metrics(Frame(), keyboard=False)
        return metrics["content_h"] <= metrics["box"][3] - metrics["box"][1]

    def _continue_message(self):
        if not self.message_text or self._message_is_address_command():
            return
        if not self._message_closed_fits() and not self.message_reached_end:
            self.confirm = "message-more"
            return
        self.message_keyboard = False
        self.scroll["message-review"] = 0
        self.go("message-review")

    def _message_review(self, frame: Frame):
        frame.header("Sign Message", "back")
        wallet = self._message_wallet()
        if wallet is None or not self.message_steps:
            frame.text("This wallet is no longer loaded.", MARGIN, HEADER + 24, size=TITLE_SIZE)
            return
        button_h = frame.button_height("Sign Message")
        end = self._message_review_flow(frame, wallet, paint=False, offset=0)
        offset = self._scroll_offset("message-review", end, clearance=button_h + 28)
        self._message_review_flow(frame, wallet, paint=True, offset=offset)
        frame.button(HEIGHT - 16 - button_h, "Sign Message", "message-sign")
        frame.header("Sign Message", "back")

    def _message_review_flow(self, frame: Frame, wallet, paint: bool, offset: int) -> int:
        fingerprint = wallet.fingerprints[0]
        record = self.session.fingerprints.get(fingerprint)
        nickname = "" if record is None else record.nickname
        y = HEADER + 16
        y = _draw_name_block(
            frame, y, _fingerprint_name_lines(nickname), NAME_ON_WALLET, Icons.KEY, False, _DETAIL_ICON, paint, offset,
        )
        if paint and y - offset >= HEADER:
            frame.fingerprint_line(y - offset, fingerprint.hex(), text_size=TITLE_SIZE, icon_size=_DETAIL_ICON)
        y += _DETAIL_ICON + 8
        account = wallet.accounts[fingerprint]
        branch = "Receive" if self.message_branch == 0 else "Change"
        y = self._flow_text(frame, y, f"{t('Account')}: {account}", paint, offset, TITLE_SIZE)
        y = self._flow_text(frame, y, f"{t('Address Type:')} {t(branch)}", paint, offset, TITLE_SIZE)
        y = self._flow_text(frame, y, f"{t('Address Index:')} {self.message_index}", paint, offset, TITLE_SIZE)
        try:
            address = self.session.addresses(self.wallet_index, self.message_branch, self.message_index, 1)[0]
        except SessionError:
            address = ""
        if address:
            y = self._flow_text(frame, y, "Address", paint, offset, TITLE_SIZE, fill=MUTED)
            if paint:
                y = self._grouped_address(frame, address, y - offset) + offset
            else:
                y += self._grouped_address_height(frame, address)
        path = format_path(list(self.message_steps))
        y = self._flow_text(frame, y, "Derivation Path", paint, offset, TITLE_SIZE, fill=MUTED)
        face = font(ADDRESS_PATH_SIZE, mono=True)
        room = WIDTH - 2 * MARGIN
        columns = 1
        while columns < 80 and frame.draw.textlength("0" * (columns + 1), font=face) <= room:
            columns += 1
        for line in _address_path_lines(path, columns):
            if paint:
                self._centered_mono(frame, line, y - offset, ADDRESS_PATH_SIZE, INK)
            y += ADDRESS_PATH_SIZE + 8
        return y

    def _sign_message(self):
        wallet = self._message_wallet()
        if wallet is None or not self.message_steps:
            self.set_error("This wallet is no longer loaded.")
            return
        seed = self.session._seed_for(wallet.fingerprints[0])
        try:
            secret = signing_secret(seed, self.message_steps)
            self.message_signature = bip137_signature(secret, self.message_text)
        except SessionError as exc:
            self.set_error(str(exc))
            return
        self.scroll["message-signed"] = 0
        self.go("message-signed")

    def _message_signed(self, frame: Frame):
        frame.header("Signed Message", "back")
        if not self.message_signature:
            frame.text("This message has not been signed.", MARGIN, HEADER + 24, size=TITLE_SIZE)
            return
        end = self._message_signed_flow(frame, paint=False, offset=0)
        offset = self._scroll_offset("message-signed", end, clearance=16)
        self._message_signed_flow(frame, paint=True, offset=offset)
        frame.header("Signed Message", "back")

    def _message_signed_flow(self, frame: Frame, paint: bool, offset: int) -> int:
        y = HEADER + 12
        light = _qr_light(QR_BRIGHTNESS_DEFAULT)
        if paint:
            image = _qr_image(self.message_signature, MESSAGE_QR, light)
            left = (WIDTH - image.width) // 2
            top = y - offset
            if top < HEIGHT and top + image.height > HEADER:
                frame.image.paste(image, (left, top))
        y += MESSAGE_QR + 8
        if paint:
            self._brightness_control(frame, y - offset)
        y += 52 + 12
        y = self._flow_text(frame, y, self.message_signature, paint, offset, TITLE_SIZE, mono=True)
        y += 8
        y = self._flow_button(frame, y, "Export to File", "message-export", paint, offset)
        y = self._flow_button(frame, y, "Back to Wallet", "message-wallet", paint, offset)
        return y

    def _open_message_export(self):
        if not self.message_signature:
            self.set_error("This message has not been signed.")
            return
        self.export_label = "Signature"
        self.export_binary = False
        self.export_text = self.message_signature
        self.export_return = self.screen
        self.export_back = list(self.back)
        self.sd_mode = "export"
        self.sd_dir = ""
        self.scroll["sd"] = 0
        self.go("storage")

    def _return_to_message_wallet(self):
        self.message_keyboard = False
        self.confirm = None
        self.menu = False
        self.screen = "wallet"
        self.back = list(self.message_return_back)

# Pip positions on a die face, as (column, row) in a 3 by 3 grid.
_DIE_PIPS = {
    "1": ((1, 1),),
    "2": ((0, 0), (2, 2)),
    "3": ((0, 0), (1, 1), (2, 2)),
    "4": ((0, 0), (2, 0), (0, 2), (2, 2)),
    "5": ((0, 0), (2, 0), (1, 1), (0, 2), (2, 2)),
    "6": ((0, 0), (2, 0), (0, 1), (2, 1), (0, 2), (2, 2)),
}


def _coin_pad_top() -> int:
    """Top of the coin buttons, kept just above Undo so the flip list has the space above."""
    undo_top = HEIGHT - 110
    return undo_top - 24 - 140


def _dice_pad_top() -> int:
    """Top of the dice buttons, kept just above Undo so the roll list has the space above."""
    button_height = 110
    gap = 12
    undo_top = HEIGHT - 110
    pad_height = 2 * button_height + gap
    return undo_top - 24 - pad_height


def _paint_die_face(draw: ImageDraw.ImageDraw, box: tuple[int, int, int, int], digit: str):
    left, top, right, bottom = box
    pad_x = 26
    pad_y = 20
    radius = 10
    xs = (left + pad_x, (left + right) / 2, right - pad_x)
    ys = (top + pad_y, (top + bottom) / 2, bottom - pad_y)
    for column, row in _DIE_PIPS[digit]:
        cx = xs[column]
        cy = ys[row]
        draw.ellipse((cx - radius, cy - radius, cx + radius, cy + radius), fill=WHITE)


def _account_label(account: int) -> str:
    if account == 0:
        return t("0 (default)")
    return str(account)


def _pretty_descriptor(text: str) -> str:
    """Show each key expression on its own indented line. The QR stays compact."""
    starts = _key_expression_starts(text)
    if not starts:
        return text
    out = []
    cursor = 0
    for index, start in enumerate(starts):
        out.append(text[cursor:start])
        out.append("\n  ")
        if index + 1 < len(starts):
            out.append(text[start:starts[index + 1]])
            cursor = starts[index + 1]
            continue
        end = start
        brackets = 0
        while end < len(text):
            if text[end] == "[":
                brackets += 1
            elif text[end] == "]":
                brackets -= 1
            elif text[end] == ")" and brackets == 0:
                break
            end += 1
        out.append(text[start:end])
        if end < len(text) and text[end] == ")":
            out.append("\n")
        out.append(text[end:])
        cursor = len(text)
    return "".join(out)


def _key_expression_starts(text: str) -> list[int]:
    starts = []
    cursor = 0
    while True:
        bracket = text.find("[", cursor)
        if bracket < 0:
            return starts
        fingerprint = text[bracket + 1:bracket + 9]
        if len(fingerprint) == 8 and all(char in "0123456789abcdefABCDEF" for char in fingerprint) and text[bracket + 9:bracket + 10] == "/":
            starts.append(bracket)
        cursor = bracket + 1


def _wrap_indented(draw, text: str, face, width: int) -> list[str]:
    """Keep a paragraph's leading spaces on its first line only."""
    lines = []
    for paragraph in text.split("\n"):
        if paragraph == "":
            lines.append("")
            continue
        indent_len = len(paragraph) - len(paragraph.lstrip(" "))
        indent = paragraph[:indent_len]
        body = paragraph[indent_len:]
        if not indent:
            lines.extend(wrap(draw, body, face, width))
            continue
        room = max(1, int(width - draw.textlength(indent, font=face)))
        fitted = wrap(draw, body, face, room) or [""]
        first = fitted[0]
        lines.append(indent + first)
        rest = body[len(first):] if body.startswith(first) else ""
        if rest.startswith(" "):
            rest = rest[1:]
        if rest:
            lines.extend(wrap(draw, rest, face, width))
    return lines


def _unused_filename(name: str, taken: set[str]) -> str:
    """``name`` when it is free. Otherwise ``basename (1).ext``, ``basename (2).ext``, and so on.

    The number is added to the part before the last dot. A name with no dot
    gets the number at the end. A folder counts as taken, the same as a file.
    """
    if name not in taken:
        return name
    stem, dot, ext = name.rpartition(".")
    if dot and stem:
        base, suffix = stem, f".{ext}"
    else:
        base, suffix = name, ""
    number = 1
    while number < 10000:
        candidate = f"{base} ({number}){suffix}"
        if candidate not in taken:
            return candidate
        number += 1
    return candidate


def _filename_lines(draw, text: str, face, width: int, limit: int = 3) -> list[str]:
    """Wrap at the character that would overflow, for at most `limit` lines."""
    if draw.textlength(text, font=face) <= width:
        return [text]
    lines = []
    rest = text
    while rest and len(lines) < limit:
        if len(lines) < limit - 1 and _fit_count(draw, rest, face, width) < len(rest):
            count = _fit_count(draw, rest, face, width)
            lines.append(rest[:count])
            rest = rest[count:]
            continue
        if draw.textlength(rest, font=face) <= width:
            lines.append(rest)
            break
        count = _fit_count(draw, rest, face, width, ELLIPSIS)
        lines.append(rest[:count] + ELLIPSIS)
        break
    return lines or [""]


def _fit_count(draw, text: str, face, width: int, suffix: str = "") -> int:
    """How many leading characters fit, reserving room for `suffix`."""
    low, high = 0, len(text)
    while low < high:
        middle = (low + high + 1) // 2
        if draw.textlength(text[:middle] + suffix, font=face) <= width:
            low = middle
        else:
            high = middle - 1
    if low == 0 and text and not suffix:
        return 1
    return low


def _sd_row_height(line_count: int) -> int:
    block = line_count * TITLE_SIZE + max(0, line_count - 1) * 8
    return 20 + block + 24


def _one_line(frame: Frame, text: str, size: int, width: int, mono: bool = False) -> str:
    face = font(size, mono=mono)
    if frame.draw.textlength(text, font=face) <= width:
        return text
    while text and frame.draw.textlength(text + ELLIPSIS, font=face) > width:
        text = text[:-1]
    return text + ELLIPSIS


def _zoom_grid_box() -> tuple[int, int, int]:
    """Left, top, and bottom of the zoomed module block, parked on the right."""
    grid_px = QR_ZOOM_COUNT * QR_ZOOM_CELL
    left = WIDTH - QR_ZOOM_RIGHT - grid_px
    top = HEADER + QR_ZOOM_BAND
    return left, top, top + grid_px


def _zoom_index_size(draw, digits: int, max_width: int, max_height: int) -> int:
    """Largest small monospace size at which this many eights fit in the slot."""
    sample = "8" * digits
    size = 26
    while size > 8:
        face = font(size, mono=True)
        box = draw.textbbox((0, 0), sample, font=face)
        if box[2] - box[0] <= max_width and box[3] - box[1] <= max_height:
            return size
        size -= 1
    return size


def _text_ink_width(draw, text: str, face) -> int:
    if not text:
        return 0
    left, _top, right, _bottom = draw.textbbox((0, 0), text, font=face)
    return right - left


_WORD_INDEX = {word: index for index, word in enumerate(WORDLIST)}


def _prefix_bounds(prefix: str) -> tuple[int, int]:
    """Indexes of the sorted word list that start with this prefix."""
    if not prefix:
        return 0, len(WORDLIST)
    start = bisect_left(WORDLIST, prefix)
    end = bisect_left(WORDLIST, prefix[:-1] + chr(ord(prefix[-1]) + 1))
    return start, end


def _first_checksum_word(words: list[str]) -> str | None:
    """The first BIP39 word that makes this 11-word stem a valid 12-word phrase."""
    stem = [_WORD_INDEX[word] for word in words]
    for candidate in WORDLIST:
        if _phrase_checksum_ok(stem + [_WORD_INDEX[candidate]]):
            return candidate
    return None


def _phrase_checksum_ok(indexes: list[int]) -> bool:
    """True when these BIP39 word indexes have a valid checksum. No dictionary scan."""
    count = len(indexes)
    checksum_bits = count * 11 // 33
    acc = 0
    width = 0
    raw = bytearray()
    for index in indexes:
        acc = (acc << 11) | index
        width += 11
        while width >= 8:
            width -= 8
            raw.append((acc >> width) & 0xFF)
            acc &= (1 << width) - 1
    if width:
        raw.append((acc << (8 - width)) & 0xFF)
    remainder = checksum_bits % 8
    if remainder:
        checksum_length = checksum_bits // 8 + 1
        bits_to_ignore = 8 - remainder
    else:
        checksum_length = checksum_bits // 8
        bits_to_ignore = 0
    data, checksum = bytes(raw[:-checksum_length]), bytes(raw[-checksum_length:])
    computed = bytearray(hashlib.sha256(data).digest()[:checksum_length])
    computed[-1] &= 256 - (1 << (bits_to_ignore + 1) - 1)
    return checksum == bytes(computed)


def _grid_font_size(draw, width: int, max_size: int = SEED_CARD_FONT) -> int:
    """Largest monospace size at which a long numbered word still fits."""
    # "21. business" is the requested sample. "24. business" is wider, and a
    # 24-word seed uses that index, so the cell is sized for both.
    samples = ("21. business", "24. business")
    size = max_size
    while size > 10:
        face = font(size, mono=True)
        if all(draw.textlength(sample, font=face) <= width for sample in samples):
            return size
        size -= 1
    return size


@lru_cache(maxsize=8)
def _qr_modules(data):
    # Error correction L packs the most data into one code. The screen is large
    # enough to show that single dense code instead of several sparse ones.
    # Each payload is built once. Every redraw of the QR, scrolled, or zoomed
    # screen asks for the same code again.
    return qr_matrix(data)


def _qr_light(level: int) -> tuple[int, int, int]:
    return QR_BRIGHTNESS_STOPS[level]


def _dim_for_camera(image: Image.Image, level: int) -> Image.Image:
    """Move every pixel with the brightness control. Black stays black.

    The picture is drawn at the normal page color. This scales it so that
    color becomes the selected stop. The QR, the title bar, the text, and
    the buttons all move together, because a bright panel blinds a camera.
    """
    if level == QR_BRIGHTNESS_DEFAULT:
        return image
    chosen = QR_BRIGHTNESS_STOPS[level]
    base = QR_BRIGHTNESS_STOPS[QR_BRIGHTNESS_DEFAULT]
    tables = [
        bytes(min(255, channel * stop // origin) for channel in range(256))
        for stop, origin in zip(chosen, base)
    ]
    return image.point(tables[0] + tables[1] + tables[2])


@lru_cache(maxsize=4)
def _qr_image(data, box: int, light: tuple[int, int, int] = WHITE) -> Image.Image:
    """The code as a picture. Callers paste it and do not draw on it."""
    modules = _qr_modules(data)
    count = len(modules)
    shades = bytes(0 if dark else 255 for row in modules for dark in row)
    small = Image.frombytes("L", (count, count), shades)
    image = small.resize((box, box), Image.Resampling.NEAREST).convert("RGB")
    if light == WHITE:
        return image
    # Dark modules stay black. Everything else takes the chosen background.
    dark = image.convert("L").point(lambda value: 255 if value < 128 else 0)
    tinted = Image.new("RGB", image.size, light)
    tinted.paste((0, 0, 0), mask=dark)
    return tinted


def _forget_qr_codes():
    """Drop cached codes once what they showed is gone from the session."""
    _qr_modules.cache_clear()
    _qr_image.cache_clear()


def _is_text(payload: bytes) -> bool:
    try:
        payload.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return True


def load_psbt(app: App, raw: str):
    if not app.session.wallets:
        raise ReviewError("Load a wallet before reviewing a transaction.")
    app.review = review_psbt(app.session, app.wallet_index, raw)
    app.psbt_text = raw
    app.screen = "review"
