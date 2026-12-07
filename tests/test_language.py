"""Language file, Hebrew reordering, and alignment."""

import json

from bigsigner import sdcard
from bigsigner.bidi import get_display
from bigsigner.i18n import display, set_language, t, translate_notice
from bigsigner.settings_file import KIND, load_initial, save_language
from bigsigner.ui.app import App
from bigsigner.ui.canvas import BODY_SIZE, ELLIPSIS, HEADER, HEIGHT, MARGIN, WIDTH, Frame, Icons, fit_ellipsis, font


def _near_ink(image, x: int, y: int, radius: int = 12) -> bool:
    white = (255, 255, 255)
    for dy in range(-radius, radius + 1):
        for dx in range(-radius, radius + 1):
            if image.getpixel((x + dx, y + dy))[:3] != white:
                return True
    return False


def _one(items, text):
    found = [item for item in items if item.get("text") == text or item.get("label") == text]
    assert len(found) == 1, (text, found or items)
    return found[0]


def _box(item):
    return [int(edge) for edge in item["box"]]


def _read_settings():
    return json.loads(sdcard.read_bytes("settings.json").decode("utf-8"))


def _inside(items):
    for item in items:
        left, _top, right, _bottom = _box(item)
        assert 0 <= left <= right <= WIDTH, item


def test_a_missing_file_is_created_in_english_on_the_initial_screen():
    sdcard.mount_memory({"files": {}})
    app = App()
    app.screen = "warning"
    app.render()
    saved = _read_settings()
    assert saved["kind"] == KIND
    assert saved["language"] == "en"
    assert saved["highFeeLimitSats"] == 100_000
    assert type(saved["highFeeLimitSats"]) is int
    assert app.language == "en"
    assert app.saved_language == "en"
    assert app.high_fee_sats == 100_000
    assert app.saved_high_fee_sats == 100_000
    assert app.notice == ""
    assert _one(app.texts, "Choose Language:")
    assert not any(item["text"] == "Remove SD Card" for item in app.texts)


def test_a_valid_file_selects_its_language_and_the_initial_screen_stays_english():
    sdcard.mount_memory({"files": {"settings.json": json.dumps({"kind": KIND, "language": "he"})}})
    app = App()
    app.screen = "warning"
    app.render()
    assert app.language == "he"
    assert _one(app.texts, "Choose Language:")
    assert not any(item["text"] == "בחירת שפה:" for item in app.texts)
    app._act("warning-ok")
    app.menu = False
    app.render()
    assert app.screen == "keys"
    assert _one(app.texts, "מפתחות ביטקוין")


def test_an_invalid_file_is_left_untouched():
    original = '{"kind": "notes", "language": "he"}\n'
    sdcard.mount_memory({"files": {"settings.json": original}})
    app = App()
    app.screen = "warning"
    app.render()
    assert sdcard.read_bytes("settings.json").decode("utf-8") == original
    assert app.language == "en"
    assert app.saved_language is None
    assert app.notice == "Could not save the language."
    assert "Could not save the language." in " ".join(item["text"] for item in app.texts)


def test_a_later_save_refuses_a_bad_kind_and_a_missing_file():
    sdcard.mount_memory({"files": {}})
    assert load_initial().saved_language == "en"
    sdcard.write_text("settings.json", json.dumps({"kind": "notes", "language": "en", "keep": 1}) + "\n")
    before = sdcard.read_bytes("settings.json")
    try:
        save_language("he")
    except Exception:
        pass
    else:
        raise AssertionError("a different kind was written")
    assert sdcard.read_bytes("settings.json") == before

    sdcard.delete_file("settings.json")
    try:
        save_language("he")
    except Exception:
        pass
    else:
        raise AssertionError("a missing file was created")
    assert not sdcard.file_exists("settings.json")


def test_settings_save_keeps_other_keys_and_refuses_a_missing_file():
    sdcard.mount_memory({"files": {}})
    app = App()
    app.screen = "warning"
    app.render()
    sdcard.write_text(
        "settings.json",
        json.dumps({"kind": KIND, "language": "en", "keep": "yes"}, indent=2) + "\n",
    )
    app.screen = "settings"
    app._act("dropdown-language")
    app._act("dropdown-pick-language-he")
    assert app.language == "he"
    assert _read_settings()["language"] == "en"
    app.render()
    assert _one(app.texts, "שפה:")
    app._act("save-settings")
    saved = _read_settings()
    assert saved["kind"] == KIND
    assert saved["language"] == "he"
    assert saved["keep"] == "yes"
    assert saved["highFeeLimitSats"] == 100_000
    assert app.notice == "Settings saved."
    app.render()
    assert _one(app.texts, "ההגדרות נשמרו.")

    sdcard.delete_file("settings.json")
    app.saved_language = "en"
    app.language = "he"
    set_language("he")
    app._act("save-settings")
    assert not sdcard.file_exists("settings.json")
    assert app.notice == "Could not save the settings."
    app.render()
    assert _one(app.texts, "שמירת ההגדרות נכשלה.")


def test_a_missing_fee_limit_stays_the_default_and_is_not_written_back():
    raw = json.dumps({"kind": KIND, "language": "he"}, indent=2) + "\n"
    sdcard.mount_memory({"files": {"settings.json": raw}})
    app = App()
    app.screen = "warning"
    app.render()
    assert sdcard.read_bytes("settings.json").decode("utf-8") == raw
    assert app.language == "he"
    assert app.high_fee_sats == 100_000
    assert app.saved_high_fee_sats == 100_000
    sdcard.write_text(
        "settings.json",
        json.dumps({"kind": KIND, "language": "en", "highFeeLimitSats": 250_000}) + "\n",
    )
    loaded = App()
    loaded.screen = "warning"
    loaded.render()
    assert loaded.high_fee_sats == 250_000
    assert loaded.saved_high_fee_sats == 250_000
    loaded.screen = "settings"
    loaded.render()
    assert _one(loaded.texts, "0.00250000")


def test_an_unusable_fee_limit_rejects_the_file_and_leaves_the_bytes():
    raw = json.dumps({"kind": KIND, "language": "he", "highFeeLimitSats": 1.5}) + "\n"
    sdcard.mount_memory({"files": {"settings.json": raw}})
    app = App()
    app.screen = "warning"
    app.render()
    assert sdcard.read_bytes("settings.json").decode("utf-8") == raw
    assert app.language == "en"
    assert app.saved_language is None
    assert app.high_fee_sats == 100_000
    assert app.notice == "Could not save the language."


def test_the_fee_limit_is_edited_as_btc_and_saved_as_sats():
    sdcard.mount_memory({"files": {}})
    app = App()
    app.screen = "warning"
    app.render()
    app.screen = "settings"
    app.menu = False
    image = app.render()
    assert image.size == (WIDTH, HEIGHT)
    assert max(item["box"][3] for item in app.texts) <= HEIGHT
    _inside(app.texts)
    number = _one(app.texts, "0.00100000")
    field = next(hit["box"] for hit in app.hits if hit["action"] == "edit-fee-limit")
    assert field[0] + 8 <= _box(number)[0] and _box(number)[2] <= field[2] - 8
    network = _one(app.texts, "Network:")
    assert _box(network)[1] > field[3] + 70
    assert not any(hit["action"] == "save-settings" for hit in app.hits)

    app._act("edit-fee-limit")
    assert app.screen == "fee-limit"
    assert app.fee_limit_text == "0.001"
    app.render()
    assert _one(app.texts, "0.001")
    assert any(hit["action"] == "fee-limit-key-." for hit in app.hits)
    _inside(app.texts)
    assert max(item["box"][3] for item in app.texts) <= HEIGHT
    for _ in range(5):
        app._act("fee-limit-key-backspace")
    assert app.fee_limit_text == ""
    for key in "0.002":
        app._act("fee-limit-key-" + key)
    assert app.fee_limit_text == "0.002"
    app._act("back")
    assert app.screen == "settings"
    assert app.high_fee_sats == 100_000

    app._act("edit-fee-limit")
    for _ in range(5):
        app._act("fee-limit-key-backspace")
    for key in "0.002":
        app._act("fee-limit-key-" + key)
    app._act("fee-limit-save")
    assert app.screen == "settings"
    assert app.high_fee_sats == 200_000
    app.render()
    assert _one(app.texts, "0.00200000")
    save = next(hit["box"] for hit in app.hits if hit["action"] == "save-settings")
    field = next(hit["box"] for hit in app.hits if hit["action"] == "edit-fee-limit")
    assert save[1] > field[3]
    assert _one(app.texts, "Network:")["box"][1] > save[3]
    app._act("save-settings")
    saved = _read_settings()
    assert saved["highFeeLimitSats"] == 200_000
    assert type(saved["highFeeLimitSats"]) is int
    assert saved["language"] == "en"
    app.render()
    assert not any(hit["action"] == "save-settings" for hit in app.hits)

    app._act("edit-fee-limit")
    app.fee_limit_text = ""
    for key in "21000000.00000000":
        app._type_fee_limit(key)
    assert app.fee_limit_text == "21000000.00000000"
    app._type_fee_limit("1")
    assert app.fee_limit_text == "21000000.00000000"
    app.fee_limit_text = "2100000"
    app._type_fee_limit("1")
    assert app.fee_limit_text == "2100000"
    app.fee_limit_text = "21000000"
    app._act("fee-limit-save")
    assert app.screen == "settings"
    assert app.high_fee_sats == 2_100_000_000_000_000
    app.render()
    shown = _one(app.texts, "21000000.00000000")
    assert _box(shown)[2] <= WIDTH - MARGIN


def test_a_fee_limit_that_does_not_fit_ends_with_one_ellipsis():
    from PIL import Image, ImageDraw

    draw = ImageDraw.Draw(Image.new("RGB", (40, 40)))
    face = font(32, mono=True)
    shown = fit_ellipsis(draw, "21000000.00000000", face, 80)
    assert shown.endswith(ELLIPSIS)
    assert shown.count(ELLIPSIS) == 1
    assert "..." not in shown
    assert draw.textlength(shown, font=face) <= 80


def test_the_hebrew_fee_limit_label_is_right_aligned():
    set_language("he")
    app = App()
    set_language("he")
    app.language = "he"
    app.screen = "settings"
    app.render()
    full = t("High-Fee Warning Limit (BTC):")
    parts = [item for item in app.texts if item["text"] and item["text"] in full]
    assert parts
    assert min(_box(item)[2] for item in parts) >= WIDTH - MARGIN - 8
    number = _one(app.texts, "0.00100000")
    field = next(hit["box"] for hit in app.hits if hit["action"] == "edit-fee-limit")
    assert _box(number)[0] < field[0] + 40
    assert max(item["box"][3] for item in app.texts) <= HEIGHT
    _inside(app.texts)


def test_no_card_stays_quiet_until_a_choice_fails_in_english():
    app = App()
    app.screen = "warning"
    app.render()
    assert app.language == "en"
    assert app.notice == ""
    app._act("dropdown-language")
    app._act("dropdown-pick-language-he")
    assert app.language == "he"
    assert app.notice == "Could not save the language."
    app.render()
    assert "Could not save the language." in " ".join(item["text"] for item in app.texts)
    assert _one(app.texts, "Choose Language:")


def test_a_hebrew_word_stays_in_visual_order_when_pillow_reorders():
    """Raqm would reverse a word that display() already put in visual order."""
    from PIL import Image, ImageDraw

    from bigsigner.ui.canvas import font

    face = font(48)
    shown = display("עברית")
    assert shown == "תירבע"

    def ink(text):
        image = Image.new("L", (400, 90), 0)
        ImageDraw.Draw(image).text((8, 8), text, font=face, fill=255)
        box = image.getbbox()
        assert box is not None
        return image.crop(box)

    word = ink(shown)
    width, height = word.size
    pixels = word.load()
    columns = [any(pixels[x, y] > 0 for y in range(height)) for x in range(width)]
    start = columns.index(True)
    end = start
    while end < width and columns[end]:
        end += 1
    left = word.crop((start, 0, end, height)).resize((20, 28))

    def score(char):
        sample = ink(char).resize((20, 28))
        return sum(
            (sample.getpixel((x, y)) > 0) == (left.getpixel((x, y)) > 0)
            for y in range(28)
            for x in range(20)
        )

    assert max("עברית", key=score) == "ת"


def test_a_mixed_hebrew_line_is_reordered_with_an_rtl_base_and_centered():
    set_language("he")
    logical = "שלום Transaction 12"
    shown = display(logical)
    assert shown == "Transaction 12 םולש"
    # A line that starts with a number would stay left-to-right under first-strong.
    numbered = "12 Transaction שלום"
    assert display(numbered) == "םולש Transaction 12"
    assert get_display(numbered) != display(numbered)

    frame = Frame()
    frame.clip_top = 0
    frame.text(logical, MARGIN, 40, size=32, width=WIDTH - 2 * MARGIN, align="center")
    mark = _one(frame.marks, logical)
    left, _top, right, _bottom = _box(mark)
    column_left = MARGIN
    column_right = WIDTH - MARGIN
    assert abs((left - column_left) - (column_right - right)) <= 3


def test_hebrew_alignment_keeps_the_chrome_and_moves_the_label():
    english = App()
    english.screen = "keys"
    english.render()
    english_plus = _box(_one(english.hits, "plus"))

    set_language("he")
    app = App()
    set_language("he")
    app.screen = "keys"
    app.render()
    label = next(item for item in app.texts if item["text"].startswith("לא נמצאו מפתחות"))
    assert _box(label)[2] >= WIDTH - MARGIN - 8
    title = _one(app.texts, "מפתחות ביטקוין")
    assert abs((_box(title)[0] + _box(title)[2]) / 2 - WIDTH / 2) <= 8
    assert _box(title)[0] >= 84
    english_title = _one(english.texts, "Bitcoin Keys")
    assert abs((_box(english_title)[0] + _box(english_title)[2]) / 2 - WIDTH / 2) <= 8
    menu_hit = next(hit for hit in app.hits if hit["action"] == "menu")
    assert _box(menu_hit)[0] == 0
    assert _box(menu_hit)[2] == 84
    assert _box(_one(app.hits, "plus")) == english_plus
    assert english_plus == [WIDTH - 24 - 94, HEIGHT - 28 - 94, WIDTH - 24, HEIGHT - 28]

    app.menu = True
    app.render()
    menu_label = _one(app.texts, "הגדרות")
    menu_row = next(hit for hit in app.hits if hit["action"] == "nav-settings")
    assert _box(menu_row)[0] == 0
    assert _box(menu_row)[2] == 320
    assert 280 <= _box(menu_label)[2] <= 300
    assert _box(menu_label)[0] > 40
    gpg_label = _one(app.texts, "GPG")
    assert 280 <= _box(gpg_label)[2] <= 300
    assert _box(gpg_label)[0] > 40

    app.menu = False
    app.add_menu = True
    app.render()
    scan = _one(app.texts, "סריקת קוד QR")
    icon_left = (WIDTH - 24) - 18 - BODY_SIZE
    assert _box(scan)[2] < icon_left
    assert abs(_box(scan)[2] - (icon_left - 12)) <= 6


def test_hebrew_screens_and_glossary_buttons_stay_inside_the_panel():
    set_language("he")
    app = App()
    set_language("he")
    app.language = "he"
    app.screen = "settings"
    app.render()
    _inside(app.texts)
    assert _one(app.hits, "שמירה לכרטיס זכרון נשלף")
    save = _one(app.texts, "שמירה לכרטיס זכרון נשלף")
    assert _box(save)[2] <= WIDTH - MARGIN

    app.menu = True
    app.render()
    _inside(app.texts)
    for label in ("מפתחות ביטקוין", "ארנקי ביטקוין", "קבצים", "אודות"):
        assert _box(_one(app.texts, label))[2] <= 320
    settings_labels = [item for item in app.texts if item["text"] == "הגדרות"]
    assert settings_labels
    assert any(_box(item)[2] <= 320 and _box(item)[0] > 40 for item in settings_labels)

    app.menu = False
    app.screen = "keys"
    app.add_menu = True
    app.render()
    _inside(app.texts)
    for label in ("הזנת מילות מפתח", "סריקת קוד QR", "טעינה מקובץ", "מילות מפתח חדשות"):
        item = _one(app.texts, label)
        assert _box(item)[2] <= WIDTH - 24

    frame = Frame()
    frame.button(HEADER + 24, "Sign Transaction", "sign")
    frame.button(HEADER + 160, "Scan QR Code", "scan", icon=Icons.CAMERA, awesome=True)
    _inside(frame.marks)
    signed = [item for item in frame.marks if item["text"]]
    assert signed
    for item in signed:
        assert MARGIN <= _box(item)[0] and _box(item)[2] <= WIDTH - MARGIN
    assert t("Sign Transaction") == "חתימה על פקודת העברה"


WORDS = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about".split()


def test_the_shoulder_warning_is_translated_and_right_aligned():
    set_language("he")
    app = App()
    set_language("he")
    app.language = "he"
    app.screen = "key"
    app.confirm = "show-seed"
    app.render()
    warning = next(item for item in app.texts if item["text"].startswith("נא לוודא"))
    dialog = next(hit["box"] for hit in app.hits if hit["label"] == "dialog")
    assert _box(warning)[2] >= dialog[2] - 28
    assert _box(warning)[0] > dialog[0] + 40


def test_the_network_sentence_is_hebrew_and_the_chevron_follows_the_value():
    set_language("he")
    app = App()
    set_language("he")
    app.language = "he"
    app.screen = "settings"
    image = app.render()
    full = t("Switching network removes xpubs and wallets. Seeds stay in memory.")
    assert full == "מעבר רשת מסיר מפתחות ציבוריים מורחבים וארנקים. מילות המפתח נשארות בזיכרון."
    sentence = [item for item in app.texts if item["text"] and item["text"] in full]
    assert sentence
    assert min(item["box"][2] for item in sentence) >= WIDTH - MARGIN - 8
    network = next(item for item in app.texts if item["text"] == "רשת:")
    assert _box(network)[2] >= WIDTH - MARGIN - 8
    assert next(hit for hit in app.hits if hit["action"] == "dropdown-network")["label"] == "mainnet"
    hebrew_value = _one(app.texts, "עברית")
    language_field = next(hit["box"] for hit in app.hits if hit["action"] == "dropdown-language")
    network_field = next(hit["box"] for hit in app.hits if hit["action"] == "dropdown-network")
    assert _box(hebrew_value)[2] > language_field[2] - 28
    assert _box(hebrew_value)[0] > language_field[0] + 52
    language_mid = (language_field[1] + language_field[3]) // 2
    network_mid = (network_field[1] + network_field[3]) // 2
    assert _near_ink(image, language_field[0] + 36, language_mid)
    assert not _near_ink(image, language_field[2] - 8, language_mid, radius=4)
    assert _near_ink(image, network_field[0] + 40, network_mid)
    assert _near_ink(image, network_field[2] - 36, network_mid)
    assert not _near_ink(image, network_field[0] + 8, network_mid, radius=4)


def test_storage_usage_uses_the_hebrew_labels():
    set_language("he")
    sdcard.mount_memory({"files": {}})
    app = App()
    set_language("he")
    app._act("nav-filesystem")
    app._act("storage-temporary")
    app.render()
    usage = next(item for item in app.texts if item["text"].startswith("בשימוש:"))
    assert "פנוי:" in usage["text"]
    assert "\u202a" in usage["text"]
    shown = display(usage["text"])
    assert shown.endswith(display("בשימוש:"))
    assert shown.startswith("64.0 MiB")
    assert _box(usage)[2] >= WIDTH - MARGIN - 4
    assert _box(usage)[0] >= MARGIN - 4
    path = _one(app.texts, "/")
    assert abs(_box(path)[0] - MARGIN) <= 4


def test_empty_wallet_and_key_lists_are_translated():
    set_language("he")
    app = App()
    set_language("he")
    app.screen = "wallets"
    app.render()
    wallets = next(item for item in app.texts if item["text"].startswith("אין עדיין ארנקים"))
    assert _box(wallets)[2] >= WIDTH - MARGIN - 8
    app.screen = "keys"
    app.render()
    assert any(item["text"].startswith("לא נמצאו מפתחות") for item in app.texts)


def test_the_seed_key_screen_uses_the_seed_key_wording():
    set_language("he")
    assert t("Show") == "הצגה"
    assert t("Delete Seed") == "מחיקת מפתח מילים"
    assert t("Seeds") == "מפתחות מילים"
    assert t("Bitcoin Seed Raw Entropy (BIP-85)") == "אנטרופיה ממילות מפתח (BIP-85)"
    assert t("Load Key from File") == "טעינת מפתח מקובץ"
    assert t("Load Key from QR Code") == "טעינת מפתח מקוד QR"
    assert t("Derive Key from Bitcoin Seed (BIP-85)") == "גזירת מפתח ממילות מפתח (BIP-85)"
    assert t("Entropy was added to the OS.") == "האקראיות נוספה למערכת ההפעלה."
    assert t("GPG keys stay in RAM and are cleared when the power is off.") == (
        "מפתחות GPG נשארים בזכרון המהיר ונמחקים עם ניתוק החשמל."
    )
    assert t("Point the camera at a picture that contains many varied, random details, not just plain surfaces.") == (
        "יש לכוון את המצלמה לתמונה שמכילה הרבה פרטים מגוונים ואקראיים, ולא סתם משטחים חלקים."
    )
    assert t("This capture makes a 24-word seed. The same scene on another device will create a different seed.") == (
        "צילום זה יוצר 24 מילות מפתח. אותה סצנה במכשיר אחר תייצר מילות מפתח שונות."
    )
    assert t("This capture makes a 12-word seed. The same scene on another device will create a different seed.") == (
        "צילום זה יוצר 12 מילות מפתח. אותה סצנה במכשיר אחר תייצר מילות מפתח שונות."
    )
    assert t("12 Words") == "12 מילים"
    assert t("18 Words") == "18 מילים"
    assert t("24 Words") == "24 מילים"
    assert t("12 Words Seed") == "מכיל 12 מילות מפתח"
    assert t("24 Words Seed + Passphrase2") == "מכיל 24 מילות מפתח + ביטוי סודי נוסף 2"
    assert t("Word 3 of 24") == "מילה 3 מתוך 24"

    set_language("he")
    app = App()
    set_language("he")
    added = app.session.add_mnemonic(WORDS)
    app.screen = "key"
    app.selected_fp = added["fingerprint"]
    app.render()
    _inside(app.texts)
    assert _one(app.texts, "מפתח מילים")
    label = _one(app.texts, "מילה ראשונה:")
    word = _one(app.texts, "abandon")
    assert _box(word)[2] <= _box(label)[0]
    assert _box(label)[2] >= WIDTH - MARGIN - 48
    assert _one(app.texts, "מכיל 12 מילות מפתח")
    assert any(item["text"] == "ללא ביטוי סודי נוסף" for item in app.texts)
    assert _one(app.hits, "הצגה")
    assert _one(app.hits, "ייצוא")
    assert _one(app.hits, "גזירת מפתח ציבורי מורחב")
    assert _one(app.hits, "יצירת עותק של מפתח המילים עם ביטוי סודי נוסף")
    signed = [item["text"] for item in app.texts]
    assert any("גזירת תת-מפתח מילים לפי BIP85" in item or item.startswith("גזירת תת-מפתח") for item in signed)
    assert _one(app.hits, "מחיקת מפתח מילים")

    app.screen = "keys"
    app.render()
    assert _one(app.texts, "מפתחות מילים")

    app.screen = "seed-backup"
    app.render()
    heading = _one(app.texts, "אזהרה")
    assert abs((_box(heading)[0] + _box(heading)[2]) / 2 - WIDTH / 2) <= 8
    body = next(item for item in app.texts if item["text"].startswith("גיבוי מילות מפתח צריך"))
    assert _box(body)[2] >= WIDTH - MARGIN - 4

    app.screen = "derive-type"
    app.render()
    _inside(app.texts)
    assert _one(app.hits, "מפתח סגוויט-טבעי חד-חתימה")
    assert _one(app.hits, "מפתח סגוויט-טבעי רב-חתימות")
    assert _one(app.hits, "מפתח טאפרוט חד-חתימה")

    app.screen = "key"
    app._act("show-seed")
    app._act("confirm-yes")
    app.render()
    count = _one(app.texts, "12 מילים")
    assert abs((_box(count)[0] + _box(count)[2]) / 2 - WIDTH / 2) <= 8


def test_remaining_screens_and_popups_are_hebrew():
    set_language("he")
    assert t("Scan Address") == "סריקת כתובת"
    assert t("Load a seed before deriving entropy.") == "יש לטעון מילות מפתח לפני גזירת אנטרופיה."
    assert t("No BIP39 word matches this.") == "אין מילה תואמת ברשימת BIP39."
    assert t("Dice 12/50") == "קובייה 12/50"
    assert t("Coins 40/128") == "מטבעות 40/128"
    assert t("2 of 3 must sign") == "2-מתוך-3 לחתימה"
    assert t("2-of-3 " + t("Native-Segwit")) == "2-מתוך-3 סגוויט-טבעי"
    assert t("Spending from Wallet:") == "הוצאה מארנק:"
    signed = "Already signed by key Grateful Ivory Impala 0A"
    assert t(signed) == "הפקודה כבר נחתמה במפתח Grateful Ivory Impala 0A"
    lock_note = (
        "Modern wallets often set a block-height locktime close to the current block height, "
        "in order to discourage miners from rewriting recent blocks (a.k.a. reorgs). "
        "If you did not set a custom locktime and you want to broadcast this transaction right away, "
        "check that the current block height is above 159408."
    )
    assert t(lock_note) == (
        "ארנקים מודרניים קובעים לעיתים קרובות נעילת זמן לפי גובה בלוק, "
        "קרוב לגובה הבלוק הנוכחי, כדי להרתיע כורים מלשכתב בלוקים אחרונים (כלומר reorgs). "
        "אם לא נקבעה נעילת זמן מותאמת אישית ויש לשדר את פקודת ההעברה מיד, "
        "יש לבדוק שגובה הבלוק הנוכחי מעל 159408."
    )
    assert t("2-of-2 42c649e1,73c5da0a") == "2-מתוך-2 42c649e1,73c5da0a"
    assert t(f"{t('Type:')} 2-of-2 {t('Taproot')}") == "סוג: 2-מתוך-2 טאפרוט"
    named = t(
        'Wallet "2-of-3 aa,bb" was already loaded. '
        "This descriptor points to account-index 0 (default)."
    )
    assert "2-מתוך-3" in named and "2-of-3" not in named
    assert "2-מתוך-3" in t(
        "Some inputs have no signatures. 2 signatures are required to complete this 2-of-3 transaction."
    )
    assert "2-מתוך-3" in t(
        "Each input already has 1 signature. 1 additional signature is required to complete this 2-of-3 wallet."
    )
    assert "2-מתוך-2" in t(
        "Verify on the other hardware wallet that it participates in a multisig of exactly 2-of-2, "
        "and its first Receive Address is:"
    )
    assert t(
        "This is a compact seed, not a wallet descriptor. "
        "Scan the QR code, or load the file, on the Bitcoin Keys screen, not the Bitcoin Wallets screen."
    ) == (
        "אלה מילות מפתח דחוסות, לא מתאר ארנק. "
        "יש לסרוק את קוד ה-QR, או לטעון את הקובץ, במסך מפתחות ביטקוין ולא במסך ארנקי ביטקוין."
    )
    assert t("This is a numeric seed, not an address.") == "אלה מילות מפתח מספריות, לא כתובת."
    assert t("This is a binary PSBT, not a seed, a key expression, or a wallet descriptor.") == (
        "זה PSBT בינארי, לא מילות מפתח, ביטוי מפתח או מתאר ארנק."
    )
    assert t("This is a legacy address, not a bc1 address.") == "זו כתובת מסוג ישן, לא כתובת \u202abc1\u202c."
    assert t("This is a wrapped SegWit address, not a tb1 address.") == (
        "זו כתובת סגוויט עטוף, לא כתובת \u202atb1\u202c."
    )
    assert t("This is a sign-message command, not a PSBT.") == "זו פקודת חתימה על הודעה, לא PSBT."
    assert t("This is a seed, not a message signing command.") == "אלה מילות מפתח, לא פקודת חתימה על הודעה."
    assert t("That QR code is not a seed, key expression or wallet descriptor.") == (
        "קוד QR זה אינו מילות מפתח, ביטוי מפתח או מתאר ארנק."
    )
    assert t("That file is not a wallet descriptor.") == "קובץ זה אינו מתאר ארנק."
    assert t("That QR code is a transaction, not a key.") == "קוד QR זה הוא פקודת העברה, לא מפתח."
    assert t("That file is empty.") == "קובץ זה ריק."
    assert t("That QR code could not be read.") == "לא ניתן היה לקרוא את קוד ה-QR."
    assert t("That file is one part of a sequence. Scan every part with the camera.") == (
        "קובץ זה הוא חלק אחד מרצף. יש לסרוק את כל החלקים במצלמה."
    )
    assert t("This is a seed, not a wallet descriptor.") == "אלה מילות מפתח, לא מתאר ארנק."
    assert t("This is a singlesig wallet descriptor. Do you want to load both the wallet and the key, or only the key?").startswith(
        "זה מתאר ארנק חד-חתימה"
    )
    assert t("Encryption") == "הצפנה"
    assert t('Delete "notes.txt"?') == 'למחוק את "\u202anotes.txt\u202c"?'
    assert t("The wallet was added successfully.") == "הארנק נוסף בהצלחה."
    assert t("Address found in Receive addresses: #120") == "הכתובת נמצאה בכתובות קבלה: #120"
    assert t("Search 0-99") == "חיפוש 0–99"
    assert t("Sequence:") == "רצף:"
    assert t("A transaction with more than 100 inputs is not supported by this hardware wallet.").startswith("פקודת העברה")
    assert "אינו נתמך" in t("A transaction with no inputs is not supported by this hardware wallet.")
    note = t(
        "Different wallets may display the key expression in different formats. "
        "fingerprint (aabbccdd) is not displayed, as long as the wallet does not show a different fingerprint."
    )
    assert "aabbccdd" in note
    assert note.startswith("ארנקים שונים")
    assert t("Write these words down. They stay in memory only until the device is turned off.") == (
        "יש לרשום את מילות המפתח האלה. הן נשארות בזיכרון רק עד כיבוי המכשיר."
    )
    assert t("Error loading key") == "שגיאה בטעינת מפתח"
    assert t("The fee rate is above 200 sat/vB.") == "שער העמלה גבוה מ-200 sat/vB."
    assert t("The file could not be signed.") == "לא ניתן היה לחתום על הקובץ."
    assert t("Checking input 2 of 4") == "בדיקת קלט 2 מתוך 4"
    assert t("Receive Address 5") == "כתובת קבלה 5"
    assert t("Change Address 100\u2026") == "כתובת עודף 100\u2026"
    assert t("Receive Address #3") == "כתובת קבלה #3"
    assert t("Brightness") == "בהירות"
    assert t("Descriptor") == "מתאר ארנק"
    assert t("Descriptor:") == "מתאר ארנק:"
    assert t("success (0)") == "הצלחה (0)"
    written = t('The encrypted file "notes.txt" was written.')
    assert "notes.txt" in written
    assert written.startswith("הקובץ המוצפן")
    joined = translate_notice(
        "The seed was added successfully. External keys derived from this seed were removed. "
        "Another wallet may not reproduce this passphrase."
    )
    assert joined.startswith("מילות המפתח נוספו בהצלחה.")
    assert "הוסרו" in joined
    assert "ארנק אחר" in joined


def test_seed_entry_placeholder_checksum_and_ok_are_hebrew():
    set_language("he")
    assert t("Type a seed word") == "נא להזין מילות מפתח"
    assert t("The next word has to match the checksum") == "המילה הבאה חייבת להיות מילת ביקורת"
    assert t("OK") == "אישור"
    app = App()
    set_language("he")
    app.screen = "seed"
    app.render()
    placeholder = _one(app.texts, "נא להזין מילות מפתח")
    assert _box(placeholder)[0] >= MARGIN
    assert _box(placeholder)[2] >= WIDTH - MARGIN - 24
    app.seed_length = 12
    app.seed_words = WORDS[:11]
    app.render()
    note = next(item for item in app.texts if item["text"].startswith("המילה הבאה"))
    assert _box(note)[2] >= WIDTH - MARGIN - 4
    app.screen = "load-error"
    app.render()
    assert _one(app.hits, "אישור")["action"] == "load-error-ok"


def test_the_backup_paragraph_and_progress_status_are_hebrew():
    set_language("he")
    app = App()
    set_language("he")
    app.pending_mnemonic = " ".join(WORDS)
    app.screen = "entropy"
    app.render()
    intro = [item for item in app.texts if item["text"].startswith("יש לרשום")]
    assert intro
    intro_bottom = max(item["box"][3] for item in intro)
    assert intro_bottom > HEADER
    assert min(item["box"][2] for item in intro) >= WIDTH - MARGIN - 8
    app.screen = "psbt-progress"
    app.psbt_progress_text = "Checking input 2 of 4"
    app.render()
    status = next(item for item in app.texts if item["text"].startswith("בדיקת קלט"))
    assert abs((_box(status)[0] + _box(status)[2]) / 2 - WIDTH / 2) <= 8
    assert _box(status)[3] < HEIGHT - 138
    app.screen = "fs-burn-progress"
    app.fs.burn_status = "Copying the image\u2026"
    app.render()
    copying = next(item for item in app.texts if item["text"].startswith("העתקת התמונה"))
    assert abs((_box(copying)[0] + _box(copying)[2]) / 2 - WIDTH / 2) <= 8
    assert _box(copying)[3] < HEIGHT - 138


def test_bip85_primary_key_fields_are_hebrew_and_stay_on_the_page():
    set_language("he")
    app = App()
    set_language("he")
    app.screen = "gpg-bip85-details"
    app.render()
    for label in ("שם", "שדה חובה", "אימייל", "שדה רשות", "ללא תפוגה"):
        assert _one(app.texts, label)
    created = [item for item in app.texts if item["text"].startswith("זמן היצירה")]
    assert created
    assert any("2009-01-03 18:15:05 UTC" in item["text"] for item in app.texts)
    assert any(item["text"].startswith("עפ״י BIP-85") for item in app.texts)
    for item in created:
        assert MARGIN - 2 <= _box(item)[0] and _box(item)[2] <= WIDTH - MARGIN + 2
    required = _one(app.texts, "שדה חובה")
    assert _box(required)[0] >= MARGIN
    assert _box(required)[2] <= WIDTH - MARGIN
    assert _box(required)[2] >= WIDTH - MARGIN - 28
    app.gpg.bip85_name = "Ada"
    app.render()
    for item in list(app.texts) + list(app.hits):
        left, _top, right, bottom = _box(item)
        assert 0 <= left <= right <= WIDTH, item.get("text") or item.get("label")
        assert bottom <= HEIGHT, item.get("text") or item.get("label")
    assert _one(app.hits, "יצירת מפתח")["action"] == "gpg-bip85-create"
    app.gpg.bip85_field = "email"
    app.screen = "gpg-bip85-text"
    app.render()
    title = _one(app.texts, "אימייל")
    assert abs((_box(title)[0] + _box(title)[2]) / 2 - WIDTH / 2) <= 8
    optional = _one(app.texts, "שדה רשות")
    assert MARGIN <= _box(optional)[0] and _box(optional)[2] <= WIDTH - MARGIN
    app.gpg.bip85_field = "name"
    app.render()
    assert abs((_box(_one(app.texts, "שם"))[0] + _box(_one(app.texts, "שם"))[2]) / 2 - WIDTH / 2) <= 8
    required = _one(app.texts, "שדה חובה")
    assert MARGIN <= _box(required)[0] and _box(required)[2] <= WIDTH - MARGIN


def test_zoom_direction_buttons_are_hebrew_and_stay_inside():
    set_language("he")
    app = App()
    set_language("he")
    app.qr_text = "hello"
    app.qr_kind = "plain"
    app.qr_zoom = (1, 1)
    app.screen = "qr"
    app.render()
    buttons = {
        "למעלה": "zoom-up",
        "שמאל": "zoom-left",
        "ימין": "zoom-right",
        "למטה": "zoom-down",
    }
    boxes = {}
    for label, action in buttons.items():
        text = _one(app.texts, label)
        hit = _one(app.hits, label)
        assert hit["action"] == action
        left, top, right, bottom = _box(text)
        box = _box(hit)
        boxes[label] = box
        assert box[0] <= left and right <= box[2], label
        assert box[1] <= top and bottom <= box[3], label
    assert boxes["שמאל"][2] < boxes["ימין"][0]
    assert boxes["למעלה"][3] < boxes["למטה"][1]


def test_the_time_screen_title_and_note_are_hebrew():
    set_language("he")
    assert t(
        "Some GPG signatures and keys expire. Enter the current date to ensure it can be verified correctly. "
        "The air-gapped device does not have a synchronized clock of its own."
    ).startswith("חלק מחתימות ומפתחות GPG פוקעים. יש להזין את התאריך הנוכחי")
    assert "שעון מסונכרן משלו" in t(
        "This time is recorded in the new subkey as its creation time. "
        "The air-gapped device does not have a synchronized clock of its own."
    )
    assert t(
        "This time is recorded in the signature as its creation time. "
        "The air-gapped device does not have a synchronized clock of its own."
    ).startswith("זמן זה נרשם בחתימה כזמן היצירה שלה.")
    app = App()
    set_language("he")
    screens = (
        ("date", "gpg-date", "המשך"),
        ("subkey", "gpg-subkey-time", "הוספת מפתח משנה"),
        ("sign", "gpg-sign-time", "חתימה על קובץ"),
        ("encrypt", "gpg-encrypt-time", "הצפנה"),
    )
    for clock, screen, button_label in screens:
        app.gpg.clock = clock
        app.screen = screen
        app.render()
        button = _one(app.hits, button_label)
        for item in app.texts:
            left, _top, right, bottom = _box(item)
            assert MARGIN - 4 <= left and right <= WIDTH - MARGIN + 4, item["text"]
            assert bottom <= HEIGHT, item["text"]
            if item["text"] != button_label:
                assert bottom <= _box(button)[1], item["text"]
    app.gpg.clock = "sign"
    app.screen = "gpg-sign-time"
    app.render()
    title = _one(app.texts, "תאריך")
    assert abs((_box(title)[0] + _box(title)[2]) / 2 - WIDTH / 2) <= 8
    assert any(item["text"] == "13" for item in app.texts)
    assert any(item["text"] == "30" for item in app.texts)


def test_date_field_names_are_hebrew_and_stay_between_the_steppers():
    set_language("he")
    assert t("Year: ") == "שנה: "
    assert t("Month: ") == "חודש: "
    assert t("Day: ") == "יום: "
    assert t("Hour: ") == "שעה: "
    assert t("Minute: ") == "דקה: "
    assert t("Set Minute") == "קביעת דקה"
    assert t("Hour (UTC): 0 to 23.").startswith("שעה ")
    assert "0" in t("Hour (UTC): 0 to 23.") and "23" in t("Hour (UTC): 0 to 23.") and "עד" in t("Hour (UTC): 0 to 23.")
    assert t("Year must be between 1970 and 9999.").startswith("יש להזין שנה בין ")
    app = App()
    set_language("he")
    app.gpg.clock = "sign"
    app.screen = "gpg-sign-time"
    app.render()
    steppers = [hit for hit in app.hits if hit["action"].startswith("gpg-date-step:")]
    for word in ("שנה: ", "חודש: ", "יום: ", "שעה: ", "דקה: "):
        item = _one(app.texts, word)
        left, top, right, _bottom = _box(item)
        row = [hit for hit in steppers if _box(hit)[1] <= top and top <= _box(hit)[3]]
        assert len(row) == 2, word
        minus, plus = sorted(row, key=lambda hit: _box(hit)[0])
        assert _box(minus)[2] < left and right < _box(plus)[0], word
    app.gpg.edit_field = "minute"
    app.screen = "gpg-number"
    app.render()
    title = _one(app.texts, "קביעת דקה")
    assert abs((_box(title)[0] + _box(title)[2]) / 2 - WIDTH / 2) <= 8
    hint = next(item for item in app.texts if item["text"].startswith("דקה"))
    assert "59" in hint["text"]
    assert MARGIN - 4 <= _box(hint)[0] and _box(hint)[2] <= WIDTH - MARGIN + 4


def test_the_nonzero_account_note_is_hebrew():
    from test_wallets_menu import _two_seed_multisig

    set_language("he")
    english = "Non-zero account index - make sure you have a backup."
    hebrew = "אינדקס חשבון שאינו אפס - כדאי לוודא שקיים גיבוי."
    assert t(english) == hebrew
    app = _two_seed_multisig()
    set_language("he")
    wallet = app.session.wallets[0]
    app.session.set_account(0, wallet.fingerprints[0], 1)
    app.render()
    body = " ".join(item["text"] for item in app.texts)
    assert "אינדקס חשבון שאינו אפס" in body
    assert "כדאי לוודא שקיים גיבוי" in body
    lines = [item for item in app.texts if "אינדקס חשבון" in item["text"] or item["text"].startswith("כדאי")]
    assert lines
    for item in lines:
        left, _top, right, bottom = _box(item)
        assert MARGIN <= left and right <= WIDTH - MARGIN, item["text"]
        assert bottom <= HEIGHT


def test_already_loaded_wallet_keys_are_hebrew_and_stay_on_the_page():
    from test_domain import ABANDON, LEGAL, expression
    from test_wallet_import import _multisig, _single

    set_language("he")
    expected = {
        "All of the multisig wallet's 2 keys were already loaded: 2 seed keys.": (
            "כל 2 המפתחות של הארנק הרב-חתימות כבר היו טעונים: 2 מפתחות מילים."
        ),
        "All of the multisig wallet's 2 keys were already loaded: 2 external keys.": (
            "כל 2 המפתחות של הארנק הרב-חתימות כבר היו טעונים: 2 מפתחות חיצוניים."
        ),
        "All of the singlesig wallet's 3 keys were already loaded: 1 seed key and 2 external keys.": (
            "כל 3 המפתחות של הארנק החד-חתימה כבר היו טעונים: מפתח מילים אחד ו-2 מפתחות חיצוניים."
        ),
        "1 of the multisig wallet's 2 keys was already loaded: a seed key.": (
            "1 מתוך 2 המפתחות של הארנק הרב-חתימות כבר היה טעון: מפתח מילים."
        ),
        "1 of the multisig wallet's 2 keys was already loaded: an external key.": (
            "1 מתוך 2 המפתחות של הארנק הרב-חתימות כבר היה טעון: מפתח חיצוני."
        ),
        "2 of the multisig wallet's 3 keys were already loaded: 1 seed key and 1 external key.": (
            "2 מתוך 3 המפתחות של הארנק הרב-חתימות כבר היו טעונים: מפתח מילים אחד ומפתח חיצוני אחד."
        ),
        "3 of the multisig wallet's 7 keys were already loaded: 1 seed key and 2 external keys.": (
            "3 מתוך 7 המפתחות של הארנק הרב-חתימות כבר היו טעונים: מפתח מילים אחד ו-2 מפתחות חיצוניים."
        ),
        "The singlesig wallet's key was already loaded: a seed key.": (
            "המפתח של הארנק החד-חתימה כבר היה טעון: מפתח מילים."
        ),
        "The singlesig wallet's key was already loaded: an external key.": (
            "המפתח של הארנק החד-חתימה כבר היה טעון: מפתח חיצוני."
        ),
        "The multisig wallet's key was already loaded: a seed key.": (
            "המפתח של הארנק הרב-חתימות כבר היה טעון: מפתח מילים."
        ),
        "Extended Public Key Details 1/2": "פרטי מפתח ציבורי מורחב 1/2",
    }
    for english, hebrew in expected.items():
        assert t(english) == hebrew

    first = expression(ABANDON, "m/48h/0h/0h/2h")
    second = expression(LEGAL, "m/48h/0h/0h/2h")
    loaded = App()
    set_language("he")
    loaded.session.add_mnemonic(ABANDON.split())
    loaded.session.add_mnemonic(LEGAL.split())
    loaded.screen = "scan"
    loaded.scan_kind = "descriptor"
    loaded.accept_qr(_multisig(first, second))
    loaded.render()
    body = " ".join(item["text"] for item in loaded.texts)
    assert "כל 2 המפתחות" in body
    assert "2 מפתחות מילים" in body
    assert _one(loaded.hits, "המשך")["action"] == "external-known"
    _page(loaded)

    partial = App()
    set_language("he")
    partial.session.add_mnemonic(ABANDON.split())
    partial.screen = "scan"
    partial.scan_kind = "descriptor"
    partial.accept_qr(_multisig(first, second))
    partial.render()
    partial_body = " ".join(item["text"] for item in partial.texts)
    assert "1 מתוך 2 המפתחות" in partial_body
    assert "מפתח מילים" in partial_body
    assert "עומד להיטען מפתח חיצוני אחד" in partial_body
    _page(partial)

    single = App()
    set_language("he")
    single.session.add_mnemonic(ABANDON.split())
    single.screen = "scan"
    single.scan_kind = "descriptor"
    single.accept_qr(_single(expression(ABANDON, "m/84h/0h/0h")))
    single.render()
    single_body = " ".join(item["text"] for item in single.texts)
    assert "המפתח של הארנק החד-חתימה" in single_body
    assert "מפתח מילים" in single_body
    _page(single)


def test_a_long_already_signed_note_stays_hebrew():
    from bigsigner.ui.canvas import TITLE_SIZE, Frame
    from bigsigner.ui.psbt_screen import _wrapped_center

    set_language("he")
    frame = Frame()
    for name in ("Flag Fuchsia Dolphin E1", "Grateful Ivory Impala 0A"):
        frame.marks.clear()
        _wrapped_center(frame, f"Already signed by key {name}", HEADER + 16, True, 0, TITLE_SIZE, (0, 0, 0))
        body = " ".join(item["text"] for item in frame.marks)
        assert "הפקודה כבר נחתמה במפתח" in body
        assert "Already signed by key" not in body
        assert name in body
        for item in frame.marks:
            left, _top, right, bottom = _box(item)
            assert MARGIN - 4 <= left and right <= WIDTH - MARGIN + 4, item["text"]
            assert bottom <= HEIGHT


def _page(app):
    for item in list(app.texts) + list(app.hits):
        left, top, right, bottom = _box(item)
        assert 0 <= left <= right <= WIDTH, item.get("text") or item.get("label")
        assert bottom <= HEIGHT, item.get("text") or item.get("label")
        if top >= HEADER:
            assert MARGIN - 4 <= left and right <= WIDTH - MARGIN + 4, item.get("text") or item.get("label")
