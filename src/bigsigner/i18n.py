"""UI strings for each language, and visual order for Hebrew.

Each file in ``resources/bigsigner-translations`` is one language, named by its
code. The catalog matches a whole label. A sentence that is not listed stays
in English. User content is not passed through ``t`` or ``display``.
"""

import json
import re
from collections.abc import Callable
from contextlib import contextmanager
from pathlib import Path

from .bidi import get_display

_TRANSLATIONS = Path(__file__).resolve().parent / "resources" / "bigsigner-translations"


def _load_catalogs() -> dict[str, dict[str, str]]:
    catalogs: dict[str, dict[str, str]] = {}
    for path in sorted(_TRANSLATIONS.glob("*.json")):
        catalogs[path.stem] = json.loads(path.read_text(encoding="utf-8"))
    return catalogs


_CATALOG = _load_catalogs()
_language = "en"
_COUNT_WORDS_SEED = re.compile(r"^Words Seed(?: \+ Passphrase(\d+))?$")
_COUNT_PSBT = re.compile(r"^(Input|Inputs|Output|Outputs|Change Output|Change Outputs)$")
_COUNT_MUST_SIGN = re.compile(r"^of (\d+) must sign$")
_COUNT_DURATION = re.compile(
    r"^(?:blocks?|hours?|minutes?|seconds?)"
    r"(?:, \d+ (?:hours?|minutes?|seconds?))*$"
)
_WORD_PROGRESS = re.compile(r"^Word (\d+) of (\d+)$")
_SEED_PASS = re.compile(r"^(.+\u2026) \+ Passphrase(\d+)$")
_INPUT_NUMBER = re.compile(r"^Input #(\d+)$")
_CONFIRMED_ON = re.compile(r"^Confirmed On (\d+) Other Hardware Wallets$")
_LOAD_KEYS = re.compile(
    r"^You are about to load (\d+) external keys for a MultiSig wallet\. "
    r"Your co-signers must verify on their hardware wallets one of the following:$"
)
_VERIFY_ONE = re.compile(
    r"^Verify on the other hardware wallet that it participates in a multisig of exactly "
    r"(\d+)-of-(\d+), and its first Receive Address is:$"
)
_CAMERA_SEED = re.compile(
    r"^This capture makes a (\d+)-word seed\. The same scene on another device will create a different seed\.$"
)
_VERIFY_ALL = re.compile(
    r"^Verify on all (\d+) other hardware wallets that they participate in a multisig of exactly "
    r"(\d+)-of-(\d+), and their first Receive Address is:$"
)
_DICE = re.compile(r"^Dice (\d+)/(\d+)$")
_COINS = re.compile(r"^Coins (\d+)/(\d+)$")
_DELETE_NAMED = re.compile(r'^Delete "(.*)"\?$')
_REPLACE_NAMED = re.compile(r'^Replace "(.*)"\?$')
_SAVED = re.compile(r"^Saved (.+)\.$")
_MULTISIG_LIMIT = re.compile(r"^A multisig wallet can have at most (\d+) keys\.$")
_SELECT_KEYS = re.compile(r"^Select at least (\d+) keys\.$")
_INDEX_RANGE = re.compile(r"^The index must be between 0 and (\d+)\.$")
_DATE_WORD = {"Year": "שנה", "Month": "חודש", "Day": "יום", "Hour": "שעה", "Minute": "דקה"}
_DATE_UTC = re.compile(r"^(Year|Month|Day|Hour|Minute) \(UTC\): (\d+) to (\d+)\.$")
_DATE_LIMIT = re.compile(r"^(Year|Month|Day|Hour|Minute) must be between (\d+) and (\d+)\.$")
_KNOWN_ALL = re.compile(
    r"^All of the (multisig|singlesig) wallet's (\d+) keys were already loaded: (.+)\.$"
)
_KNOWN_SOME = re.compile(
    r"^(\d+) of the (multisig|singlesig) wallet's (\d+) keys (?:was|were) already loaded: (.+)\.$"
)
_KNOWN_THE = re.compile(
    r"^The (multisig|singlesig) wallet's key was already loaded: (.+)\.$"
)
_KIND_BOTH = re.compile(r"^(\d+) seed keys? and (\d+) external keys?$")
_KIND_SEED = re.compile(r"^(?:a seed key|(\d+) seed keys?)$")
_KIND_EXT = re.compile(r"^(?:an external key|(\d+) external keys?)$")
_DETAILS_COUNT = re.compile(r"^Extended Public Key Details (\d+)/(\d+)$")
_NETWORK_SWITCH = re.compile(
    r"^You are switching to ([^,]+), a network intended for developers\. "
    r"You will not receive or send real Bitcoin\.$"
)
_ADDRESS_FOUND_KIND = re.compile(r"^This address was found as a (Receive|Change) address at index (\d+)\.$")
_ADDRESS_MISSING = re.compile(r"^This address was not found in the index range of (\d+)-(\d+)\.$")
_SEARCH_NEXT = re.compile(r"^Search the next range, (\d+)-(\d+)\?$")
_SEARCH_RANGE = re.compile(r"^Search (\d+)-(\d+)$")
_FOUND_WALLET = re.compile(r"^Address was found in wallet (.+)$")
_FOUND_KIND = re.compile(r"^Address found in (Receive|Change) addresses: #(\d+)$")
_FOUND_ACCOUNT = re.compile(r"^Address found in account #(\d+)$")
_FOUND_SEQUENCE = re.compile(r"^Address found in account-sequence (.+)$")
_WALLET_ALSO = re.compile(r'^Wallet "([^"]+)" was already loaded\. You can now also use (.+)\.$')
_WALLET_POINTS = re.compile(r'^Wallet "([^"]+)" was already loaded\. This descriptor points to (.+)\.$')
_DELETE_EXTRA = re.compile(
    r"^Delete this key\?"
    r'(?: Wallet "(?P<removed>[^"]+)" depends on it and will be removed\.'
    r"| (?P<removed_n>\d+) wallets depend on it and will be removed\.)?"
    r'(?: Wallet "(?P<account_name>[^"]+)" depends on it and will not be able to use account-index (?P<account>\d+)\.'
    r"| (?P<account_n>\d+) wallets depend on it and will not be able to use some account-indexes\.)?$"
)
_OUTPUT_INDEX = re.compile(r"^Output Index: (\d+)$")
_ACCOUNT_LINE = re.compile(r"^Account: (.+) \((default|non-default)\)$")
_PLACE_LINE = re.compile(r"^(Receive|Change) Address (?:#(\d+)|(\d+\u2026?))$")
_LOCK_HEIGHT = re.compile(r"^Absolute Locktime: After block height (\d+)$")
_LOCK_TIME = re.compile(r"^Absolute Locktime: (\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} UTC)$")
_MINE_HEIGHT = re.compile(r"^This transaction can be mined only after block height (\d+)\.$")
_SCAN_THIS = re.compile(r"^This is (.+), not (.+)\.$")
_SCAN_THAT = re.compile(
    r"^That (QR code|file) ("
    r"is not a seed, key expression or wallet descriptor|"
    r"is not a wallet descriptor|"
    r"is not a message signing command|"
    r"is not a PSBT|"
    r"is not an address|"
    r"is a transaction, not a key|"
    r"is empty|"
    r"could not be read|"
    r"is one part of a sequence\. Scan every part with the camera"
    r")\.$"
)
_SCAN_FOUND = {
    "a compact seed": "אלה מילות מפתח דחוסות",
    "a numeric seed": "אלה מילות מפתח מספריות",
    "a BSMS file": "זה קובץ BSMS",
    "a binary PSBT": "זה PSBT בינארי",
    "a legacy address": "זו כתובת מסוג ישן",
    "a wrapped SegWit address": "זו כתובת סגוויט עטוף",
    "an address": "זו כתובת",
    "a seed": "אלה מילות מפתח",
    "a key expression": "זה ביטוי מפתח",
    "a transaction": "זו פקודת העברה",
    "a wallet descriptor": "זה מתאר ארנק",
    "a sign-message command": "זו פקודת חתימה על הודעה",
    "something else": "זה משהו אחר",
}
_SCAN_EXPECTED = {
    "a wallet descriptor": "מתאר ארנק",
    "an address": "כתובת",
    "a seed, a key expression, or a wallet descriptor": "מילות מפתח, ביטוי מפתח או מתאר ארנק",
    "a message signing command": "פקודת חתימה על הודעה",
    "a PSBT": "PSBT",
    "a key": "מפתח",
}
_SCAN_THAT_REST = {
    "is not a seed, key expression or wallet descriptor": "אינו מילות מפתח, ביטוי מפתח או מתאר ארנק",
    "is not a wallet descriptor": "אינו מתאר ארנק",
    "is not a message signing command": "אינו פקודת חתימה על הודעה",
    "is not a PSBT": "אינו PSBT",
    "is not an address": "אינו כתובת",
    "is a transaction, not a key": "הוא פקודת העברה, לא מפתח",
    "is empty": "ריק",
}
_LOCK_NOTE = re.compile(
    r"^Modern wallets often set a block-height locktime close to the current block height, "
    r"in order to discourage miners from rewriting recent blocks \(a\.k\.a\. reorgs\)\. "
    r"If you did not set a custom locktime and you want to broadcast this transaction right away, "
    r"check that the current block height is above (\d+)\.$"
)
_RELATIVE_INPUT = re.compile(
    r"^Input (\d+) uses a relative locktime\.( This is an additional requirement on top of the absolute locktime\.)?$"
)
_RELATIVE_INPUTS = re.compile(
    r"^Inputs ([\d, ]+) use a relative locktime\.( This is an additional requirement on top of the absolute locktime\.)?$"
)
_OTHER_WALLET = re.compile(
    r"^This transaction does not belong to wallet (.+)\. It belongs to wallet (.+)\.$"
)
_SIGN_WITH = re.compile(r"^Sign Transaction with\n(.+)$", re.S)
_ALREADY_SIGNED = re.compile(r"^Already signed by key (.+)$", re.S)
_EXPORT_SUB = re.compile(r"^Export Private (.+) Subkey$")
_EXISTS = re.compile(r"^(.+) already exists and will be replaced\.$")
_EXIST = re.compile(r"^(.+) already exist and will be replaced\.$")
_PSBT_QR = re.compile(r"^This PSBT does not fit in one (.+) QR\. Choose another format\.$")
_SEARCH_FAILED = re.compile(r"^Address search failed: (.+)$")
_SIG_NONE = re.compile(
    r"^Some inputs have no signatures\. (\d+) signatures? (?:is|are) required to complete this (\d+)-of-(\d+) transaction\.$"
)
_SIG_SOME = re.compile(
    r"^Each input already has (\d+) signatures?\. (\d+) additional signatures? (?:is|are) required to complete this (\d+)-of-(\d+) wallet\.$"
)
_KEY_EXPR = re.compile(r"^Different wallets may display the key expression.*", re.S)
_KEY_NOTE = re.compile(r"fingerprint \(([0-9a-fA-F]+)\) is not displayed")
_CHECK_STEP = re.compile(r"^(Checking input|Checking output|Parsing input) (\d+) of (\d+)$")
_EXIT_STATUS = re.compile(r"^(success|failure) \((\d+)\)$")
_WRITTEN_FILE = re.compile(r'^The (encrypted|decrypted) file "(.*)" was written\.$')
_QR_GUIDE = re.compile(
    r"^This (file|key) is large and has been "
    r"(compressed to 1 QR code|split over (\d+) QR codes?)\. "
    r"Save the content of each QR code in a file\. "
    r"Name them file-part-00, file-part-01, and so on, starting with the first QR code\. "
    r"On a Mac or Linux, run:$"
)
_NOTICE_PARTS = (
    "This passphrase starts or ends with a space. Another wallet may not reproduce it.",
    "The import named only receive addresses. Change addresses were assumed as well.",
    "The import named only change addresses. Receive addresses were assumed as well.",
    "External keys derived from this seed were removed.",
    "Another wallet may not reproduce this passphrase.",
    "The multisig wallet was added successfully.",
    "The watch-only key was added successfully.",
    "BIP85 child seed was added successfully.",
    "The wallet was added successfully.",
    "The seed was added successfully.",
)
_STEP_NAME = {
    "Checking input": "בדיקת קלט",
    "Checking output": "בדיקת פלט",
    "Parsing input": "קריאת קלט",
}
_ROLE_SPLIT = re.compile(r", and | and |, ")
_ROLES = {"Signing": "חתימה", "Encryption": "הצפנה", "Authentication": "הזדהות"}
_UNITS = {
    "block": "בלוק",
    "blocks": "בלוקים",
    "hour": "שעה",
    "hours": "שעות",
    "minute": "דקה",
    "minutes": "דקות",
    "second": "שנייה",
    "seconds": "שניות",
}
_KIND = {"Receive": "קבלה", "Change": "עודף"}
_PSBT_NOUN = {
    "Input": "קלט",
    "Inputs": "קלטים",
    "Output": "פלט",
    "Outputs": "פלטים",
    "Change Output": "פלט עודף",
    "Change Outputs": "פלטי עודף",
}


def get_language() -> str:
    return _language


def set_language(code: str) -> None:
    global _language
    if code != "en" and code not in _CATALOG:
        raise ValueError(code)
    _language = code


def reset_language() -> None:
    global _language
    _language = "en"


def hebrew() -> bool:
    return _language == "he"


_OF_N = re.compile(r"(\d+)-of-(\d+)")


def _threshold(text: str) -> str:
    """The multisig ratio keeps its hyphens: 2-of-3 becomes 2-מתוך-3."""
    return _OF_N.sub(lambda m: f"{m.group(1)}-מתוך-{m.group(2)}", text)


def _ltr(value: str) -> str:
    if _OF_N.search(value) is None:
        return f"\u202a{value}\u202c"
    parts = []
    last = 0
    for match in _OF_N.finditer(value):
        if match.start() > last:
            parts.append(f"\u202a{value[last:match.start()]}\u202c")
        parts.append(f"{match.group(1)}-מתוך-{match.group(2)}")
        last = match.end()
    if last < len(value):
        parts.append(f"\u202a{value[last:]}\u202c")
    return "".join(parts)


def _kind(name: str) -> str:
    return _KIND.get(name, name)


def _wallet_kind(name: str) -> str:
    return "רב-חתימות" if name == "multisig" else "חד-חתימה"


def _seed_keys(count: str | None) -> str:
    if count is None:
        return "מפתח מילים"
    if count == "1":
        return "מפתח מילים אחד"
    return f"{count} מפתחות מילים"


def _external_keys(count: str | None) -> str:
    if count is None:
        return "מפתח חיצוני"
    if count == "1":
        return "מפתח חיצוני אחד"
    return f"{count} מפתחות חיצוניים"


def _loaded_kinds(phrase: str) -> str:
    both = _KIND_BOTH.fullmatch(phrase)
    if both:
        left = _seed_keys(both.group(1))
        right = _external_keys(both.group(2))
        if right[:1].isdigit():
            return f"{left} ו-{right}"
        return f"{left} ו{right}"
    seed = _KIND_SEED.fullmatch(phrase)
    if seed:
        return _seed_keys(seed.group(1))
    external = _KIND_EXT.fullmatch(phrase)
    if external:
        return _external_keys(external.group(1))
    return phrase


def _known_keys(wallet: str, kinds: str, known: str | None = None, total: str | None = None) -> str:
    name = _wallet_kind(wallet)
    loaded = _loaded_kinds(kinds)
    if known is None and total is None:
        return f"המפתח של הארנק ה{name} כבר היה טעון: {loaded}."
    if known is None:
        return f"כל {total} המפתחות של הארנק ה{name} כבר היו טעונים: {loaded}."
    state = "היה טעון" if known == "1" else "היו טעונים"
    return f"{known} מתוך {total} המפתחות של הארנק ה{name} כבר {state}: {loaded}."


def _accounts(phrase: str) -> str:
    phrase = phrase.replace("account-indexes", "אינדקסי חשבון")
    phrase = phrase.replace("account-index", "אינדקס חשבון")
    phrase = phrase.replace("non-default", "לא ברירת המחדל")
    phrase = phrase.replace("default", "ברירת מחדל")
    return phrase


def _roles(text: str) -> str:
    names = [_ROLES.get(part, part) for part in _ROLE_SPLIT.split(text)]
    if len(names) == 1:
        return names[0]
    if len(names) == 2:
        return f"{names[0]} ו{names[1]}"
    return ", ".join(names[:-1]) + f" ו{names[-1]}"


def _duration(text: str) -> str:
    parts = []
    for piece in text.split(", "):
        count, unit = piece.split(" ", 1)
        parts.append(f"{count} {_UNITS[unit]}")
    return ", ".join(parts)


def _signatures(count: str) -> str:
    return "חתימה אחת" if count == "1" else f"{count} חתימות"


def _relative_extra(extra: str | None) -> str:
    if extra:
        return " זו דרישה נוספת מעל נעילת הזמן המוחלטת."
    return ""


def _qr_guide(guide: re.Match[str]) -> str:
    subject = "הקובץ" if guide.group(1) == "file" else "המפתח"
    if guide.group(2).startswith("compressed"):
        how = "כווץ לקוד QR אחד"
    elif guide.group(3) == "1":
        how = "פוצל לקוד QR אחד"
    else:
        how = f"פוצל ל-{guide.group(3)} קודי QR"
    names = _ltr("file-part-00, file-part-01")
    return (
        f"{subject} גדול ו{how}. "
        "יש לשמור את התוכן של כל קוד QR בקובץ. "
        f"יש לקרוא להם {names}, וכן הלאה, החל מקוד ה-QR הראשון. "
        "ב-Mac או ב-Linux יש להריץ:"
    )


def _key_expression(matched: re.Match[str]) -> str:
    fingerprint = _KEY_NOTE.search(matched.string)
    shown = _ltr(fingerprint.group(1)) if fingerprint else ""
    return (
        "ארנקים שונים עשויים להציג את ביטוי המפתח בצורות שונות. "
        "חלקם מציגים את נתיב הגזירה (החלק בסוגריים []) בנפרד. "
        "חלקם מתחילים את הנתיב ב-m/ במקום קידומת טביעת האצבע בת 8 התווים. "
        "חלקם משתמשים בגרש (') אחרי המספרים במקום האות h. "
        f"זה תקין אם טביעת האצבע ({shown}) לא מוצגת, כל עוד הארנק לא מציג טביעת אצבע אחרת "
        "וכן מציג את אותו ערך xpub/zpub/Zpub."
    )


def _delete_extra(matched: re.Match[str]) -> str | None:
    if matched.group(0) == "Delete this key?":
        return None
    parts = ["למחוק את המפתח?"]
    if matched.group("removed"):
        parts.append(f'הארנק "{_ltr(matched.group("removed"))}" תלוי בו ויימחק.')
    elif matched.group("removed_n"):
        parts.append(f"{matched.group('removed_n')} ארנקים תלויים בו ויימחקו.")
    if matched.group("account_name"):
        parts.append(
            f'הארנק "{_ltr(matched.group("account_name"))}" תלוי בו ולא יוכל להשתמש באינדקס חשבון {matched.group("account")}.'
        )
    elif matched.group("account_n"):
        parts.append(f"{matched.group('account_n')} ארנקים תלויים בו ולא יוכלו להשתמש בחלק מאינדקסי החשבון.")
    return " ".join(parts)



def _scan_expected(phrase: str) -> str | None:
    parts = phrase.split()
    if len(parts) == 3 and parts[0] == "a" and parts[2] == "address" and parts[1] in ("bc1", "tb1", "bcrt1"):
        return f"כתובת {_ltr(parts[1])}"
    return _SCAN_EXPECTED.get(phrase)


def _scan_this(matched: re.Match[str]) -> str | None:
    found = _SCAN_FOUND.get(matched.group(1))
    expected = _scan_expected(matched.group(2))
    if found is None or expected is None:
        return None
    return f"{found}, לא {expected}."


def _scan_that(matched: re.Match[str]) -> str:
    source = matched.group(1)
    clause = matched.group(2)
    if clause == "could not be read":
        return "לא ניתן היה לקרוא את קוד ה-QR." if source == "QR code" else "לא ניתן היה לקרוא את הקובץ."
    subject = "קוד QR זה" if source == "QR code" else "קובץ זה"
    if clause == "is one part of a sequence. Scan every part with the camera":
        return f"{subject} הוא חלק אחד מרצף. יש לסרוק את כל החלקים במצלמה."
    return f"{subject} {_SCAN_THAT_REST[clause]}."


_CHECK_STEP_PAIR = (_CHECK_STEP, lambda m: f"{_STEP_NAME[m.group(1)]} {m.group(2)} מתוך {m.group(3)}")
_EXIT_STATUS_PAIR = (
    _EXIT_STATUS,
    lambda m: f"{'הצלחה' if m.group(1) == 'success' else 'כישלון'} ({m.group(2)})",
)
_PLACE_LINE_PAIR = (
    _PLACE_LINE,
    lambda m: f"כתובת {_kind(m.group(1))} {'#' + m.group(2) if m.group(2) is not None else m.group(3)}",
)
_WRITTEN_FILE_PAIR = (
    _WRITTEN_FILE,
    lambda m: (
        f"הקובץ {'המוצפן' if m.group(1) == 'encrypted' else 'המפוענח'} {_ltr(m.group(2))} נכתב."
    ),
)
_QR_GUIDE_PAIR = (_QR_GUIDE, _qr_guide)

# One pattern per seven-character start. A start shared by two patterns, or a
# fixed start shorter than seven characters, is handled in _translate_hebrew_open.
_HEBREW_PREFIX = {
    "A multi": (_MULTISIG_LIMIT, lambda m: f"בארנק רב-חתימות יכולים להיות לכל היותר {m.group(1)} מפתחות."),
    "Account": (
        _ACCOUNT_LINE,
        lambda m: (
            f"חשבון: {_ltr(m.group(1))} ({'ברירת מחדל' if m.group(2) == 'default' else 'לא ברירת המחדל'})"
        ),
    ),
    "Already": (_ALREADY_SIGNED, lambda m: f"הפקודה כבר נחתמה במפתח {m.group(1)}"),
    "Change ": _PLACE_LINE_PAIR,
    "Checkin": _CHECK_STEP_PAIR,
    "Confirm": (_CONFIRMED_ON, lambda m: f"אושר ב-{m.group(1)} ארנקי חומרה אחרים"),
    "Differe": (_KEY_EXPR, _key_expression),
    "Each in": (
        _SIG_SOME,
        lambda m: (
            f"לכל קלט כבר יש {_signatures(m.group(1))}. "
            f"{'נדרשת' if m.group(2) == '1' else 'נדרשות'} עוד {_signatures(m.group(2))} "
            f"כדי להשלים ארנק זה, {m.group(3)}-מתוך-{m.group(4)}."
        ),
    ),
    "Export ": (
        _EXPORT_SUB,
        lambda m: None if m.group(1) == "Subkey" else f"ייצוא מפתח משנה פרטי ל{_roles(m.group(1))}",
    ),
    "Input #": (_INPUT_NUMBER, lambda m: f"קלט #{m.group(1)}"),
    "Modern ": (
        _LOCK_NOTE,
        lambda m: (
            "ארנקים מודרניים קובעים לעיתים קרובות נעילת זמן לפי גובה בלוק, "
            "קרוב לגובה הבלוק הנוכחי, כדי להרתיע כורים מלשכתב בלוקים אחרונים (כלומר reorgs). "
            "אם לא נקבעה נעילת זמן מותאמת אישית ויש לשדר את פקודת ההעברה מיד, "
            f"יש לבדוק שגובה הבלוק הנוכחי מעל {m.group(1)}."
        ),
    ),
    "Inputs ": (
        _RELATIVE_INPUTS,
        lambda m: f"קלטים {_ltr(m.group(1))} משתמשים בנעילת זמן יחסית.{_relative_extra(m.group(2))}",
    ),
    "Output ": (_OUTPUT_INDEX, lambda m: f"אינדקס פלט: {m.group(1)}"),
    "Parsing": _CHECK_STEP_PAIR,
    "Receive": _PLACE_LINE_PAIR,
    "Replace": (_REPLACE_NAMED, lambda m: f'להחליף את "{_ltr(m.group(1))}"?'),
    "Select ": (_SELECT_KEYS, lambda m: f"יש לבחור לפחות {m.group(1)} מפתחות."),
    "Sign Tr": (_SIGN_WITH, lambda m: f"חתימה על פקודת העברה עם\n{m.group(1)}"),
    "Some in": (
        _SIG_NONE,
        lambda m: (
            f"לחלק מהקלטים אין חתימות. {'נדרשת' if m.group(1) == '1' else 'נדרשות'} {_signatures(m.group(1))} "
            f"כדי להשלים פקודת העברה זו, {m.group(2)}-מתוך-{m.group(3)}."
        ),
    ),
    "That QR": (_SCAN_THAT, _scan_that),
    "That fi": (_SCAN_THAT, _scan_that),
    "The dec": _WRITTEN_FILE_PAIR,
    "The enc": _WRITTEN_FILE_PAIR,
    "The ind": (_INDEX_RANGE, lambda m: f"האינדקס חייב להיות בין 0 ל-{m.group(1)}."),
    "This ca": (
        _CAMERA_SEED,
        lambda m: (
            f"צילום זה יוצר {m.group(1)} מילות מפתח. "
            "אותה סצנה במכשיר אחר תייצר מילות מפתח שונות."
        ),
    ),
    "This fi": _QR_GUIDE_PAIR,
    "This is": (_SCAN_THIS, _scan_this),
    "This ke": _QR_GUIDE_PAIR,
    "This PS": (
        _PSBT_QR,
        lambda m: f"ה-PSBT לא נכנס בקוד QR אחד מסוג {_ltr(m.group(1))}. יש לבחור פורמט אחר.",
    ),
    "failure": _EXIT_STATUS_PAIR,
    "success": _EXIT_STATUS_PAIR,
}

# Patterns that share a seven-character start, and patterns whose fixed start
# is shorter than seven characters.
_HEBREW_OPEN = (
    (_WORD_PROGRESS, lambda m: f"מילה {m.group(1)} מתוך {m.group(2)}"),
    (_DICE, lambda m: f"קובייה {m.group(1)}/{m.group(2)}"),
    (_COINS, lambda m: f"מטבעות {m.group(1)}/{m.group(2)}"),
    (_SAVED, lambda m: f"נשמר {_ltr(m.group(1))}."),
    (_SEED_PASS, lambda m: f"{m.group(1)} + ביטוי סודי נוסף {m.group(2)}"),
    (
        _RELATIVE_INPUT,
        lambda m: f"קלט {m.group(1)} משתמש בנעילת זמן יחסית.{_relative_extra(m.group(2))}",
    ),
    (_EXISTS, lambda m: f"{_ltr(m.group(1))} כבר קיים ויוחלף."),
    (_EXIST, lambda m: f"{_ltr(m.group(1))} כבר קיימים ויוחלפו."),
    (
        _LOAD_KEYS,
        lambda m: (
            f"עומדים להיטען {m.group(1)} מפתחות חיצוניים לארנק רב-חתימות. "
            "על השותפים לאמת באחד מארנקי החומרה שלהם אחד מהבאים:"
        ),
    ),
    (
        _NETWORK_SWITCH,
        lambda m: (
            f"מתבצע מעבר ל-{m.group(1)}, רשת למפתחים. "
            "אי אפשר לקבל או לשלוח בה ביטקוין אמיתי."
        ),
    ),
    (
        _VERIFY_ONE,
        lambda m: (
            "יש לאמת בארנק החומרה האחר שהוא משתתף בארנק רב-חתימות "
            f"של בדיוק {m.group(1)}-מתוך-{m.group(2)}, וכתובת הקבלה הראשונה שלו היא:"
        ),
    ),
    (
        _VERIFY_ALL,
        lambda m: (
            f"יש לאמת בכל {m.group(1)} ארנקי החומרה האחרים שהם משתתפים בארנק רב-חתימות "
            f"של בדיוק {m.group(2)}-מתוך-{m.group(3)}, וכתובת הקבלה הראשונה שלהם היא:"
        ),
    ),
    (
        _ADDRESS_FOUND_KIND,
        lambda m: f"הכתובת נמצאה ככתובת {_kind(m.group(1))} באינדקס {m.group(2)}.",
    ),
    (_ADDRESS_MISSING, lambda m: f"הכתובת לא נמצאה בטווח האינדקסים {m.group(1)}–{m.group(2)}."),
    (_MINE_HEIGHT, lambda m: f"אפשר לכרות את פקודת ההעברה רק אחרי גובה בלוק {m.group(1)}."),
    (
        _OTHER_WALLET,
        lambda m: (
            f"פקודת העברה זו לא שייכת לארנק {_ltr(m.group(1))}. "
            f"היא שייכת לארנק {_ltr(m.group(2))}."
        ),
    ),
    (_DELETE_NAMED, lambda m: f'למחוק את "{_ltr(m.group(1))}"?'),
    (_DELETE_EXTRA, _delete_extra),
    (_SEARCH_NEXT, lambda m: f"לחפש בטווח הבא, {m.group(1)}–{m.group(2)}?"),
    (_SEARCH_RANGE, lambda m: f"חיפוש {m.group(1)}–{m.group(2)}"),
    (_FOUND_WALLET, lambda m: f"הכתובת נמצאה בארנק {_ltr(m.group(1))}"),
    (_FOUND_KIND, lambda m: f"הכתובת נמצאה בכתובות {_kind(m.group(1))}: #{m.group(2)}"),
    (_FOUND_ACCOUNT, lambda m: f"הכתובת נמצאה בחשבון #{m.group(1)}"),
    (_FOUND_SEQUENCE, lambda m: f"הכתובת נמצאה ברצף חשבונות {_ltr(m.group(1))}"),
    (_SEARCH_FAILED, lambda m: f"חיפוש הכתובת נכשל: {t(m.group(1))}"),
    (
        _WALLET_ALSO,
        lambda m: (
            f"הארנק {_ltr(m.group(1))} כבר היה טעון. "
            f"עכשיו אפשר להשתמש גם ב{_accounts(m.group(2))}."
        ),
    ),
    (
        _WALLET_POINTS,
        lambda m: (
            f"הארנק {_ltr(m.group(1))} כבר היה טעון. "
            f"המתאר מצביע על {_accounts(m.group(2))}."
        ),
    ),
    (_LOCK_HEIGHT, lambda m: f"נעילת זמן מוחלטת: אחרי גובה בלוק {m.group(1)}"),
    (_LOCK_TIME, lambda m: f"נעילת זמן מוחלטת: {_ltr(m.group(1))}"),
    (_DATE_UTC, lambda m: f"{_DATE_WORD[m.group(1)]} {_ltr('(UTC): ' + m.group(2))} עד {_ltr(m.group(3))}."),
    (_DATE_LIMIT, lambda m: f"יש להזין {_DATE_WORD[m.group(1)]} בין {_ltr(m.group(2))} ל-{_ltr(m.group(3))}."),
    (_KNOWN_ALL, lambda m: _known_keys(m.group(1), m.group(3), total=m.group(2))),
    (_KNOWN_SOME, lambda m: _known_keys(m.group(2), m.group(4), m.group(1), m.group(3))),
    (_KNOWN_THE, lambda m: _known_keys(m.group(1), m.group(2))),
    (
        _DETAILS_COUNT,
        lambda m: f"פרטי מפתח ציבורי מורחב {m.group(1)}/{m.group(2)}",
    ),
)


def _apply_pair(
    text: str,
    pair: tuple[re.Pattern[str], Callable[[re.Match[str]], str | None]],
) -> str | None:
    pattern, render = pair
    matched = pattern.fullmatch(text)
    if not matched:
        return None
    return render(matched)


def _translate_hebrew_count(text: str) -> str | None:
    """A leading number and a space, then a pattern for the rest of the line."""
    space = text.find(" ")
    if space < 1 or not text[:space].isdigit():
        return None
    number = text[:space]
    rest = text[space + 1 :]
    words = _COUNT_WORDS_SEED.fullmatch(rest)
    if words:
        line = f"מכיל {number} מילות מפתח"
        if words.group(1):
            line += f" + ביטוי סודי נוסף {words.group(1)}"
        return line
    if rest == "Words":
        return f"{number} מילים"
    noun = _COUNT_PSBT.fullmatch(rest)
    if noun:
        return f"{number} {_PSBT_NOUN[noun.group(1)]}"
    must = _COUNT_MUST_SIGN.fullmatch(rest)
    if must:
        return f"{number}-מתוך-{must.group(1)} לחתימה"
    if _COUNT_DURATION.fullmatch(rest):
        return _duration(text)
    return None


def _translate_hebrew_open(text: str) -> str:
    counted = _translate_hebrew_count(text)
    if counted is not None:
        return counted
    for pair in _HEBREW_OPEN:
        translated = _apply_pair(text, pair)
        if translated is not None:
            return translated
    return text


def _translate_hebrew(text: str) -> str:
    translated = None
    if len(text) >= 7:
        pair = _HEBREW_PREFIX.get(text[:7])
        if pair is not None:
            translated = _apply_pair(text, pair)
    if translated is None:
        translated = _translate_hebrew_open(text)
    return _threshold(translated)


_TAILORED = {"he": _translate_hebrew}


def t(text: str) -> str:
    """The label for the current language.

    A whole string is taken from that language's catalog. Hebrew then tries
    the pattern for the first seven letters, then the patterns whose start is
    shared or shorter than that. Another language adds a catalog file and,
    when it needs the same kind of patterns, a function in ``_TAILORED``.
    """
    catalog = _CATALOG.get(_language)
    if catalog is not None:
        found = catalog.get(text)
        if found is not None:
            return found
    tailored = _TAILORED.get(_language)
    if tailored is None:
        return text
    return tailored(text)


def translate_notice(text: str) -> str:
    """Translate a notice that joins several English sentences.

    Each known sentence is translated on its own. A remainder, such as a
    wallet name plus one of those sentences, is translated after the known
    sentences are taken off both ends. English is left unchanged.
    """
    if _language == "en" or not text:
        return text
    direct = t(text)
    if direct != text:
        return direct
    sentences = sorted(_NOTICE_PARTS, key=len, reverse=True)
    prefix: list[str] = []
    suffix: list[str] = []
    remaining = text
    while remaining:
        head = next((sentence for sentence in sentences if remaining.startswith(sentence)), None)
        if head:
            prefix.append(t(head))
            remaining = remaining[len(head):].lstrip()
            continue
        tail = next(
            (sentence for sentence in sentences if remaining.endswith(sentence) and len(remaining) > len(sentence)),
            None,
        )
        if tail:
            suffix.append(t(tail))
            remaining = remaining[: -len(tail)].rstrip()
            continue
        prefix.append(t(remaining))
        break
    return " ".join(prefix + list(reversed(suffix)))


def has_hebrew(text: str) -> bool:
    return any("\u0590" <= char <= "\u05ff" for char in text)


def hebrew_layout(text: str) -> bool:
    """Whether this string uses the Hebrew layout.

    Right alignment, right-to-left order, an icon on the right of its words,
    and a dropdown chevron on the left apply only when the string contains
    Hebrew. An English label with no catalog entry keeps the English layout,
    so a new sentence is not mirrored before it is translated.
    """
    return has_hebrew(text)


def display(text: str, *, base: str | None = None) -> str:
    """Visual order. A logical Hebrew word is reversed so Pillow draws it correctly.

    A string that contains Hebrew uses an RTL base, including when that string
    also has an English word or a number. An English string is left as it is,
    even while the session language is Hebrew.
    """
    if not text:
        return text
    if base is None:
        if not has_hebrew(text):
            return text
        base = "R"
    if base == "L":
        return text
    shown = get_display(text, base_dir=base)
    return shown if isinstance(shown, str) else shown.decode("utf-8")


def language_name(code: str) -> str:
    """The name drawn in the language menu. Each name stays in its own language."""
    return "עברית" if code == "he" else "English"


@contextmanager
def english_layout():
    """Draw one screen in English without forgetting the language held in memory."""
    previous = _language
    set_language("en")
    try:
        yield
    finally:
        set_language(previous)
