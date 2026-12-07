import sys
from types import SimpleNamespace

import pytest
from PIL import Image

from bigsigner.seedqr import compact_bytes, mnemonic_from_compact, standard_digits
from bigsigner.ui.app import App

ABANDON = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"


def _open_scan():
    app = App()
    app.screen = "keys"
    app.render()
    _tap(app, "plus")
    _tap(app, "Scan QR Code")
    assert app.screen == "scan"
    assert "not available" not in app.notice
    return app


def _tap(app, label):
    app.render()
    for hit in app.hits:
        if hit["label"] == label or hit["action"] == label:
            left, top, right, bottom = hit["box"]
            app.tap((left + right) // 2, (top + bottom) // 2)
            return
    raise AssertionError(label)


def test_manual_entry_is_the_first_add_option():
    app = App()
    app.screen = "keys"
    app.add_menu = True
    app.render()
    manual = next(hit for hit in app.hits if hit["action"] == "add-manual")
    scan = next(hit for hit in app.hits if hit["action"] == "add-scan")
    created = next(hit for hit in app.hits if hit["action"] == "add-generate")
    assert manual["label"] == "Enter Seed Words"
    assert created["label"] == "New Seed"
    assert manual["box"][1] < scan["box"][1]


def test_plus_menu_opens_the_scan_screen():
    app = _open_scan()
    app.render()


def test_a_tap_above_scan_qr_still_opens_the_scanner():
    app = App()
    app.screen = "keys"
    app.render()
    _tap(app, "plus")
    app.render()
    scan = next(hit for hit in app.hits if hit["action"] == "add-scan")
    left, top, right, _bottom = scan["box"]
    app.tap((left + right) // 2, top + 8)
    assert app.screen == "scan"


def test_a_tap_on_the_dimmed_page_closes_the_add_menu():
    app = App()
    app.screen = "keys"
    app.add_menu = True
    app.render()
    app.tap(40, 160)
    assert app.add_menu is False
    assert app.screen == "keys"


def test_scanned_words_and_seedqr_review_the_words_before_loading():
    fingerprints = set()
    for payload in (ABANDON, standard_digits(ABANDON), compact_bytes(ABANDON).decode("latin-1")):
        app = _open_scan()
        app.accept_qr(payload)
        assert app.screen == "seed-review"
        assert not app.session.fingerprints
        app.render()
        assert "12 Words Seed" in [item["text"] for item in app.texts]
        assert not any(hit["action"] == "dropdown-seed-length" for hit in app.hits)
        assert app.seed_grid_scroll == app.seed_grid_max > 0
        _tap(app, "Continue")
        assert app.screen == "passphrase-ask"
        assert not app.session.fingerprints
        _tap(app, "No Passphrase")
        assert app.screen == "key"
        assert app.notice == "The seed was added successfully."
        fingerprints.add(next(iter(app.session.fingerprints)))
    assert len(fingerprints) == 1


def test_scanned_transaction_or_unknown_text_opens_an_error_screen():
    app = _open_scan()
    app.accept_qr("cHNidP8BAH0CAAAA")
    assert app.screen == "load-error"
    assert app.load_error == "That QR code is a transaction, not a key."
    assert app.notice == ""
    _tap(app, "OK")
    assert app.screen == "keys"

    app = _open_scan()
    app.accept_qr("https://example.com")
    assert app.screen == "load-error"
    assert app.load_error == "That QR code is not a seed, key expression or wallet descriptor."
    _tap(app, "OK")
    assert app.screen == "keys"


def test_key_scan_offers_a_multisig_descriptor_choice():
    from bigsigner.parse import parse_wallet

    source = App()
    first = source.session.add_mnemonic(ABANDON)
    second = source.session.add_mnemonic(ABANDON, passphrase="second")
    source.screen = "multisig"
    source.multisig_m = 2
    source.multisig_selected = {first["fingerprint"], second["fingerprint"]}
    source._create_selected_multisig()
    descriptor = source.session.descriptor_text(source.wallet_index)
    parsed = parse_wallet(descriptor, "main")
    expected = [f"{key.fingerprint.hex()} {key.canonical[:10]}\u2026" for key in parsed.keys]
    app = App()
    app.screen = "scan"
    app.scan_kind = "key"
    app.accept_qr(descriptor)
    assert app.screen == "descriptor-choice"
    assert app.confirm is None
    assert app.load_error == ""
    assert "Bitcoin Wallets" not in app._descriptor_choice_message()
    assert app._descriptor_choice_message().startswith("This is a multisig wallet descriptor.")
    assert app.descriptor_choice["labels"] == expected
    assert app.session.wallets == []
    app.render()
    labels = {hit["label"] for hit in app.hits}
    assert "Load Both Wallet and All Keys" in labels
    assert "Load Only a Single External Key" in labels
    assert not any(hit["action"].startswith("dropdown-") for hit in app.hits)
    _tap(app, "Load Only a Single External Key")
    assert app.screen == "descriptor-keys"
    app.render()
    assert any(item["text"] == "Select an External Key" for item in app.texts)
    shown = {hit["label"] for hit in app.hits}
    assert parsed.keys[0].fingerprint.hex() in shown
    assert parsed.keys[1].fingerprint.hex() in shown
    second = parsed.keys[1].canonical
    preview = next(item["text"] for item in app.texts if item["text"].startswith(second[:8]))
    assert preview.endswith("\u2026")
    assert second.startswith(preview[:-1])
    _tap(app, parsed.keys[1].fingerprint.hex())
    assert app.screen == "external-review"
    assert app.wallet_plan is None
    assert app.pending_external.fingerprint == parsed.keys[1].fingerprint
    assert app.session.wallets == []

    both = App()
    both.screen = "scan"
    both.scan_kind = "key"
    both.accept_qr(descriptor)
    _tap(both, "Load Both Wallet and All Keys")
    assert both.screen == "external-review"
    assert both.wallet_plan is not None
    assert both.back == ["wallets"]


def test_an_unsupported_descriptor_from_keys_opens_an_error_screen():
    from test_domain import expression

    descriptor = f"sh(wpkh({expression(ABANDON, 'm/84h/0h/0h')}))"
    app = _open_scan()
    app.accept_qr(descriptor)
    assert app.screen == "load-error"
    assert "not supported" in app.load_error
    assert "Bitcoin Wallets" not in app.load_error
    assert app.session.wallets == []
    assert not app.session.fingerprints
    _tap(app, "OK")
    assert app.screen == "keys"


def test_a_qr_is_ignored_after_leaving_the_scan_screen():
    app = _open_scan()
    app.back_one()
    app.accept_qr(ABANDON)
    assert app.screen == "keys"
    assert not app.session.fingerprints


def _camera_payload(monkeypatch, payload: bytes):
    from bigsigner.hardware.panel import _with_camera

    def decode(image, binary=False):
        decode.binary = binary
        return [SimpleNamespace(type="QRCODE", data=payload)]

    decode.binary = None
    monkeypatch.setitem(sys.modules, "pyzbar", SimpleNamespace(__path__=[]))
    monkeypatch.setitem(sys.modules, "pyzbar.pyzbar", SimpleNamespace(decode=decode))
    camera = SimpleNamespace(
        failed=False,
        last_qr=None,
        frame=lambda: Image.new("RGB", (8, 8), "white"),
        close=lambda: None,
    )
    return decode, camera, _with_camera


@pytest.mark.parametrize("entropy", [compact_bytes(ABANDON), "é".encode() * 8], ids=["entropy", "utf8"])
def test_a_key_scan_reads_compact_seed_bytes(monkeypatch, entropy):
    decode, camera, scan = _camera_payload(monkeypatch, entropy)
    app = _open_scan()
    scan(app, camera)
    assert decode.binary is True
    assert camera.last_qr == entropy
    assert app.screen == "seed-review"
    assert app.seed_words == mnemonic_from_compact(entropy).split()


def test_a_key_scan_reads_a_standard_seed_qr(monkeypatch):
    digits = standard_digits(ABANDON).encode()
    _decode, camera, scan = _camera_payload(monkeypatch, digits)
    app = _open_scan()
    scan(app, camera)
    assert app.screen == "seed-review"
    assert app.seed_words == ABANDON.split()


def test_a_descriptor_scan_names_a_compact_seed(monkeypatch):
    _decode, camera, scan = _camera_payload(monkeypatch, "é".encode() * 8)
    app = _open_scan()
    app.scan_kind = "descriptor"
    scan(app, camera)
    assert app.screen == "load-error"
    assert app.load_error == (
        "This is a compact seed, not a wallet descriptor. "
        "Scan the QR code, or load the file, on the Bitcoin Keys screen, not the Bitcoin Wallets screen."
    )


def test_a_message_scan_keeps_unicode_text(monkeypatch):
    text = "שלום"
    _decode, camera, scan = _camera_payload(monkeypatch, text.encode())
    app = _open_scan()
    app.scan_kind = "message"
    scan(app, camera)
    assert camera.last_qr == text


def test_a_psbt_scan_passes_the_symbol_bytes_through(monkeypatch):
    payload = b"psbt\xff\x00\x01"
    _decode, camera, scan = _camera_payload(monkeypatch, payload)
    app = _open_scan()
    app.scan_kind = "psbt"
    seen = []
    app.accept_qr = seen.append
    scan(app, camera)
    assert seen == [payload]
