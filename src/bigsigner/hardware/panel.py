"""Show the signer on the HDMI framebuffer and read touch events."""

import os
import time

from ..rpc import apply_line, open_rpc_pipe
from ..ui.app import App
from .camera import LiveCamera, jpeg_bytes, paste_preview, read_qr
from .display import framebuffer_info, pack_image, silence_console
from .touch import ABS_X, ABS_Y, axis_range, find_touch, flush_touch, read_points
from .ui_dump import append_snapshot

# These scans need the symbol bytes. Decoding them as text changes a Compact
# SeedQR or a binary PSBT. A message can be Unicode, so that scan stays text.
_RAW_SCAN = ("file", "gpg-key", "key", "descriptor", "address", "psbt")

# Seconds between frames while a finger drags a list.
DRAG_INTERVAL = 0.15
# Transaction Signing and Address keep a pre-rendered sheet or tiles, so a
# drag can refresh more often without rebuilding the whole page.
DRAG_INTERVAL_SHEET = 0.05


def _kmsg(message: str):
    """One line in the kernel log, readable with dmesg over SSH."""
    try:
        with open("/dev/kmsg", "w", encoding="ascii", errors="replace") as handle:
            handle.write(f"bigsigner: {message}\n")
    except OSError:
        pass


def run_panel():
    app = App()
    # The keyring lives in RAM, so it is empty after every boot. Create it
    # before the first frame, or List GPG Keys shows that creation as stderr.
    app.gpg.backend.prepare_keyring()
    camera = LiveCamera()
    fb = os.open("/dev/fb0", os.O_RDWR)
    width, height, stride, bpp, channels = framebuffer_info(fb)
    touch_path = find_touch()
    touch = os.open(touch_path, os.O_RDONLY | os.O_NONBLOCK) if touch_path else None
    ranges = (axis_range(touch, ABS_X), axis_range(touch, ABS_Y)) if touch else None
    rpc = open_rpc_pipe()
    rpc_fd = None if rpc is None else rpc[0]
    ui_path = os.environ.get("BIGSIGNER_UI", "").strip()
    dump_error = False
    _kmsg(f"framebuffer {width}x{height} {bpp}bpp, touch {touch_path or 'missing'}")
    if rpc_fd is not None:
        _kmsg(f"listening on {rpc[1]}")
    silence_console()

    frames = 0
    painted_at = 0.0
    # A drag moves faster than this board can paint. Painting every move queues
    # stale frames behind the finger. Paint at most this often while dragging,
    # then once more when the finger pauses or lifts.
    pending = False

    def flush_progress():
        """Push the progress screen while a PSBT check is still running."""
        nonlocal frames, painted_at
        started = time.monotonic()
        painted_at = started
        _write(app.render())
        elapsed = int((time.monotonic() - started) * 1000)
        frames += 1
        if frames == 1 or elapsed >= 500:
            _kmsg(f"frame {frames} {elapsed} ms")

    app.flush_display = flush_progress

    def blit():
        nonlocal frames, painted_at, pending, dump_error
        pending = False
        started = time.monotonic()
        painted_at = started
        if app.qr_strip_due():
            # The chevrons, or the loading line, are already on the panel.
            app.build_qr_strip()
            if not app.qr_hint_holding():
                _write(_with_camera(app, camera))
        else:
            preview = app.preview_qr_frame()
            if preview is not None:
                _write(preview)
            else:
                _write(_with_camera(app, camera))
        elapsed = int((time.monotonic() - started) * 1000)
        frames += 1
        if frames == 1 or elapsed >= 500:
            _kmsg(f"frame {frames} {elapsed} ms")
        if ui_path and not dump_error:
            try:
                append_snapshot(ui_path, app, elapsed, frames)
            except Exception as exc:
                dump_error = True
                _kmsg(f"ui dump {exc}")
        # Start the gap only after the framebuffer write, including slow paint.
        app.frame_presented()
        if app.take_queued_touch_discard():
            dropped = flush_touch(touch)
            if touch is not None:
                app.arm_queued_touch_discard()
            app.mark_search_touch_ready()
            if dropped:
                _kmsg(f"flushed {dropped} touch bytes")
        return elapsed

    def _write(image):
        band = app.dirty if image.size == (width, height) else None
        if band:
            top, bottom = band
            top = max(0, min(height, top))
            bottom = max(top, min(height, bottom))
            payload = pack_image(image.crop((0, top, width, bottom)), stride, bpp, channels)
            os.lseek(fb, top * stride, os.SEEK_SET)
            os.write(fb, payload)
            return
        if (width, height) != image.size:
            image = image.resize((width, height))
        os.lseek(fb, 0, os.SEEK_SET)
        os.write(fb, pack_image(image, stride, bpp, channels))

    def wait():
        # Keep painting while the viewfinder shows a live picture. A camera that
        # could not open has nothing new to show, so wait for a touch instead.
        # A finger that is down is polled, so a long hold can become a scroll.
        # The gesture ends when the lift event arrives.
        delays = []
        if pending:
            delays.append(_drag_interval(app))
        if app.qr_strip_due():
            delays.append(0)
        if app.finger_down():
            delays.append(0.05)
        if app.camera_preview_box() is not None and not camera.failed:
            delays.append(0.1)
        notice = app.notice_delay()
        if notice is not None:
            delays.append(notice)
        if not delays:
            return None
        return min(delays)

    try:
        blit()
        if touch is None and rpc_fd is None:
            return
        x_range = ranges[0] if ranges else (0, width - 1)
        y_range = ranges[1] if ranges else (0, height - 1)
        logged_touch = False
        for point in read_points(touch, width, height, x_range, y_range, wait=wait, rpc=rpc_fd):
            if point is None:
                if app.psbt_search_active():
                    if app._advance_psbt_search():
                        blit()
                    continue
                app.pointer_idle()
                blit()
                continue
            if point[0] == "rpc":
                try:
                    _kmsg(apply_line(app, point[1]))
                except Exception as exc:
                    _kmsg(f"command refused: {exc}")
                blit()
                continue
            if point[0] == "rpc-error":
                _kmsg(point[1])
                continue
            phase, x, y = point
            if not logged_touch:
                logged_touch = True
                _kmsg(f"touch {phase} {x},{y}")
            if phase == "down":
                app.pointer_down(x, y)
            elif phase in ("move", "hold"):
                if app.pointer_move(x, y):
                    if time.monotonic() - painted_at >= _drag_interval(app):
                        blit()
                    else:
                        pending = True
                if phase == "hold" and app.psbt_search_active():
                    if app._advance_psbt_search():
                        blit()
            elif phase == "up":
                if app.pointer_up(x, y):
                    blit()
    finally:
        camera.close()


def _drag_interval(app: App) -> float:
    if app.screen == "psbt-yaml" and getattr(app, "_psbt_sheet", None) is not None:
        return DRAG_INTERVAL_SHEET
    if app.screen == "address" and getattr(app, "_address_sheet", None) is not None:
        return DRAG_INTERVAL_SHEET
    if app.screen == "addresses" and getattr(app, "_address_pages", None):
        return DRAG_INTERVAL_SHEET
    return DRAG_INTERVAL


def _with_camera(app: App, camera: LiveCamera):
    """Draw the screen, then cover its viewfinder with the live picture."""
    image = app.render()
    box = app.camera_preview_box()
    if box is None:
        camera.close()
        camera.failed = False
        camera.last_qr = None
        app.camera_unavailable = False
        return image
    shot = camera.frame()
    if shot is None:
        if camera.failed and not app.camera_unavailable:
            app.camera_unavailable = True
            image = app.render()
        return image
    if app.camera_unavailable:
        app.camera_unavailable = False
        image = app.render()
        box = app.camera_preview_box()
    if app.screen == "camera":
        app.remember_camera_frame(jpeg_bytes(shot))
    elif app.screen == "scan":
        text = read_qr(shot, raw=app.scan_kind in _RAW_SCAN)
        if text and text != camera.last_qr:
            camera.last_qr = text
            app.accept_qr(text)
            image = app.render()
            box = app.camera_preview_box()
        elif not text:
            camera.last_qr = None
    if box is not None:
        paste_preview(image, shot, box)
    return image
