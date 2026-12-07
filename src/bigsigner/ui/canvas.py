"""Drawing surface for the 480×800 portrait panel."""

from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

from ..i18n import display, has_hebrew, hebrew_layout, t

WIDTH = 480
HEIGHT = 800
HEADER = 88
MARGIN = 20
# The title bar is 32px. Paragraphs and buttons are a step larger.
TITLE_SIZE = 32
BODY_SIZE = 36

INK = (22, 26, 31)
MUTED = (90, 98, 110)
PAPER = (246, 247, 249)
WHITE = (255, 255, 255)
NAVY = (18, 36, 58)
BLUE = (24, 92, 184)
RED = (168, 36, 42)
WARNING = (138, 96, 0)
GREEN = (20, 110, 78)
LINE = (214, 218, 224)
# Text cut off because it does not fit ends with this one character.
ELLIPSIS = "\u2026"


def fit_ellipsis(draw, text: str, face, width: int) -> str:
    """The text, or its prefix plus …, so the drawn width stays within ``width``."""
    if draw.textlength(text, font=face) <= width:
        return text
    cut = text
    while cut and draw.textlength(cut + ELLIPSIS, font=face) > width:
        cut = cut[:-1]
    return (cut + ELLIPSIS) if cut else ELLIPSIS

ROOT = Path(__file__).resolve().parents[1] / "resources"
_FONTS: dict[tuple[str, int], ImageFont.FreeTypeFont] = {}
_BASIC_FONTS: dict[tuple[str, int], ImageFont.FreeTypeFont] = {}
_RAQM = getattr(getattr(ImageFont, "Layout", None), "RAQM", None)


_LOGO: Image.Image | None = None
_LOGO_FIT: dict[tuple[int, int], Image.Image] = {}


def logo(max_width: int, max_height: int) -> Image.Image:
    """The logo scaled to fit, decoded once.

    The source is much larger than the panel. Opening and scaling it on every
    paint costs about a second on a Pi Zero.
    """
    global _LOGO
    key = (max_width, max_height)
    fitted = _LOGO_FIT.get(key)
    if fitted is not None:
        return fitted
    if _LOGO is None:
        _LOGO = Image.open(ROOT / "logo.png").convert("RGBA")
    fitted = _LOGO.copy()
    fitted.thumbnail((max_width, max_height))
    _LOGO_FIT[key] = fitted
    return fitted


def font(size: int, mono: bool = False) -> ImageFont.ImageFont:
    name = "DejaVuSansMono.ttf" if mono else "DejaVuSans.ttf"
    return _font(name, size)


def ink_span(size: int) -> int:
    """How far below the draw position this size can still place ink.

    The next line starts ``size + 8`` pixels down. A 48px amount still reaches
    9px past its em size, so a tile must keep painting a glyph that began on
    the previous tile until ``size + 16``.
    """
    return size + 16


def icon_font(size: int, awesome: bool = False) -> ImageFont.FreeTypeFont:
    name = "Font_Awesome_6_Free-Solid-900.otf" if awesome else "seedsigner-icons.otf"
    return _font(name, size)


def _font(name: str, size: int) -> ImageFont.FreeTypeFont:
    """Load each size once. Opening the file again on every line is slow on a Pi Zero."""
    key = (name, size)
    face = _FONTS.get(key)
    if face is None:
        face = ImageFont.truetype(str(ROOT / name), size)
        _FONTS[key] = face
    return face


def _basic_face(face: ImageFont.FreeTypeFont) -> ImageFont.FreeTypeFont:
    """The same font without Raqm's bidirectional reordering.

    ``display`` already puts Hebrew into visual order, because the web
    emulator's Pillow paints characters in the order it is given. The panel
    Pillow is built with libraqm, and Raqm runs that algorithm again, so a
    word such as עברית is drawn backwards. English stays on Raqm.
    """
    key = (face.path, face.size)
    cached = _BASIC_FONTS.get(key)
    if cached is None:
        cached = ImageFont.truetype(face.path, face.size, layout_engine=ImageFont.Layout.BASIC)
        _BASIC_FONTS[key] = cached
    return cached


def _paint_font(text: str, face):
    if (
        isinstance(text, str)
        and face is not None
        and _RAQM is not None
        and getattr(face, "layout_engine", None) == _RAQM
        and has_hebrew(text)
    ):
        return _basic_face(face)
    return face


def _install_bidi_paint() -> None:
    text = ImageDraw.ImageDraw.text
    textlength = ImageDraw.ImageDraw.textlength
    textbbox = ImageDraw.ImageDraw.textbbox

    def paint_text(self, xy, shown, fill=None, font=None, *args, **kwargs):
        return text(self, xy, shown, fill, _paint_font(shown, font), *args, **kwargs)

    def paint_length(self, shown, font=None, *args, **kwargs):
        return textlength(self, shown, _paint_font(shown, font), *args, **kwargs)

    def paint_bbox(self, xy, shown, font=None, *args, **kwargs):
        return textbbox(self, xy, shown, _paint_font(shown, font), *args, **kwargs)

    ImageDraw.ImageDraw.text = paint_text
    ImageDraw.ImageDraw.textlength = paint_length
    ImageDraw.ImageDraw.textbbox = paint_bbox


_install_bidi_paint()


class Icons:
    """Glyphs in seedsigner-icons.otf. Code points match SeedSignerIconConstants."""

    CAMERA = "\uf030"  # Font Awesome, the same camera glyph SeedSigner uses
    FILE = "\uf15b"  # Font Awesome file
    FOLDER = "\uf07b"  # Font Awesome folder
    DICE = "\uf522"  # Font Awesome dice
    PENCIL = "\uf303"  # Font Awesome pencil
    COINS = "\uf51e"  # Font Awesome coins
    EYE = "\uf06e"  # Font Awesome eye, for a key expression that is not a seed
    SEED = "\uf4d8"  # Font Awesome seedling
    KEY = "\ue901"
    BACK = "\ue904"
    CHECKBOX = "\ue906"
    CHECKBOX_SELECTED = "\ue907"
    CHEVRON_DOWN = "\ue908"
    CHEVRON_UP = "\ue90b"
    CLOSE = "\ue90c"
    PLUS = "\ue90f"
    FINGERPRINT = "\ue91a"


def _break_token(draw: ImageDraw.ImageDraw, word: str, face, width: int) -> list[str]:
    """Split a token that is wider than the line. Shorter tokens stay whole."""
    if word == "" or draw.textlength(word, font=face) <= width:
        return [word]
    pieces = []
    rest = word
    while rest:
        # The longest prefix that fits, found by halving. Measuring one more
        # character at a time costs a FreeType call per character of an xpub.
        low, high = 1, len(rest)
        while low < high:
            middle = (low + high + 1) // 2
            if draw.textlength(rest[:middle], font=face) <= width:
                low = middle
            else:
                high = middle - 1
        pieces.append(rest[:low])
        rest = rest[low:]
    return pieces


def _fit_prefix(draw: ImageDraw.ImageDraw, text: str, face, width: int) -> int:
    """How many leading characters fit. At least one when `text` is not empty."""
    if text == "" or draw.textlength(text, font=face) <= width:
        return len(text)
    low, high = 1, len(text)
    while low < high:
        middle = (low + high + 1) // 2
        if draw.textlength(text[:middle], font=face) <= width:
            low = middle
        else:
            high = middle - 1
    return low


def _comma_pieces(word: str) -> list[str]:
    """Split after commas. The comma stays on the piece it ended."""
    if "," not in word:
        return [word]
    parts = word.split(",")
    pieces = []
    for index, part in enumerate(parts):
        if index < len(parts) - 1:
            pieces.append(part + ",")
        elif part:
            pieces.append(part)
    return pieces or [""]


def _pieces_keeping_comma(draw: ImageDraw.ImageDraw, chunk: str, face, width: int) -> list[str]:
    """Break a chunk that ends with a comma. The comma ends a line.

    A space at a break is dropped. A comma is not. When the comma does not fit
    on the same line as every letter before it, those letters break first and
    the comma stays with the last of them.
    """
    if not chunk.endswith(",") or draw.textlength(chunk, font=face) <= width:
        return _break_token(draw, chunk, face, width)
    pieces = []
    rest = chunk
    while rest:
        if draw.textlength(rest, font=face) <= width:
            pieces.append(rest)
            break
        count = _fit_prefix(draw, rest, face, width)
        if count < len(rest) and rest[count] == ",":
            if count > 1 and draw.textlength(rest[count - 1 : count + 1], font=face) <= width:
                pieces.append(rest[: count - 1])
                rest = rest[count - 1 :]
                continue
            pieces.append(rest[: count + 1])
            rest = rest[count + 1 :]
            continue
        pieces.append(rest[:count])
        rest = rest[count:]
    return [piece for piece in pieces if piece]


def wrap(draw: ImageDraw.ImageDraw, text: str, face, width: int) -> list[str]:
    """Break at a space or after a comma.

    The break takes the place of a space. The comma stays on the line it ended.
    A piece with no space or comma that is wider than `width` breaks at the
    character that would overflow.
    """
    lines = []
    for paragraph in text.split("\n"):
        if paragraph == "":
            lines.append("")
            continue
        current = ""
        for word in paragraph.split(" "):
            for chunk_index, chunk in enumerate(_comma_pieces(word)):
                pieces = (
                    _pieces_keeping_comma(draw, chunk, face, width)
                    if chunk.endswith(",")
                    else _break_token(draw, chunk, face, width)
                )
                for piece_index, piece in enumerate(pieces):
                    if piece_index:
                        if current:
                            lines.append(current)
                        current = piece
                        continue
                    if not current:
                        trial = piece
                    elif chunk_index:
                        trial = current + piece
                    else:
                        trial = f"{current} {piece}"
                    if draw.textlength(trial, font=face) <= width:
                        current = trial
                    else:
                        if current:
                            lines.append(current)
                        current = piece
        lines.append(current)
    return lines


_GLYPHS: dict[tuple, tuple[Image.Image, tuple[float, float]] | None] = {}


def glyph_sprite(char: str, size: int, fill: tuple, awesome: bool = False, text: bool = False):
    """A rendered glyph and the center of its ink, drawn once per look.

    `text` draws with the body font instead of an icon font. The ink box comes
    from the alpha channel in C. Reading it pixel by pixel from Python took half
    a second per icon on a Pi Zero. None means the glyph has no ink.
    """
    key = (char, size, fill, awesome, text)
    if key in _GLYPHS:
        return _GLYPHS[key]
    face = font(size) if text else icon_font(size, awesome=awesome)
    left, top, right, bottom = face.getbbox(char)
    width = right - left + 4
    height = bottom - top + 4
    icon = Image.new("RGBA", (width, height), (0, 0, 0, 0))
    ImageDraw.Draw(icon).text((2 - left, 2 - top), char, font=face, fill=(*fill, 255))
    box = icon.getchannel("A").point(lambda alpha: 255 if alpha > 16 else 0).getbbox()
    if box is None:
        result = None
    else:
        # getbbox is exclusive on the right and bottom. The center is of the inked pixels.
        min_x, min_y, right_edge, bottom_edge = box
        result = (icon, ((min_x + right_edge - 1) / 2, (min_y + bottom_edge - 1) / 2))
    _GLYPHS[key] = result
    return result


class Frame:
    def __init__(self):
        self.image = Image.new("RGB", (WIDTH, HEIGHT), PAPER)
        self.draw = ImageDraw.Draw(self.image)
        self.hits = []
        self.marks = []

    def hit(self, box, action: str, label: str = ""):
        self.hits.append({"box": box, "action": action, "label": label})

    def mark(self, text: str, box) -> None:
        """Remember where a string was drawn, so a device test can find it."""
        self.marks.append({"text": text, "box": [int(box[0]), int(box[1]), int(box[2]), int(box[3])]})

    def header(self, title: str, left: str | None = None):
        self.draw.rectangle((0, 0, WIDTH, HEADER), fill=NAVY)
        title = t(title)
        # The title is centered. A back or menu control stays on the left, and
        # the title keeps that same gap on the right so it does not run under it.
        side = 84 if left is not None else MARGIN
        max_width = WIDTH - 2 * side
        shown, face = self._fit_line(title, max_width, TITLE_SIZE)
        width = self.draw.textlength(shown, font=face)
        x = (WIDTH - width) / 2
        self.draw.text((x, 28), shown, font=face, fill=WHITE)
        self.mark(title, self.draw.textbbox((x, 28), shown, font=face))
        if left is None:
            return
        self.hit((0, 0, 84, HEADER), left, left)
        if left == "menu":
            self.draw.text((26, 24), "≡", font=font(36), fill=WHITE)
        else:
            self.glyph(Icons.BACK, 42, HEADER / 2, 42, WHITE)

    def _fit_line(self, text: str, max_width: int, size: int):
        """Visual text that fits. The font shrinks, then the end is cut with …."""
        shown = display(text)
        face = font(size)
        while size > 18 and self.draw.textlength(shown, font=face) > max_width:
            size -= 1
            face = font(size)
        if self.draw.textlength(shown, font=face) <= max_width:
            return shown, face
        cut = shown
        while cut and self.draw.textlength(cut + ELLIPSIS, font=face) > max_width:
            cut = cut[:-1]
        return (cut + ELLIPSIS if cut else ELLIPSIS), face

    def button_height(self, text: str, icon: bool = False, inset: int = 0) -> int:
        """The button's box height, without the 12px gap `button` leaves under it."""
        _face, _lines, _line_h, height, _text_delta, _icon_size, _icon_gap = self._button_metrics(text, icon, inset)
        return height

    def _button_metrics(self, text: str, icon: bool, inset: int = 0):
        text = t(text)
        face = font(BODY_SIZE)
        icon_size = BODY_SIZE
        icon_gap = 12
        text_width_limit = WIDTH - 2 * (MARGIN + inset) - 32 - (icon_size + icon_gap if icon else 0)
        lines = wrap(self.draw, text, face, text_width_limit)
        line_h = BODY_SIZE + 6
        # The space under a one-line button's ink. A longer label keeps that
        # same space under its last line, and the same space above its first.
        boxes = [self.draw.textbbox((0, 0), line, font=face) for line in lines]

        def edge_gap(box) -> float:
            ink_h = box[3] - box[1]
            return (BODY_SIZE + 36 - ink_h) / 2

        text_delta = edge_gap(boxes[0]) - boxes[0][1]
        last_ink_bottom = text_delta + (len(lines) - 1) * line_h + boxes[-1][3]
        height = round(last_ink_bottom + edge_gap(boxes[-1]))
        return face, lines, line_h, height, text_delta, icon_size, icon_gap

    def button(self, y: int, text: str, action: str, color=BLUE, label: str = "", icon: str | None = None, awesome: bool = False, enabled: bool = True, inset: int = 0):
        visible = t(text)
        face, lines, line_h, height, text_delta, icon_size, icon_gap = self._button_metrics(visible, icon is not None, inset)
        text_top = y + text_delta
        box = (MARGIN + inset, y, WIDTH - MARGIN - inset, y + height)
        text_fill = WHITE
        if not enabled:
            color = (186, 190, 196)
            text_fill = (132, 136, 142)
        self.draw.rounded_rectangle(box, radius=14, fill=color)
        if icon and hebrew_layout(visible):
            # The icon stays beside the words, on their right, and the pair sits on the right.
            pad = 16
            text_right = box[2] - pad - icon_size - icon_gap
            self.glyph(icon, box[2] - pad - icon_size / 2, y + height / 2, icon_size, text_fill, awesome=awesome)
            for index, line in enumerate(lines):
                shown = display(line, base="R")
                width = self.draw.textlength(shown, font=face)
                origin = (text_right - width, text_top + index * line_h)
                self.draw.text(origin, shown, font=face, fill=text_fill)
                self.mark(line, self.draw.textbbox(origin, shown, font=face))
        elif icon:
            text_width = max(self.draw.textlength(line, font=face) for line in lines)
            content_left = (WIDTH - text_width - icon_size - icon_gap) / 2
            self.glyph(icon, content_left + icon_size / 2, y + height / 2, icon_size, text_fill, awesome=awesome)
            text_left = content_left + icon_size + icon_gap
            for index, line in enumerate(lines):
                self.draw.text((text_left, text_top + index * line_h), line, font=face, fill=text_fill)
        else:
            for index, line in enumerate(lines):
                shown = display(line, base="R") if hebrew_layout(line) else line
                width = self.draw.textlength(shown, font=face)
                origin = ((box[0] + box[2] - width) / 2, text_top + index * line_h)
                self.draw.text(origin, shown, font=face, fill=text_fill)
                if hebrew_layout(line) or shown != line:
                    self.mark(line, self.draw.textbbox(origin, shown, font=face))
        if enabled:
            self.hit(box, action, t(label) if label else visible)
        return y + height + 12

    def button_box(self, box, text: str, action: str, color=BLUE, text_delta: float | None = None, enabled: bool = True):
        """A button drawn in a given box, with the same label placement as `button`.

        ``text_delta`` pins the baseline. Side-by-side labels share one value so a
        descender in one word does not lift that word above the other.
        """
        visible = t(text)
        face, lines, line_h, _height, own_delta, _icon_size, _icon_gap = self._button_metrics(visible, False)
        if text_delta is None:
            text_delta = own_delta
        text_fill = WHITE
        if not enabled:
            color = (186, 190, 196)
            text_fill = (132, 136, 142)
        text_top = box[1] + text_delta
        self.draw.rounded_rectangle(box, radius=14, fill=color)
        for index, line in enumerate(lines):
            shown = display(line, base="R") if hebrew_layout(line) else line
            width = self.draw.textlength(shown, font=face)
            origin = ((box[0] + box[2] - width) / 2, text_top + index * line_h)
            self.draw.text(origin, shown, font=face, fill=text_fill)
            if hebrew_layout(line) or shown != line:
                self.mark(line, self.draw.textbbox(origin, shown, font=face))
        if enabled:
            self.hit(box, action, visible)

    def fingerprint_icon(self, x: int, y: int, size: int = 28, fill=MUTED):
        self.glyph(Icons.FINGERPRINT, x + size / 2, y + size / 2, size, fill)

    def leading_icon(self, icon: str, x: int, y: int, text_size: int, fill, awesome: bool = False, mono: bool = False, icon_size: int | None = None) -> int:
        """Draw an icon centered on the text line that starts at y. Returns the text x."""
        drawn = text_size if icon_size is None else icon_size
        face = font(text_size, mono=mono)
        _left, top, _right, bottom = self.draw.textbbox((0, 0), "Ag", font=face)
        self.glyph(icon, x + drawn / 2, y + (top + bottom) / 2, drawn, fill, awesome=awesome)
        return x + drawn + 12

    def fingerprint_line(self, y: int, fingerprint_hex: str, text_size: int = 22, icon_size: int = 28, left: int = MARGIN):
        if self.rtl_fingerprint(left, y, fingerprint_hex, text_size, icon_size):
            return y + icon_size + 16
        size = icon_size
        self.fingerprint_icon(left, y, size)
        label = "Fingerprint: "
        label_face = font(text_size)
        hex_face = font(text_size, mono=True)
        _left, top, _right, bottom = self.draw.textbbox((0, 0), label, font=label_face)
        text_y = y + (size - (bottom - top)) / 2 - top
        x = left + size + 10
        self.draw.text((x, text_y), label, font=label_face, fill=MUTED)
        x += self.draw.textlength(label, font=label_face)
        self.draw.text((x, text_y), fingerprint_hex, font=hex_face, fill=MUTED)
        return y + size + 16

    def rtl_fingerprint(self, left: int, y: int, fingerprint_hex: str, text_size: int, icon_size: int) -> bool:
        """Hebrew: the label and icon sit on the right, and the hex is the English run on their left."""
        if not hebrew_layout(t("Fingerprint")):
            return False
        label = t("Fingerprint") + ": "
        shown = display(label)
        label_face = font(text_size)
        hex_face = font(text_size, mono=True)
        _left, top, _right, bottom = self.draw.textbbox((0, 0), shown, font=label_face)
        text_y = y + (icon_size - (bottom - top)) / 2 - top
        right = WIDTH - left
        label_w = self.draw.textlength(shown, font=label_face)
        hex_w = self.draw.textlength(fingerprint_hex, font=hex_face)
        label_x = right - icon_size - 10 - label_w
        hex_x = label_x - hex_w
        self.draw.text((hex_x, text_y), fingerprint_hex, font=hex_face, fill=MUTED)
        self.mark(fingerprint_hex, self.draw.textbbox((hex_x, text_y), fingerprint_hex, font=hex_face))
        self.draw.text((label_x, text_y), shown, font=label_face, fill=MUTED)
        self.mark(label, self.draw.textbbox((label_x, text_y), shown, font=label_face))
        self.fingerprint_icon(right - icon_size, y, icon_size)
        return True

    def glyph(self, char: str, cx: float, cy: float, size: int, fill, awesome: bool = False):
        rendered = glyph_sprite(char, size, tuple(fill), awesome)
        if rendered is None:
            return
        icon, (center_x, center_y) = rendered
        self.image.paste(icon, (round(cx - center_x), round(cy - center_y)), icon)

    def text(
        self,
        value: str,
        x: int,
        y: int,
        size=BODY_SIZE,
        fill=INK,
        mono=False,
        width=None,
        align=None,
        content=False,
    ):
        # Monospace and user content stay in their current place and reading order.
        if not content and not mono:
            value = t(value)
        face = font(size, mono=mono)
        limit = width if width is not None else WIDTH - x - MARGIN
        lines = wrap(self.draw, value, face, max(1, limit))
        reorder = not content and not mono and hebrew_layout(value)
        if align is None:
            # A Hebrew label that starts at the margin is right-aligned.
            # English with no translation, and a value already placed further
            # along the row, keep that x.
            if content or mono or not hebrew_layout(value) or x > MARGIN + 16:
                align = "left"
            else:
                align = "right"
        right_edge = x + limit
        clip_top = getattr(self, "clip_top", HEADER)
        clip_bottom = getattr(self, "clip_bottom", HEIGHT)
        for line in lines:
            shown = display(line, base="R") if reorder else line
            line_width = self.draw.textlength(shown, font=face)
            if align == "right":
                draw_x = right_edge - line_width
            elif align == "center":
                draw_x = x + (limit - line_width) / 2
            else:
                draw_x = x
            # Live frames use clip_top=HEADER so a line that starts under the
            # title bar is not sliced in half. Tile strips use clip_top=0 and
            # must still paint a line that began on the previous tile, including
            # the descender past the em box.
            visible = y < clip_bottom and (
                y >= clip_top or (clip_top == 0 and y + ink_span(size) > clip_top)
            )
            if visible:
                self.draw.text((draw_x, y), shown, font=face, fill=fill)
                self.mark(line, self.draw.textbbox((draw_x, y), shown, font=face))
            y += size + 8
        return y
