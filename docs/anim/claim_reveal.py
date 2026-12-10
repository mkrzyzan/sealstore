#!/usr/bin/env python3
"""Render the claim-reveal explainer GIF used in the README.

Frames are drawn with Pillow and assembled into a looping GIF. Run from the
repo root:  python3 docs/anim/claim_reveal.py

The animation answers one question a first-time reader has: how can a payment
be authorised by a one-time key without two clients ever reusing that key?
"""

import glob
import math
import os
import sys

from PIL import Image, ImageDraw, ImageFont

W, H = 1100, 620
FPS = 12

BG = (13, 17, 23)
PANEL = (22, 27, 34)
BORDER = (48, 54, 61)
TEXT = (230, 237, 243)
DIM = (139, 148, 158)
CLAIM = (88, 166, 255)
TX = (63, 185, 80)
SPENT = (60, 66, 74)
ACCENT = (210, 153, 34)
HILITE = (255, 255, 255)

def _font_candidates():
    """DejaVu Sans Mono from $SEALSTORE_FONT_DIR, the system, or matplotlib."""
    dirs = [os.environ.get("SEALSTORE_FONT_DIR", ""),
            "/usr/share/fonts/truetype/dejavu",
            "/usr/share/fonts/dejavu"]
    try:
        import matplotlib
        dirs.append(os.path.join(os.path.dirname(matplotlib.__file__),
                                 "mpl-data", "fonts", "ttf"))
    except ImportError:
        pass
    cands = [os.path.join(d, "DejaVuSansMono.ttf") for d in dirs if d]
    # venvs and system interpreters rarely expose matplotlib to this process
    for pat in ("/usr/share/fonts/**/DejaVuSansMono.ttf",
                os.path.expanduser("~/.venvs/*/lib/python*/site-packages/matplotlib/mpl-data/fonts/ttf/DejaVuSansMono.ttf"),
                "/usr/lib/python3*/site-packages/matplotlib/mpl-data/fonts/ttf/DejaVuSansMono.ttf"):
        cands += glob.glob(pat, recursive=True)
    return cands


def _first(paths):
    for p in paths:
        if os.path.exists(p):
            return p
    raise SystemExit("DejaVu Sans Mono not found; set SEALSTORE_FONT_DIR "
                     "to the directory containing DejaVuSansMono.ttf")


MONO = _first(_font_candidates())
BOLD_FONT = _first([p.replace("Mono.ttf", "Mono-Bold.ttf") for p in _font_candidates()])
_fonts = {}


def font(size, bold=False):
    key = (size, bold)
    if key not in _fonts:
        _fonts[key] = ImageFont.truetype(BOLD_FONT if bold else MONO, size)
    return _fonts[key]


def ease(t):
    t = max(0.0, min(1.0, t))
    return t * t * (3 - 2 * t)


def text(d, xy, s, size=20, fill=TEXT, bold=False, anchor="la"):
    d.text(xy, s, font=font(size, bold), fill=fill, anchor=anchor)


def panel(d, box, fill=PANEL, outline=BORDER, r=10, width=1):
    d.rounded_rectangle(box, radius=r, fill=fill, outline=outline, width=width)


def arrow(d, p0, p1, color=DIM, width=2, head=8):
    d.line([p0, p1], fill=color, width=width)
    ang = math.atan2(p1[1] - p0[1], p1[0] - p0[0])
    for s in (+1, -1):
        a = ang + s * 0.45
        d.line([p1, (p1[0] - head * math.cos(a), p1[1] - head * math.sin(a))],
               fill=color, width=width)


def swatch(d, xy, color):
    d.rounded_rectangle([xy[0], xy[1], xy[0] + 12, xy[1] + 12], radius=2, fill=color)


# ---- tree geometry: 256 leaves as 32 cols x 8 rows -------------------------
COLS, ROWS = 32, 8
CELL, GAP = 16, 3
STEP = CELL + GAP
TREE_X, TREE_Y = 70, 240


def leaf_xy(i):
    return (TREE_X + (i % COLS) * STEP, TREE_Y + (i // COLS) * STEP)


def draw_tree(d, t_draw, claim_leaf_on=None, tx_leaf_on=None, burned=()):
    n = int(256 * max(0.0, min(1.0, t_draw)))
    for i in range(n):
        x, y = leaf_xy(i)
        if i in burned:
            col = SPENT
        elif i in (claim_leaf_on, tx_leaf_on):
            col = HILITE
        else:
            col = CLAIM if i < 128 else TX
        d.rounded_rectangle([x, y, x + CELL, y + CELL], radius=2, fill=col)


def header(d, step, title):
    text(d, (60, 96), step, 16, DIM)
    text(d, (60, 122), title, 26, TEXT, True)


def account_panel(d, balance, seq, seq_flash=False):
    panel(d, (726, 190, 1040, 400))
    text(d, (746, 204), "ACCOUNT alice", 16, DIM)
    for i, (k, v) in enumerate([("balance", balance), ("seq", seq), ("P", "3f9c…a71d")]):
        y = 246 + i * 46
        text(d, (748, y), k, 18, DIM)
        text(d, (1026, y), v, 21, TEXT, True, "ra")


# ---- phases ----------------------------------------------------------------
PH = [(0.0, 1.4), (1.4, 4.3), (4.3, 7.6), (7.6, 11.0), (11.0, 12.6)]
TOTAL = PH[-1][1]


def scene_title(d, t):
    text(d, (W / 2, 170), "How a SealStore payment works", 44, TEXT, True, "mm")
    text(d, (W / 2, 226),
         "no ECDSA anywhere: every payment is authorised by a one-time WOTS+ key",
         20, DIM, False, "mm")
    if t > 0.35:
        text(d, (W / 2, 300), "the hard part is not the signature", 22, ACCENT, True, "mm")
        text(d, (W / 2, 336), "it is making sure a one-time key is used exactly once", 22, TEXT, anchor="mm")
    if t > 0.7:
        text(d, (W / 2, 416), "4 steps", 18, DIM, anchor="mm")


def scene_account(d, t):
    header(d, "1 / 4", "The account is a Merkle root and a sequence")
    panel(d, (60, 190, 700, 400))
    text(d, (78, 204), "256 one-time keys committed under P", 16, DIM)
    draw_tree(d, ease(t / 0.55))
    account_panel(d, "1000", "0")

    if t > 0.55:
        swatch(d, (62, 424), CLAIM)
        text(d, (82, 420), "128 claim keys", 17, CLAIM)
        swatch(d, (250, 424), TX)
        text(d, (270, 420), "128 transaction keys", 17, TX)
        text(d, (W / 2, 476), "the address IS the root: it commits to every key at once", 20, TEXT, anchor="mm")
        text(d, (W / 2, 508), "spending key 0 reveals nothing about key 1", 18, DIM, anchor="mm")


def scene_race(d, t):
    header(d, "2 / 4", "Two wallets race for the same sequence")
    panel(d, (60, 190, 700, 400))
    text(d, (78, 204), "256 one-time keys committed under P", 16, DIM)
    draw_tree(d, 1.0, claim_leaf_on=0 if t > 0.42 else None)
    account_panel(d, "1000", "0")

    # two wallets, equal by construction
    for bx, label, lit in ((70, "wallet A", t > 0.62), (320, "wallet B", False)):
        panel(d, (bx, 430, bx + 200, 512), outline=TEXT if lit else BORDER)
        text(d, (bx + 100, 448), label, 18, TEXT if lit else DIM, True, "ma")
        text(d, (bx + 100, 478), "ClaimSeq(from,0)", 15, DIM, anchor="ma")

    if t > 0.30:
        text(d, (295, 466), "=", 30, ACCENT, True, "mm")

    # chain box
    panel(d, (620, 430, 1040, 512), outline=ACCENT if t > 0.62 else BORDER)
    text(d, (640, 444), "the chain decides", 17, ACCENT if t > 0.62 else DIM, True)
    if t > 0.62:
        text(d, (640, 476), "Pending{seq 0, expiry h+100}", 16, TEXT)
    else:
        text(d, (640, 476), "one reservation per sequence", 16, DIM)

    if t > 0.30:
        arrow(d, (526, 470), (612, 470), ACCENT)

    if t > 0.72:
        text(d, (W / 2, 552),
             "identical bytes → same key, same signature → nothing leaks", 18, TEXT, anchor="mm")


def scene_settle(d, t):
    header(d, "3 / 4", "The winner settles with the other region's key")
    panel(d, (60, 190, 700, 400))
    text(d, (78, 204), "256 one-time keys committed under P", 16, DIM)
    draw_tree(d, 1.0,
              claim_leaf_on=0 if t < 0.55 else None,
              tx_leaf_on=128 if t > 0.30 else None,
              burned=(0, 128) if t > 0.86 else ())
    account_panel(d, "990" if t > 0.86 else "1000", "1" if t > 0.86 else "0")

    panel(d, (70, 430, 520, 512))
    text(d, (90, 444), "wallet A · the claim winner", 17, TEXT, True)
    text(d, (90, 476), "signs the body with key 128", 15, DIM)
    if t > 0.30:
        arrow(d, (528, 470), (612, 470), TX)
    panel(d, (620, 430, 1040, 512), outline=TX if t > 0.30 else BORDER)
    text(d, (640, 444), "verify signature against P", 17, TX if t > 0.30 else DIM, True)
    text(d, (640, 476), "816 B · one-time key, burned", 15, DIM)

    if t > 0.86:
        text(d, (W / 2, 552), "balance moves · seq 0 → 1 · keys 0 and 128 never sign again", 18, TEXT, anchor="mm")


def scene_summary(d, t):
    text(d, (W / 2, 150), "4 / 4", 16, DIM, anchor="mm")
    text(d, (W / 2, 190), "One key. One message. Enforced by consensus.", 34, TEXT, True, "mm")
    for i, line in enumerate([
        "the chain, not the client, decides which key may sign",
        "concurrent claims are byte-identical, so neither leaks",
        "an unsettled claim expires; it cannot brick the account",
    ]):
        if t > 0.10 + i * 0.16:
            text(d, (250, 264 + i * 40), "· " + line, 20, DIM, False, "lm")
    if t > 0.62:
        text(d, (W / 2, 406), "816 B signature · 2 blocks per send · SHA-256 only", 22, ACCENT, True, "mm")
        text(d, (W / 2, 452), "github.com/mkrzyzan/sealstore", 18, DIM, anchor="mm")


SCENES = [scene_title, scene_account, scene_race, scene_settle, scene_summary]


def draw_frame(i):
    t_global = i / FPS
    img = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(img)
    for (start, end), fn in zip(PH, SCENES):
        if start <= t_global < end:
            fn(d, (t_global - start) / (end - start))
            break
    else:
        SCENES[-1](d, 1.0)
    return img


def main():
    """Write the full loop, or a feed-length cut with --short.

    The full loop is for the README. The short cut drops the title and summary
    scenes because a 12 s loop autoplays badly in a LinkedIn or X feed.
    """
    short = "--short" in sys.argv
    if short:
        first, last = int(PH[1][0] * FPS), int(PH[3][1] * FPS)
    else:
        first, last = 0, int(TOTAL * FPS)

    frames = [draw_frame(i) for i in range(first, last)]
    name = "claim-reveal-short.gif" if short else "claim-reveal.gif"
    out = os.path.join(os.path.dirname(os.path.abspath(__file__)), name)
    frames[0].save(out, save_all=True, append_images=frames[1:],
                   duration=int(1000 / FPS), loop=0, optimize=True)
    print(f"wrote {out}  {last - first} source frames  {os.path.getsize(out)/1024:.0f} KiB")


if __name__ == "__main__":
    main()
