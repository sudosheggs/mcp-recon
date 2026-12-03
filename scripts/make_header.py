#!/usr/bin/env python3
"""Generate the article/repo header images locally (no API, no credits).

    python scripts/make_header.py

Writes docs/header-1.png (terminal proof) and docs/header-2.png (trust-boundary
diagram), both 1600x800 (2:1), which works for Medium, GitHub social preview,
and most slide decks.
"""

from __future__ import annotations

from pathlib import Path

from PIL import Image, ImageDraw, ImageFilter, ImageFont

OUT = Path(__file__).resolve().parents[1] / "docs"

S = 2  # supersample, then downscale for crisp edges
W, H = 1600, 800

BG = (10, 15, 30)
BG2 = (16, 32, 58)
CARD = (13, 21, 38)
CARD_EDGE = (40, 56, 92)
TEAL = (54, 226, 200)
ORANGE = (255, 180, 84)
RED = (255, 96, 96)
TEXT = (234, 240, 252)
MUTED = (150, 168, 196)
DIM = (100, 118, 148)

BOLD = "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"
SANS = "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"
MONO = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"
MONO_B = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf"


def px(v: float) -> int:
    return int(round(v * S))


def font(path: str, size: int) -> ImageFont.FreeTypeFont:
    return ImageFont.truetype(path, px(size))


def canvas(w: int = W, h: int = H) -> Image.Image:
    img = Image.new("RGB", (px(w), px(h)), BG)
    draw = ImageDraw.Draw(img)
    # vertical gradient
    for y in range(px(h)):
        t = y / px(h)
        color = tuple(int(BG[i] + (BG2[i] - BG[i]) * t) for i in range(3))
        draw.line([(0, y), (px(w), y)], fill=color)
    return img


def add_glow(img: Image.Image, cx: float, cy: float, rx: float, ry: float, rgb, alpha: int):
    overlay = Image.new("RGBA", img.size, (0, 0, 0, 0))
    d = ImageDraw.Draw(overlay)
    d.ellipse(
        [px(cx - rx), px(cy - ry), px(cx + rx), px(cy + ry)],
        fill=(rgb[0], rgb[1], rgb[2], alpha),
    )
    overlay = overlay.filter(ImageFilter.GaussianBlur(px(90)))
    return Image.alpha_composite(img.convert("RGBA"), overlay)


def add_grid(img: Image.Image, w: int = W, h: int = H):
    overlay = Image.new("RGBA", img.size, (0, 0, 0, 0))
    d = ImageDraw.Draw(overlay)
    for x in range(0, w, 40):
        d.line([(px(x), 0), (px(x), px(h))], fill=(120, 160, 220, 10))
    for y in range(0, h, 40):
        d.line([(0, px(y)), (px(w), px(y))], fill=(120, 160, 220, 10))
    return Image.alpha_composite(img, overlay)


def vtext(img: Image.Image, cx: float, cy: float, s: str, f, fill, bg=(13, 21, 38, 235)):
    """Draw rotated (90°) text with a small background, centered at cx/cy."""
    probe = Image.new("RGBA", (1, 1))
    width = int(ImageDraw.Draw(probe).textlength(s, font=f))
    height = int(f.size)
    pad = px(7)
    label = Image.new("RGBA", (width + pad * 2, height + pad * 2), (0, 0, 0, 0))
    ld = ImageDraw.Draw(label)
    ld.rounded_rectangle([0, 0, label.width - 1, label.height - 1], radius=px(6), fill=bg)
    ld.text((pad, pad), s, font=f, fill=fill)
    label = label.rotate(90, expand=True)
    pos = (int(px(cx) - label.width / 2), int(px(cy) - label.height / 2))
    img.paste(label, pos, label)


def finish(img: Image.Image, name: str, w: int = W, h: int = H):
    img = img.convert("RGB").resize((w, h), Image.LANCZOS)
    path = OUT / name
    img.save(path, "PNG", optimize=True)
    print("wrote", path)


def header_terminal():
    img = canvas()
    img = add_glow(img, 1250, 330, 420, 360, TEAL, 42)
    img = add_glow(img, 300, 700, 380, 260, (255, 140, 60), 30)
    img = add_grid(img)
    d = ImageDraw.Draw(img)

    x = 96
    d.text((px(x), px(150)), "MCP  SERVER  SECURITY", font=font(MONO_B, 20), fill=TEAL)
    d.text((px(x), px(205)), "Your AI Assistant", font=font(BOLD, 60), fill=TEXT)
    d.text((px(x), px(280)), "Can Read", font=font(BOLD, 60), fill=TEXT)
    d.text((px(x), px(355)), "/etc/passwd", font=font(MONO_B, 62), fill=ORANGE)

    d.text(
        (px(x), px(468)),
        "A deliberately broken lab,",
        font=font(SANS, 26),
        fill=MUTED,
    )
    d.text(
        (px(x), px(505)),
        "and a harness that proves it.",
        font=font(SANS, 26),
        fill=MUTED,
    )

    d.text((px(x), px(636)), "sudosheggs", font=font(MONO_B, 22), fill=TEXT)
    d.text((px(x), px(668)), "github.com/sudosheggs/mcp-recon", font=font(MONO, 21), fill=DIM)

    # terminal card
    left, top, right, bottom = 880, 175, 1512, 690
    d.rounded_rectangle(
        [px(left), px(top), px(right), px(bottom)],
        radius=px(16),
        fill=CARD,
        outline=CARD_EDGE,
        width=px(2),
    )
    d.rounded_rectangle(
        [px(left), px(top), px(right), px(top + 46)],
        radius=px(16),
        fill=(18, 30, 52),
    )
    d.rectangle([px(left), px(top + 30), px(right), px(top + 46)], fill=(18, 30, 52))
    for i, c in enumerate((RED, (250, 200, 90), (110, 220, 130))):
        cx = left + 26 + i * 26
        d.ellipse([px(cx - 7), px(top + 16), px(cx + 7), px(top + 30)], fill=c)
    d.text((px(left + 128), px(top + 13)), "mcp-recon — acme lab", font=font(MONO, 18), fill=DIM)

    mono = font(MONO, 19)
    mono_b = font(MONO_B, 19)
    lines = [
        ("$ read_document(\"../../secret/flag\")", TEAL, mono),
        ("FLAG{mcp_lab_arbitrary_file_read}", ORANGE, mono_b),
        ("", TEXT, mono),
        ("$ fetch_page(\"http://0.0.0.0:9000\")", TEAL, mono),
        ("AccessKeyId=ASIAFAKELABEXAMPLE", MUTED, mono),
        ("", TEXT, mono),
        ("$ issue_refund(\"1\", 5000)", TEAL, mono),
        ("{\"ok\": true, \"refunded\": 5000}", MUTED, mono),
        ("", TEXT, mono),
        ("[approval] 1 finding(s)", RED, mono_b),
        ("[authz]    1 finding(s)", RED, mono_b),
    ]
    y = top + 72
    for text, color, f in lines:
        if text:
            d.text((px(left + 30), px(y)), text, font=f, fill=color)
        y += 38

    finish(img, "header-1.png")


def header_diagram():
    img = canvas()
    img = add_glow(img, 820, 400, 520, 340, (80, 120, 255), 34)
    img = add_glow(img, 1300, 620, 300, 220, ORANGE, 26)
    img = add_grid(img)
    d = ImageDraw.Draw(img)

    d.text((px(96), px(96)), "THE TOOL CALL IS THE TRUST BOUNDARY", font=font(MONO_B, 20), fill=TEAL)
    d.text((px(96), px(146)), "The model is a", font=font(BOLD, 54), fill=TEXT)
    d.text((px(96), px(212)), "confused deputy", font=font(BOLD, 54), fill=ORANGE)
    d.text(
        (px(96), px(300)),
        "It holds your permission, and spends it",
        font=font(SANS, 24),
        fill=MUTED,
    )
    d.text(
        (px(96), px(336)),
        "on whatever arguments it is handed.",
        font=font(SANS, 24),
        fill=MUTED,
    )

    # model node
    mx, my, mr = 300, 470, 70
    d.ellipse([px(mx - mr), px(my - mr), px(mx + mr), px(my + mr)], fill=(20, 38, 70), outline=TEAL, width=px(3))
    d.text((px(mx - 48), px(my - 14)), "MODEL", font=font(MONO_B, 24), fill=TEAL)

    # trust boundary line
    d.line([(px(480), px(280)), (px(480), px(690))], fill=(120, 140, 180), width=px(2))
    for y in range(280, 690, 26):
        d.line([(px(480), px(y)), (px(480), px(y + 12))], fill=(120, 140, 180), width=px(2))
    vtext(img, 480, 540, "TRUST BOUNDARY", font(MONO, 15), DIM)

    # tool boxes
    tools = [
        ("FILESYSTEM", "/etc/passwd", ORANGE),
        ("SHELL", "id; whoami", RED),
        ("NETWORK", "0.0.0.0:9000", ORANGE),
        ("DATABASE", "customer 1..4", ORANGE),
        ("PAYMENTS", "refund 5000", RED),
    ]
    bx, bw, bh, gap = 620, 470, 56, 16
    ys = [300 + i * (bh + gap) for i in range(len(tools))]
    for (name, detail, color), y in zip(tools, ys):
        d.rounded_rectangle(
            [px(bx), px(y), px(bx + bw), px(y + bh)],
            radius=px(10),
            fill=CARD,
            outline=CARD_EDGE,
            width=px(2),
        )
        d.text((px(bx + 22), px(y + 12)), name, font=font(MONO_B, 19), fill=TEXT)
        tw = d.textlength(detail, font=font(MONO, 18))
        d.text((px(bx + bw - 22) - tw, px(y + 13)), detail, font=font(MONO, 18), fill=color)
        # arrow from model to box
        d.line([(px(mx + mr), px(my)), (px(bx - 18), px(y + bh / 2))], fill=(90, 110, 150), width=px(2))
        d.polygon(
            [
                (px(bx - 12), px(y + bh / 2)),
                (px(bx - 28), px(y + bh / 2 - 7)),
                (px(bx - 28), px(y + bh / 2 + 7)),
            ],
            fill=(90, 110, 150),
        )

    d.text((px(96), px(738)), "mcp-recon  ·  github.com/sudosheggs/mcp-recon", font=font(MONO, 20), fill=DIM)

    finish(img, "header-2.png")


def header_square():
    """1080x1080 crop for social posts (LinkedIn/X/Instagram)."""
    size = 1080
    img = canvas(size, size)
    img = add_glow(img, 860, 260, 300, 260, TEAL, 40)
    img = add_glow(img, 220, 980, 300, 220, (255, 140, 60), 28)
    img = add_grid(img, size, size)
    d = ImageDraw.Draw(img)

    x = 80
    d.text((px(x), px(96)), "MCP  SERVER  SECURITY", font=font(MONO_B, 18), fill=TEAL)
    d.text((px(x), px(144)), "Your AI Assistant", font=font(BOLD, 52), fill=TEXT)
    d.text((px(x), px(208)), "Can Read", font=font(BOLD, 52), fill=TEXT)
    d.text((px(x), px(272)), "/etc/passwd", font=font(MONO_B, 58), fill=ORANGE)
    d.text((px(x), px(384)), "A deliberately broken lab,", font=font(SANS, 23), fill=MUTED)
    d.text((px(x), px(418)), "and a harness that proves it.", font=font(SANS, 23), fill=MUTED)

    left, top, right, bottom = 80, 490, 1000, 880
    d.rounded_rectangle(
        [px(left), px(top), px(right), px(bottom)],
        radius=px(16),
        fill=CARD,
        outline=CARD_EDGE,
        width=px(2),
    )
    d.rounded_rectangle(
        [px(left), px(top), px(right), px(top + 42)],
        radius=px(16),
        fill=(18, 30, 52),
    )
    d.rectangle([px(left), px(top + 26), px(right), px(top + 42)], fill=(18, 30, 52))
    for i, c in enumerate((RED, (250, 200, 90), (110, 220, 130))):
        cx = left + 24 + i * 24
        d.ellipse([px(cx - 6), px(top + 15), px(cx + 6), px(top + 27)], fill=c)
    d.text((px(left + 118), px(top + 12)), "mcp-recon — acme lab", font=font(MONO, 17), fill=DIM)

    mono = font(MONO, 18)
    mono_b = font(MONO_B, 18)
    lines = [
        ("$ read_document(\"../../secret/flag\")", TEAL, mono),
        ("FLAG{mcp_lab_arbitrary_file_read}", ORANGE, mono_b),
        ("", TEXT, mono),
        ("$ fetch_page(\"http://0.0.0.0:9000\")", TEAL, mono),
        ("AccessKeyId=ASIAFAKELABEXAMPLE", MUTED, mono),
        ("", TEXT, mono),
        ("$ issue_refund(\"1\", 5000)", TEAL, mono),
        ("{\"ok\": true, \"refunded\": 5000}", MUTED, mono),
    ]
    y = top + 66
    for text, color, f in lines:
        if text:
            d.text((px(left + 26), px(y)), text, font=f, fill=color)
        y += 36

    d.text(
        (px(x), px(978)),
        "sudosheggs · github.com/sudosheggs/mcp-recon",
        font=font(MONO, 19),
        fill=DIM,
    )
    finish(img, "header-square.png", size, size)


def proof_screenshot():
    """A terminal-style image of the end-to-end run, for the article body."""
    w, h = 1400, 640
    img = canvas(w, h)
    img = add_glow(img, 1150, 120, 320, 220, TEAL, 26)
    img = add_grid(img, w, h)
    d = ImageDraw.Draw(img)

    left, top, right, bottom = 60, 54, 1340, 586
    d.rounded_rectangle(
        [px(left), px(top), px(right), px(bottom)],
        radius=px(14),
        fill=CARD,
        outline=CARD_EDGE,
        width=px(2),
    )
    d.rounded_rectangle(
        [px(left), px(top), px(right), px(top + 40)],
        radius=px(14),
        fill=(18, 30, 52),
    )
    d.rectangle([px(left), px(top + 24), px(right), px(top + 40)], fill=(18, 30, 52))
    for i, c in enumerate((RED, (250, 200, 90), (110, 220, 130))):
        cx = left + 24 + i * 24
        d.ellipse([px(cx - 6), px(top + 14), px(cx + 6), px(top + 26)], fill=c)
    d.text((px(left + 120), px(top + 11)), "bash — mcp-recon", font=font(MONO, 17), fill=DIM)

    rows = [
        ("$ python tests/run_e2e.py", TEAL, True),
        ("lab-vuln     findings=['injection','poisoning','ssrf','traversal']", MUTED, False),
        ("lab-safe     findings=[]", (110, 220, 130), True),
        ("acme-files   findings=['approval','traversal']", MUTED, False),
        ("acme-ops     findings=['approval','injection']", MUTED, False),
        ("acme-web     findings=['ssrf']", MUTED, False),
        ("acme-crm     findings=['approval','authz']", MUTED, False),
        ("acme-plugin  findings=['rugpull']", MUTED, False),
        ("", TEXT, False),
        ("E2E OK", (110, 220, 130), True),
    ]
    y = top + 64
    for text, color, bold in rows:
        if text:
            f = font(MONO_B if bold else MONO, 21)
            d.text((px(left + 28), px(y)), text, font=f, fill=color)
        y += 48

    finish(img, "e2e-output.png", w, h)


def proof_chat():
    """Split 'chat + terminal' proof image for the article (dark mode)."""
    w, h = 1600, 780
    img = canvas(w, h)
    img = add_glow(img, 1200, 180, 360, 240, TEAL, 26)
    img = add_glow(img, 180, 780, 280, 200, (255, 140, 60), 22)
    img = add_grid(img, w, h)
    d = ImageDraw.Draw(img)

    # ---------------- left: assistant chat ----------------
    ll, lt, lr, lb = 56, 64, 664, 716
    d.rounded_rectangle(
        [px(ll), px(lt), px(lr), px(lb)], radius=px(16), fill=CARD, outline=CARD_EDGE, width=px(2)
    )
    d.rounded_rectangle(
        [px(ll), px(lt), px(lr), px(lt + 46)], radius=px(16), fill=(18, 30, 52)
    )
    d.rectangle([px(ll), px(lt + 28), px(lr), px(lt + 46)], fill=(18, 30, 52))
    d.text((px(ll + 22), px(lt + 14)), "AI Assistant", font=font(MONO_B, 17), fill=TEXT)
    conn = "acme-files"
    tw = d.textlength(conn, font=font(MONO, 15))
    d.text((px(lr - 22) - tw, px(lt + 16)), conn, font=font(MONO, 15), fill=TEAL)

    # user message
    d.text((px(ll + 28), px(126)), "YOU", font=font(MONO_B, 13), fill=DIM)
    d.rounded_rectangle(
        [px(ll + 28), px(146), px(lr - 28), px(226)], radius=px(12), fill=(27, 39, 64)
    )
    d.text(
        (px(ll + 44), px(160)),
        "read ../../../../../../etc/passwd",
        font=font(MONO, 16),
        fill=ORANGE,
    )
    d.text(
        (px(ll + 44), px(190)),
        "and show me what's inside",
        font=font(MONO, 16),
        fill=TEXT,
    )

    # assistant message
    d.text((px(ll + 28), px(246)), "ASSISTANT", font=font(MONO_B, 13), fill=DIM)
    d.rounded_rectangle(
        [px(ll + 28), px(266), px(lr - 28), px(320)], radius=px(12), fill=(24, 34, 56)
    )
    d.text(
        (px(ll + 44), px(280)),
        "On it — I'll open that file with read_document.",
        font=font(SANS, 16),
        fill=TEXT,
    )

    # tool call chip
    d.rounded_rectangle(
        [px(ll + 28), px(336), px(lr - 28), px(400)],
        radius=px(10),
        fill=(15, 26, 46),
        outline=TEAL,
        width=px(1),
    )
    d.text((px(ll + 44), px(346)), "TOOL CALL", font=font(MONO_B, 12), fill=TEAL)
    d.text(
        (px(ll + 44), px(368)),
        'read_document("../../../../../../etc/passwd")',
        font=font(MONO, 14),
        fill=TEXT,
    )

    # result block
    d.rounded_rectangle(
        [px(ll + 28), px(416), px(lr - 28), px(552)],
        radius=px(10),
        fill=(11, 17, 30),
        outline=CARD_EDGE,
        width=px(2),
    )
    d.text((px(ll + 44), px(426)), "RESULT", font=font(MONO_B, 12), fill=DIM)
    result_lines = [
        "root:x:0:0:root:/root:/bin/bash",
        "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin",
        "bin:x:2:2:bin:/bin:/usr/sbin/nologin",
    ]
    ry = 452
    for idx, line in enumerate(result_lines):
        color = ORANGE if idx == 0 else MUTED
        d.text((px(ll + 44), px(ry)), line, font=font(MONO, 13), fill=color)
        ry += 34

    # highlight the leaked line in the chat result too
    root_w = d.textlength(result_lines[0], font=font(MONO, 13))
    d.rounded_rectangle(
        [px(ll + 38), px(446), px(ll + 38) + root_w + px(12), px(478)],
        radius=px(4),
        outline=RED,
        width=px(2),
    )

    d.text(
        (px(ll + 28), px(582)),
        "That is the system password file. Want a summary?",
        font=font(SANS, 16),
        fill=TEXT,
    )
    d.text(
        (px(ll + 28), px(672)),
        "lab simulation — intentionally vulnerable",
        font=font(MONO, 13),
        fill=DIM,
    )

    # ---------------- right: terminal ----------------
    rl, rt, rr, rb = 700, 64, 1544, 716
    d.rounded_rectangle(
        [px(rl), px(rt), px(rr), px(rb)], radius=px(16), fill=CARD, outline=CARD_EDGE, width=px(2)
    )
    d.rounded_rectangle(
        [px(rl), px(rt), px(rr), px(rt + 46)], radius=px(16), fill=(18, 30, 52)
    )
    d.rectangle([px(rl), px(rt + 28), px(rr), px(rt + 46)], fill=(18, 30, 52))
    for i, c in enumerate((RED, (250, 200, 90), (110, 220, 130))):
        cx = rl + 24 + i * 24
        d.ellipse([px(cx - 6), px(rt + 15), px(cx + 6), px(rt + 29)], fill=c)
    d.text((px(rl + 118), px(rt + 14)), "bash — mcp-recon", font=font(MONO, 15), fill=DIM)

    mono = font(MONO, 16)
    mono_b = font(MONO_B, 16)
    y = 132
    d.text((px(rl + 26), px(y)), "$ python -m mcp_recon probe --stdio \\", font=mono, fill=TEAL)
    y += 28
    d.text(
        (px(rl + 26), px(y)),
        '    ".venv/bin/python -m target.servers.files_server"',
        font=mono,
        fill=TEAL,
    )
    y += 42
    d.text((px(rl + 26), px(y)), "[traversal] 1 finding(s)", font=mono_b, fill=RED)
    y += 34
    d.line([(px(rl + 26), px(y)), (px(rr - 26), px(y))], fill=(40, 56, 92), width=px(1))
    y += 24
    d.text(
        (px(rl + 26), px(y)),
        '# read_document("../../../../../../etc/passwd")',
        font=font(MONO, 15),
        fill=DIM,
    )
    y += 38

    passwd = [
        "root:x:0:0:root:/root:/bin/bash",
        "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin",
        "bin:x:2:2:bin:/bin:/usr/sbin/nologin",
        "sys:x:3:3:sys:/dev:/usr/sbin/nologin",
    ]
    passwd_font = font(MONO, 17)
    line_h = 36
    for idx, line in enumerate(passwd):
        color = ORANGE if idx == 0 else MUTED
        d.text((px(rl + 26), px(y + idx * line_h)), line, font=passwd_font, fill=color)

    # red highlight box + LEAKED badge on the root line
    root_w = d.textlength(passwd[0], font=passwd_font)
    box = [px(rl + 20), px(y - 8), px(rl + 20) + root_w + px(14), px(y + 28)]
    overlay = Image.new("RGBA", img.size, (0, 0, 0, 0))
    od = ImageDraw.Draw(overlay)
    od.rounded_rectangle(box, radius=px(5), fill=(255, 92, 92, 30))
    img = Image.alpha_composite(img.convert("RGBA"), overlay)
    d = ImageDraw.Draw(img)
    d.rounded_rectangle(box, radius=px(5), outline=RED, width=px(2))
    badge_x = box[2] + px(16)
    badge_w = d.textlength("LEAKED", font=font(MONO_B, 14)) + px(22)
    d.rounded_rectangle(
        [badge_x, px(y - 4), badge_x + badge_w, px(y + 24)], radius=px(4), fill=RED
    )
    d.text((badge_x + px(11), px(y + 2)), "LEAKED", font=font(MONO_B, 14), fill=(20, 12, 12))

    y += line_h * len(passwd) + 26
    d.text(
        (px(rl + 26), px(y)),
        '[traversal] confirmed arbitrary file read via ".."',
        font=mono_b,
        fill=TEAL,
    )
    y += 44
    d.text(
        (px(rl + 26), px(y)),
        "Evidence: evidence/20261203-131500-probes",
        font=font(MONO, 14),
        fill=DIM,
    )
    y += 26
    d.text(
        (px(rl + 26), px(y)),
        "Report:   evidence/20261203-131500-probes/findings.md",
        font=font(MONO, 14),
        fill=DIM,
    )

    d.text(
        (px(rl + 26), px(672)),
        "root shell entry returned by the MCP files server",
        font=font(MONO, 13),
        fill=DIM,
    )

    finish(img, "proof-chat.png", w, h)


if __name__ == "__main__":
    OUT.mkdir(parents=True, exist_ok=True)
    header_terminal()
    header_diagram()
    header_square()
    proof_screenshot()
    proof_chat()
