#!/usr/bin/env python3
"""Open Graph / social-preview images built from the logo geometry.

    python3 og.py <outdir>      # writes the four images below into <outdir>
    needs: resvg. Text is set in the system sans (Helvetica Neue), which is
    fine here: these are rasters, never the canonical logo.

        og-web.png            1280x640  client-web  (web.stillpost.dev)
        social-protocol.png   1280x640  protocol repo card
        social-relay.png      1280x640  relay repo card
        og-landing.png        1200x630  stillpost.dev (dark)
"""
import os, subprocess, sys
import build as B

SAN = "Helvetica Neue,Helvetica,Arial,sans-serif"


def text(x, y, s, size, fill, weight=400, ls=0, anchor="start"):
    return (f'<text x="{x}" y="{y}" font-family="{SAN}" font-size="{size}" font-weight="{weight}" '
            f'letter-spacing="{ls}" fill="{fill}" text-anchor="{anchor}">{s}</text>')


def lockup_at(x, y, width, still, post, dot):
    inner, w, h = B.lockup(still, post, dot)
    k = width / w
    return f'<g transform="translate({x},{y}) scale({k:.4f})">{inner}</g>', h * k


# Catppuccin Mocha
BASE, MANTLE, CRUST = "#1E1E2E", "#181825", "#11111B"
TEXT, SUB, OVER, SURF = "#CDD6F4", "#A6ADC8", "#7F849C", "#313244"
TEAL, BLUE = "#94E2D5", "#89B4FA"


def card(W, H, headline_lines, sub_lines, foot_right="", hl_size=0.085, mark_k=None, sub_size=0.043):
    """Dark Mocha card: lockup, headline, subtitle on the left; the whole mark
    (never cropped) on the right."""
    k = mark_k or H * 0.0036
    p = [f'<defs><linearGradient id="g" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="{BASE}"/>'
         f'<stop offset="1" stop-color="{MANTLE}"/></linearGradient></defs>',
         f'<rect width="{W}" height="{H}" fill="url(#g)"/>']
    # the mark: content spans x 5..195, y 21..179 of its 200 box
    tx = W - W * 0.06 - 195 * k
    ty = (H - 200 * k) / 2
    p.append(f'<g transform="translate({tx:.1f},{ty:.1f}) scale({k:.4f})">{B.mark(TEXT, TEXT, TEAL)}</g>')
    x = W * 0.075
    lk, lh = lockup_at(x, H * 0.11, W * 0.27, TEXT, TEAL, TEAL)
    p.append(lk)
    y = H * 0.47
    for line in headline_lines:
        p.append(text(x, y, line, H * hl_size, TEXT, 700, -1))
        y += H * hl_size * 1.22
    y += H * 0.03
    for line in sub_lines:
        p.append(text(x, y, line, H * sub_size, SUB))
        y += H * (sub_size + 0.019)
    p.append(f'<rect x="{x}" y="{H * 0.865}" width="{W - 2 * x}" height="1" fill="{TEXT}" fill-opacity="0.12"/>')
    p.append(text(x, H * 0.935, "stillpost.dev", H * 0.04, TEAL, 600, 0.5))
    if foot_right:
        p.append(text(W - x, H * 0.935, foot_right, H * 0.03, OVER, 400, 2, "end"))
    return f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}">{"".join(p)}</svg>'


def render(svg, out):
    tmp = out + ".svg"
    open(tmp, "w").write(svg)
    subprocess.run(["resvg", tmp, out], check=True)
    os.remove(tmp)


def main(outdir):
    os.makedirs(outdir, exist_ok=True)
    foot = "SPT/1 · OPEN PROTOCOL · OPEN SOURCE"
    render(card(1280, 640, ["The web client"], ["Encrypted letters, calls and files,", "entirely in the browser."], foot), f"{outdir}/og-web.png")
    render(card(1280, 640, ["The SPT/1", "wire protocol"], ["The Rust core that seals and opens", "every letter."], foot), f"{outdir}/social-protocol.png")
    render(card(1280, 640, ["The relay"], ["Holds sealed letters until their", "recipients collect them."], foot), f"{outdir}/social-relay.png")
    render(card(1200, 630, ["The private messenger that", "proves it in public."],
                ["End-to-end encrypted messaging. Post-quantum cryptography.", "No phone numbers. Relays that carry sealed letters,", "and can never read one."],
                foot, hl_size=0.082, mark_k=1.4, sub_size=0.037), f"{outdir}/og-landing.png")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else ".")
