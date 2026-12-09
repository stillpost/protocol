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


def light_card(W, H, headline, sub_lines):
    p = []
    p.append(f'<rect width="{W}" height="{H}" fill="{B.PAPER}"/>')
    # the mark, large, bleeding off the right edge
    ms = H * 0.78
    p.append(f'<g transform="translate({W-ms*0.92:.1f},{(H-ms)/2:.1f}) scale({ms/200:.4f})">{B.mark(B.INK, B.INK, B.SEAL)}</g>')
    lk, lh = lockup_at(W * 0.075, H * 0.12, W * 0.30, B.INK, B.POST, B.SEAL)
    p.append(lk)
    y = H * 0.50
    p.append(text(W * 0.075, y, headline, H * 0.105, B.INK, 700, -1))
    y += H * 0.095
    for line in sub_lines:
        p.append(text(W * 0.075, y, line, H * 0.052, "#5B6075"))
        y += H * 0.07
    p.append(f'<rect x="{W*0.075}" y="{H*0.865}" width="{W*0.05}" height="4" fill="{B.SEAL}"/>')
    p.append(text(W * 0.075, H * 0.93, "stillpost.dev", H * 0.044, B.POST, 600, 0.5))
    return f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}">{"".join(p)}</svg>'


def dark_card(W, H):
    bg = "#14152B"
    p = [f'<defs><linearGradient id="g" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#1B1D38"/><stop offset="1" stop-color="#101126"/></linearGradient></defs>',
         f'<rect width="{W}" height="{H}" fill="url(#g)"/>']
    ms = H * 0.95
    p.append(f'<g opacity="0.16" transform="translate({W-ms*0.78:.1f},{(H-ms)/2:.1f}) scale({ms/200:.4f})">{B.mark(B.INK_D, B.INK_D, B.SEAL_D)}</g>')
    lk, lh = lockup_at(W * 0.07, H * 0.10, W * 0.26, B.INK_D, B.POST_D, B.SEAL_D)
    p.append(lk)
    x = W * 0.07
    p.append(text(x, H * 0.42, "The private messenger that", H * 0.088, "#E8EAF2", 700, -1))
    p.append(text(x, H * 0.42 + H * 0.105, "proves it in public.", H * 0.088, "#8CAAEE", 700, -1))
    sub = ["End-to-end encrypted messaging. Post-quantum cryptography.", "No phone numbers. Relays that carry sealed letters,", "and can never read one."]
    y = H * 0.68
    for s in sub:
        p.append(text(x, y, s, H * 0.037, "#A8AEC8")); y += H * 0.056
    p.append(f'<rect x="{x}" y="{H*0.865}" width="{W-2*x}" height="1" fill="#FFFFFF" fill-opacity="0.12"/>')
    p.append(text(x, H * 0.935, "stillpost.dev", H * 0.04, "#8CAAEE", 600))
    p.append(text(W - x, H * 0.935, "SPT/1 · OPEN PROTOCOL · OPEN SOURCE", H * 0.03, "#7A8194", 400, 2, "end"))
    return f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}">{"".join(p)}</svg>'


def render(svg, out):
    tmp = out + ".svg"
    open(tmp, "w").write(svg)
    subprocess.run(["resvg", tmp, out], check=True)
    os.remove(tmp)


def main(outdir):
    os.makedirs(outdir, exist_ok=True)
    render(light_card(1280, 640, "The web client", ["Encrypted letters, calls and files,", "entirely in the browser."]), f"{outdir}/og-web.png")
    render(light_card(1280, 640, "The SPT/1 wire protocol", ["The Rust core that seals and opens", "every letter."]), f"{outdir}/social-protocol.png")
    render(light_card(1280, 640, "The relay", ["Holds sealed letters until their", "recipients collect them."]), f"{outdir}/social-relay.png")
    render(dark_card(1200, 630), f"{outdir}/og-landing.png")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else ".")
