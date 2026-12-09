#!/usr/bin/env python3
"""Stillpost logo builder. One source of truth for the mark and the wordmark;
every SVG and raster in this directory is generated from the geometry below.

    python3 build.py            # writes SVGs and PNGs next to this file
    needs: resvg (PNG export). The wordmark is drawn as outlines (strokes with
    round caps), not set in a font, so nothing here depends on installed type.

The mark is a broken seal: a postmark ring that opens to the right, a dot at
its centre, and three lines leaving through the gap. The top line is a wave,
the middle a gentler one, the bottom perfectly level. Waves settling into
stillness: still + post.
"""
import os, subprocess

HERE = os.path.dirname(os.path.abspath(__file__))

# ---- palette -------------------------------------------------------------
INK = "#232746"        # still (light grounds)
POST = "#2A7D77"       # post  (light grounds): the seal teal, a shade deeper
SEAL = "#2E8B7A"       # the dot
PAPER = "#F7F7F5"
INK_D = "#E8EAF2"      # still (dark grounds)
POST_D = "#7FCBBF"
SEAL_D = "#94E2D5"
GREY = "#7A8194"
ACCENTS = {            # Catppuccin accents used by the apps' themes
    "frappe": dict(ink="#C6D0F5", post="#81C8BE", seal="#8CAAEE", bg="#303446"),
    "mocha": dict(ink="#CDD6F4", post="#94E2D5", seal="#89B4FA", bg="#1E1E2E"),
}

# ---- the mark (200 x 200 box) -------------------------------------------
RING = "M137.6 141.9A68 68 0 1 1 137.6 58.1"
WAVES = ("M130 72q10-15 20 0t20 0t20 0",
         "M130 100q10-7 20 0t20 0t20 0",
         "M130 128H190")


def mark(ring, lines, dot, dot_fill=None):
    """The mark in a 200x200 box. `dot_fill` may be a CSS expression."""
    return (f'<path d="{RING}" fill="none" stroke="{ring}" stroke-width="22" stroke-linecap="round"/>'
            f'<circle cx="84" cy="100" r="21" fill="{dot_fill or dot}"/>'
            f'<g fill="none" stroke="{lines}" stroke-width="10" stroke-linecap="round">'
            + "".join(f'<path d="{d}"/>' for d in WAVES) + '</g>')


# ---- the wordmark: monoline, round-capped, 230 units tall ---------------
# baseline y=160, x-height top y=60, ascender y=0, descender y=230
W = 17          # stroke width
R = 41.5        # bowl radius (centre line)


def letter(ch, x):
    """Returns (svg-paths-for-ink, advance). Paths use stroke, no fill."""
    s = lambda d: f'<path d="{d}"/>'
    if ch == "s":
        return s(f"M{x+66} 80C{x+62} 66 {x+50} 61 {x+38} 61C{x+22} 61 {x+13} 70 {x+13} 82"
                 f"C{x+13} 96 {x+26} 101 {x+40} 105C{x+58} 110 {x+68} 118 {x+68} 134"
                 f"C{x+68} 150 {x+56} 159 {x+39} 159C{x+22} 159 {x+10} 152 {x+7} 138"), 78
    if ch == "t":
        return (s(f"M{x+16} 18V134C{x+16} 150 {x+24} 159 {x+40} 159H{x+46}")
                + s(f"M{x} 62H{x+44}")), 52
    if ch == "l":
        return s(f"M{x+9} 0V160"), 18
    if ch == "i":
        return s(f"M{x+9} 62V160"), 18
    if ch == "o":
        return f'<circle cx="{x+9+R}" cy="{110}" r="{R}"/>', 2 * R + W
    if ch == "p":
        return (s(f"M{x+9} 62V230") + f'<circle cx="{x+9+R}" cy="110" r="{R}"/>'), 2 * R + W
    raise ValueError(ch)


GAP = 20


def wordmark(still, post, dot):
    """'stillpost' with `still` and `post` in different inks. The dot of the i
    is the seal dot (its own colour). Returns (svg, width)."""
    x = 0.0
    out_still, out_post, idot = [], [], ""
    for i, ch in enumerate("stillpost"):
        g, adv = letter(ch, x)
        (out_still if i < 5 else out_post).append(g)
        if ch == "i":
            idot = f'<circle cx="{x+9}" cy="24" r="11.5" fill="{dot}"/>'
        x += adv + GAP
    width = x - GAP
    svg = (f'<g fill="none" stroke-width="{W}" stroke-linecap="round" stroke-linejoin="round">'
           f'<g stroke="{still}">{"".join(out_still)}</g><g stroke="{post}">{"".join(out_post)}</g></g>{idot}')
    return svg, width


def lockup(still, post, dot, ring=None, lines=None, dot_fill=None):
    """Mark + wordmark, horizontal. Returns (svg-inner, w, h)."""
    ring = ring or still
    lines = lines or still
    wm, ww = wordmark(still, post, dot)
    k = 0.74                                  # wordmark scale against the 200-unit mark
    gap = 34
    wm_x = 200 + gap
    # centre the x-height band (60..160) on the ring centre (y=100)
    wm_y = 100 - 110 * k
    inner = (mark(ring, lines, dot, dot_fill)
             + f'<g transform="translate({wm_x},{wm_y:.2f}) scale({k})">{wm}</g>')
    return inner, wm_x + ww * k, 200


def svg(w, h, inner, bg=None, pad=0, extra=""):
    b = f'<rect x="{-pad}" y="{-pad}" width="{w+2*pad}" height="{h+2*pad}" fill="{bg}"/>' if bg else ""
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="{-pad} {-pad} {w+2*pad} {h+2*pad}" '
            f'width="{w+2*pad:.0f}" height="{h+2*pad:.0f}">{extra}{b}{inner}</svg>')


def write(name, text):
    open(os.path.join(HERE, name), "w").write(text)


def png(name, size=None, width=None, height=None):
    src = os.path.join(HERE, name + ".svg")
    dst = os.path.join(HERE, name + ".png")
    cmd = ["resvg", src, dst]
    if width: cmd += ["-w", str(width)]
    if height: cmd += ["-h", str(height)]
    if size: cmd += ["-w", str(size), "-h", str(size)]
    subprocess.run(cmd, check=True)


def app_icon_svg(bg, ring, lines, dot, shadow=True, full_bleed=False):
    """1024 canvas. macOS icons sit in an 824 squircle with a soft shadow;
    full_bleed (maskable / iOS) fills the canvas and keeps the mark in the
    central safe zone."""
    if full_bleed:
        inner = f'<rect width="1024" height="1024" fill="{bg}"/><g transform="translate(168,168) scale(3.4)">{mark(ring, lines, dot)}</g>'
        return f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1024 1024" width="1024" height="1024">{inner}</svg>'
    sh = ('<defs><filter id="sh" x="-20%" y="-20%" width="140%" height="150%"><feDropShadow dx="0" dy="14" stdDeviation="16" flood-color="#000" flood-opacity="0.28"/></filter></defs>' if shadow else "")
    flt = 'filter="url(#sh)"' if shadow else ""
    tile = f'<rect x="100" y="100" width="824" height="824" rx="185" fill="{bg}" {flt}/>'
    # mark centred on the tile: 200-unit box -> 560 px
    inner = f'{sh}{tile}<g transform="translate(232,232) scale(2.8)">{mark(ring, lines, dot)}</g>'
    vb = "0 0 1024 1024" if shadow else "100 100 824 824"
    return f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="{vb}" width="1024" height="1024">{inner}</svg>'


def main():
    # ---- marks (bare, no background) --------------------------------
    write("stillpost-mark.svg", svg(200, 200, mark(INK, INK, SEAL)))
    write("stillpost-mark-dark.svg", svg(200, 200, mark(INK_D, INK_D, SEAL_D)))
    write("stillpost-mark-mono.svg", svg(200, 200, mark("currentColor", "currentColor", "currentColor")))
    # accentable: the dot follows --sp-accent (falls back to the seal teal);
    # everything else follows the text colour. Inline it to use the variable.
    write("stillpost-mark-accent.svg", svg(200, 200, mark("currentColor", "currentColor", SEAL, "var(--sp-accent, %s)" % SEAL)))
    for k, a in ACCENTS.items():
        write(f"stillpost-mark-{k}.svg", svg(200, 200, mark(a["ink"], a["ink"], a["seal"]), bg=None))

    # ---- wordmark alone --------------------------------------------
    for name, (s_, p_, d_) in {"": (INK, POST, SEAL), "-dark": (INK_D, POST_D, SEAL_D)}.items():
        wm, ww = wordmark(s_, p_, d_)
        write(f"stillpost-wordmark{name}.svg", svg(ww + W, 230 + W, f'<g transform="translate({W/2},{W/2})">{wm}</g>'))
    wm, ww = wordmark("currentColor", "currentColor", "currentColor")
    write("stillpost-wordmark-mono.svg", svg(ww + W, 230 + W, f'<g transform="translate({W/2},{W/2})">{wm}</g>'))
    wm, ww = wordmark("currentColor", "var(--sp-post, currentColor)", "var(--sp-accent, %s)" % SEAL)
    write("stillpost-wordmark-accent.svg", svg(ww + W, 230 + W, f'<g transform="translate({W/2},{W/2})">{wm}</g>'))

    # ---- lockups (mark + wordmark) ---------------------------------
    def lk(name, still, post, dot, ring=None, lines=None, dot_fill=None, bg=None):
        inner, w, h = lockup(still, post, dot, ring, lines, dot_fill)
        write(name, svg(w, h, inner, bg=bg, pad=14))
    lk("stillpost-logo.svg", INK, POST, SEAL)
    lk("stillpost-logo-dark.svg", INK_D, POST_D, SEAL_D)
    lk("stillpost-logo-mono.svg", "currentColor", "currentColor", "currentColor")
    lk("stillpost-logo-accent.svg", "currentColor", "var(--sp-post, currentColor)", SEAL, ring="currentColor", lines="currentColor", dot_fill="var(--sp-accent, %s)" % SEAL)
    for k, a in ACCENTS.items():
        lk(f"stillpost-logo-{k}.svg", a["ink"], a["post"], a["seal"])

    # ---- favicon: follows the browser's colour scheme; tight crop -------
    fav = ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 18 200 164"><style>'
           ':root{color:%s}@media(prefers-color-scheme:dark){:root{color:%s;--d:%s}}'
           '</style>' % (INK, INK_D, SEAL_D) + mark("currentColor", "currentColor", SEAL, "var(--d,%s)" % SEAL) + '</svg>')
    write("favicon.svg", fav)

    # ---- favicon rasters per colour scheme (mobile browsers and any client
    # that ignores the SVG's media query), tight crop on a square, plus a
    # single-colour icon for Android's themed (monochrome) app icons ------
    def fav_square(ring, dot):
        return svg(200, 200, mark(ring, ring, dot, dot), pad=0)
    for scheme, (r_, d_) in {"light": (INK, SEAL), "dark": (INK_D, SEAL_D)}.items():
        write(f"favicon-{scheme}.svg", fav_square(r_, d_).replace('viewBox="0 0 200 200"', 'viewBox="-4 14 208 172"').replace('width="200" height="200"', 'width="208" height="172"'))
        for n in (32, 48):
            subprocess.run(["resvg", os.path.join(HERE, f"favicon-{scheme}.svg"), os.path.join(HERE, f"favicon-{scheme}-{n}.png"), "-w", str(n), "-h", str(n), "--resources-dir", HERE], check=True)
    # monochrome: opaque black shapes on transparent, inside the 66% safe zone
    mono = ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512" width="512" height="512">'
            '<g transform="translate(110,121) scale(1.5)">' + mark("#000", "#000", "#000", "#000") + '</g></svg>')
    write("icon-monochrome.svg", mono)
    subprocess.run(["resvg", os.path.join(HERE, "icon-monochrome.svg"), os.path.join(HERE, "icon-monochrome-512.png"), "-w", "512", "-h", "512"], check=True)

    # ---- avatar (circular crop for GitHub etc.) --------------------
    av = (f'<rect width="460" height="460" fill="{PAPER}"/>'
          f'<g transform="translate(75,75) scale(1.55)">{mark(INK, INK, SEAL)}</g>')
    write("stillpost-mark-avatar.svg", f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 460 460" width="460" height="460">{av}</svg>')

    # ---- app icons --------------------------------------------------
    write("app-icon.svg", app_icon_svg(PAPER, INK, INK, SEAL))
    write("app-icon-dark.svg", app_icon_svg("#1B1D33", INK_D, INK_D, SEAL_D))
    write("app-icon-maskable.svg", app_icon_svg(PAPER, INK, INK, SEAL, full_bleed=True))
    write("app-icon-flat.svg", app_icon_svg(PAPER, INK, INK, SEAL, shadow=False))

    # ---- rasters ----------------------------------------------------
    png("stillpost-mark", width=512)
    os.replace(os.path.join(HERE, "stillpost-mark.png"), os.path.join(HERE, "stillpost-mark-transparent-512.png"))
    png("stillpost-mark-avatar", width=460)
    os.replace(os.path.join(HERE, "stillpost-mark-avatar.png"), os.path.join(HERE, "stillpost-mark-avatar-460.png"))
    for n in ("app-icon", "app-icon-dark", "app-icon-maskable", "app-icon-flat"):
        png(n, width=1024)
    # the app-icon raster the clients vendor (512, flat card, no shadow)
    subprocess.run(["resvg", os.path.join(HERE, "app-icon-flat.svg"), os.path.join(HERE, "stillpost-mark-512.png"), "-w", "512"], check=True)


if __name__ == "__main__":
    main()
