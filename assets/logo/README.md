# Brand assets

The Stillpost logo lives here, in the protocol repo, because this is the one
tree every client already vendors and builds against.

Everything is **generated**: edit `build.py` (the mark and the outlined
wordmark) or `og.py` (Open Graph / social images), then run
`python3 build.py` (needs `resvg`) and `python3 og.py <dir>`. Nobody redraws
the logo locally; clients copy from here.

The mark is a *broken seal*: a postmark ring open to the right, a dot at its
centre, and three lines leaving through the gap, a wave, a gentler wave and a
level line. Waves settling into stillness. The wordmark is lowercase
`stillpost`, drawn as round-capped strokes (no font needed), `still` and
`post` in slightly different inks, the dot of the `i` in the seal colour.

| File | Use |
|---|---|
| `stillpost-mark{,-dark,-mono,-accent,-frappe,-mocha}.svg` | the mark alone: light, dark, single colour (`currentColor`), accentable (dot follows `--sp-accent`), Catppuccin |
| `stillpost-wordmark{,-dark,-mono,-accent}.svg` | the wordmark alone (accent: `--sp-post`, `--sp-accent`) |
| `stillpost-logo{,-dark,-mono,-accent,-frappe,-mocha}.svg` | mark + wordmark, horizontal |
| `favicon.svg` | follows the browser's light/dark scheme |
| `app-icon{,-dark,-flat,-maskable}.svg/.png` | 1024 px app icons (macOS tile with shadow, flat card, full-bleed maskable) |
| `stillpost-mark-512.png`, `stillpost-mark-avatar{.svg,-460.png}`, `stillpost-mark-transparent-512.png` | rasters |

The Stillcode (a scannable code in the mark's shape) is documented in
`../../../stillcode/SPEC.md`.

The logo follows the client license (Apache-2.0), not the relay's.
