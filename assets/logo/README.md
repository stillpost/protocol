# Brand assets

The Stillpost mark lives here, in the protocol repo, because this is
the one tree every client already vendors and builds against — there
is no separate client-core repo to drift from it.

- `stillpost-mark.svg` — the canonical vector. A postmark: one ring,
  one seal, three waves. Edit this; regenerate the rasters.
- `stillpost-mark-512.png` — the app-icon raster (the web client's
  PWA icon is the same design; `client-web/public/icons/` carries the
  full PWA size set).

## Rules

- Nobody redraws the mark locally. Clients copy it from here at build
  time (see `client-macos/Scripts/build-app.sh`).
- The mark follows the client license (Apache-2.0), not the relay's.
