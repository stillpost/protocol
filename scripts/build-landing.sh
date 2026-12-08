#!/bin/sh
# Builds the Stillpost landing site (overview, clients, privacy, and the
# published SPT/1 and SPT/1.1 specifications). The protocol repository is
# the single source of truth for everything here. The rendered output goes
# to landing/public; when a relay checkout sits beside this one, it is also
# synced into relay/internal/landing/spec for the relay to embed and serve
# at stillpost.dev — until SPT/1.1's DNS discovery (relay relocation) lets
# the landing move to its own host.
#
# Usage: scripts/build-landing.sh
# Requires the ssg binary (github.com/isworking/ssg); set SSG=... to override.
set -e
cd "$(dirname "$0")/.."

SSG="${SSG:-$HOME/.local/bin/ssg}"

if [ ! -x "$SSG" ]; then
	echo "build-landing: ssg not found at $SSG (set SSG=/path/to/ssg)" >&2
	exit 1
fi

# The specs arrive as pages under /spec/v1/ and /spec/v1.1/. Frontmatter
# first, body verbatim.
mkdir -p landing/site/v1 landing/site/v1.1
{
	printf '%s\n' '---' 'title: "Stillpost Protocol — SPT/1 Specification"' 'section: "Protocol specification"' '---' ''
	cat SPECIFICATION.md
} > landing/site/v1/index.md

if [ -f SPECIFICATION-1.1.md ]; then
	{
		printf '%s\n' '---' 'title: "Stillpost Protocol — SPT/1.1 Specification"' 'section: "Protocol specification"' '---' ''
		cat SPECIFICATION-1.1.md
	} > landing/site/v1.1/index.md
else
	rm -rf landing/site/v1.1
fi

# Reproducible build: same input, byte-identical output.
export SOURCE_DATE_EPOCH="$(git log -1 --format=%ct -- SPECIFICATION.md 2>/dev/null || date +%s)"

rm -rf landing/public
(cd landing/site && "$SSG" .)
# landing/public is the ssg dist, the exact layout the relay's handler has
# always served: spec pages (v1, v1.1) at the top level under the /spec/
# prefix, everything else at the root. When SPT/1.1's DNS discovery lets
# the landing move to its own static host, scripts here grow the restructure
# that layout needs (spec pages nested under /spec/, the hand-written
# overview page at /); until then this is the single layout.

# Sync into a sibling relay checkout, if one is present, for embedding.
RELAY_LANDING="../relay/internal/landing"
if [ -d "$RELAY_LANDING" ]; then
	rm -rf "$RELAY_LANDING/spec"
	cp -R landing/public/. "$RELAY_LANDING/spec"/
	echo "build-landing: synced into $RELAY_LANDING/spec"
fi
echo "build-landing: wrote landing/public"
