#!/bin/sh
# Renders the landing site (overview sources + published SPT/1 and
# SPT/1.1 specifications) with ssg. Output goes to landing/public — the
# exact layout the relay's handler serves (spec pages at the top level,
# mounted under the /spec/ prefix). Generated inputs (site/v1*/index.md)
# and output are never committed.
#
# Usage: scripts/build-landing.sh [spec-output-dir]
#   With no argument, syncs into a sibling relay checkout's embed dir.
#   With an argument, renders there instead (the relay's Docker build
#   calls this with its internal/landing/spec path).
# Requires the ssg binary (github.com/isworking/ssg v1.0.1); set SSG=... to override.
set -e
cd "$(dirname "$0")/.."

SSG="${SSG:-$HOME/.local/bin/ssg}"

if [ ! -x "$SSG" ]; then
	echo "build-landing: ssg not found at $SSG (set SSG=/path/to/ssg)" >&2
	exit 1
fi

# The specs arrive as pages under /spec/v1/ and /spec/v1.1/. Frontmatter
# first, body verbatim.
rm -rf landing/site/v1 landing/site/v1.1
mkdir -p landing/site/spec/v1 landing/site/spec/v1.1
{
	printf '%s\n' '---' 'title: "Stillpost Protocol — SPT/1 Specification"' 'section: "Protocol specification"' '---' ''
	cat SPECIFICATION.md
} > landing/site/spec/v1/index.md

if [ -f SPECIFICATION-1.1.md ]; then
	{
		printf '%s\n' '---' 'title: "Stillpost Protocol — SPT/1.1 Specification"' 'section: "Protocol specification"' '---' ''
		cat SPECIFICATION-1.1.md
	} > landing/site/spec/v1.1/index.md
else
	rm -rf landing/site/spec/v1.1
fi

# PAMP drafts: one page per draft under /pamp/drafts/<slug>/.
rm -rf landing/site/pamp/drafts
mkdir -p landing/site/pamp/drafts
for f in pamp-spec/drafts/*.md; do
	slug=$(basename "$f" .md)
	slug=${slug#draft-malakar-pamp-}
	slug=${slug%-00}
	title=$(sed -n 's/^title:[[:space:]]*//p' "$f" | head -1 | sed 's/^"//; s/"$//')
	{
		printf -- '---\nsection: "PAMP"\ntitle: "%s"\n---\n\n' "$title"
		# kramdown-rfc syntax the site renderer does not know: expand the
		# BCP 14 boilerplate and turn {{citations}} into links.
		awk '/^--- abstract$/{p=1} p && !/^--- (abstract|middle|back)$/' "$f" |
			perl -pe '
				s/^\{::boilerplate bcp14-tagged\}$/The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 ([RFC 2119](https:\/\/www.rfc-editor.org\/rfc\/rfc2119), [RFC 8174](https:\/\/www.rfc-editor.org\/rfc\/rfc8174)) when, and only when, they appear in all capitals, as shown here./;
				s/\{\{RFC(\d+)\}\}/[RFC $1](https:\/\/www.rfc-editor.org\/rfc\/rfc$1)/g;
				s/\{\{I-D\.([A-Za-z0-9.-]+)\}\}/[draft-$1](https:\/\/datatracker.ietf.org\/doc\/draft-$1\/)/g;
				s/\{\{([A-Za-z0-9.-]+)\}\}/[$1]/g;
			'
	} > "landing/site/pamp/drafts/$slug.md"
done

# PAMP models: one page per proof file under /pamp/models/<slug>/.
rm -rf landing/site/pamp/models
mkdir -p landing/site/pamp/models
for f in pamp-proofs/tamarin/*.spthy pamp-proofs/proverif/*.pv; do
	base=$(basename "$f")
	slug=$(printf '%s' "$base" | tr '.' '-')
	{
		printf -- '---\nsection: "PAMP"\ntitle: "PAMP model: %s"\n---\n\n' "$base"
		printf 'Source: `%s`\n\n```text\n' "$f"
		cat "$f"
		printf '\n```\n'
	} > "landing/site/pamp/models/$slug.md"
done

# Reproducible build: same input, byte-identical output.
export SOURCE_DATE_EPOCH="$(git log -1 --format=%ct -- SPECIFICATION.md 2>/dev/null || date +%s)"

rm -rf landing/public landing/.ssg
(cd landing/site && "$SSG" .)
[ -f landing/public/style.css ] && mkdir -p landing/public/spec && cp landing/public/style.css landing/public/spec/style.css

# landing/public is the ssg dist, the exact layout the relay's handler has
# always served: spec pages (v1, v1.1) at the top level under the /spec/
# prefix, everything else at the root. When SPT/1.1's DNS discovery lets
# the landing move to its own static host, scripts here grow the restructure
# that layout needs (spec pages nested under /spec/, the hand-written
# overview page at /); until then this is the single layout.

DEST="${1:-}"
if [ -z "$DEST" ] && [ -d ../relay ]; then
	DEST="../relay/internal/landing/spec"
fi
if [ -n "$DEST" ]; then
	rm -rf "$DEST"
	mkdir -p "$DEST"
	cp -R landing/public/. "$DEST"/
	echo "build-landing: wrote $DEST"
fi
echo "build-landing: wrote landing/public"
