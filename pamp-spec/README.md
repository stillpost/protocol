# pamp-spec

Internet-Drafts, normative CDDL schemas and test vectors for the **Private Asynchronous Messaging Protocol** (PAMP).

PAMP/1.0 is a clean break from the Stillpost Protocol 1.x line. It cannot interoperate with it. It is written to be submitted to the IETF as an Independent Submission, one document at a time, with the CDDL from this repository checked in CI.

## Status

Draft 0, 2026-12-10. Nothing here is frozen or submitted. The document set is in `drafts/`; `STATUS.md` says which document is written, outlined or not started.

## Build

The drafts are kramdown-rfc sources. Each file has YAML front matter, `--- abstract`, `--- middle` and `--- back` sections.

```
make drafts      # render every draft to .xml (kramdown-rfc), then .txt (xml2rfc)
make validate    # check the combined CDDL, then run idnits on the rendered text
make vectors     # regenerate the key schedule test vectors
```

Requirements: Ruby with `kramdown-rfc`, Python with `xml2rfc`, `idnits`,
and a Rust toolchain with `cddl` (`cargo install cddl --locked`). The
submission type is Independent, so the documents use the Informational
category.

## Layout

```
drafts/     the Internet-Drafts (kramdown-rfc source, rendered .xml and .txt)
cddl/       normative CDDL modules, one per area
testvectors/ vectors and their generator
registry/   IANA registry tables and the assignment requests
```

## Rules

1. Deterministic CBOR (RFC 8949 §4.2) only. No JSON on the wire, ever.
2. The CDDL is normative. Code is generated from it; a parser that disagrees with the CDDL is a bug in the parser.
3. Every normative statement uses RFC 2119 and RFC 8174 language.
4. Every document has Security Considerations (RFC 3552), Privacy Considerations (RFC 6973), IANA Considerations and an Implementation Status section (RFC 7942).
5. A property claim cites a proof artifact by ID. A property without an artifact is written as "target", never as "proved".
6. Say "the Private Asynchronous Messaging Protocol" in prose. PAMP appears in identifiers, filenames and registries.

## Implementation

The reference implementation is the [`pamp`](../pamp) crate. The
wire-format vectors in `testvectors/` are produced by that crate and
checked in CI.

## Licence

The specification text (drafts, CDDL modules, registries and test
vectors) is licensed under the Creative Commons Attribution 4.0
International licence. See `LICENSE`. Drafts posted to the IETF also
carry the IETF Trust terms.
