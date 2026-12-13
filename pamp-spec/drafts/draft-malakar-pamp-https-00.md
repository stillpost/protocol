---
title: "PAMP over HTTPS"
abbrev: "PAMP HTTPS"
docname: draft-malakar-pamp-https-00
category: info
submissiontype: independent
ipr: trust200902
area: "Applications and Real-Time"
workgroup: "Independent Submission"
keyword:
  - messaging
  - https
  - bearer
date: 2026-12-13
author:
    name: Rajdeep Malakar
    organization: Stillpost
    email: "raj@stillpost.dev"
normative:
  RFC8949:
  RFC9110:
  RFC9112:
  RFC8610:
informative:
  RFC9113:
  RFC8030:
  RFC8291:
  RFC9849:
  RFC3552:
  RFC6973:
  RFC7942:
--- abstract

This document defines the HTTPS binding of the Private Asynchronous
Messaging Protocol (PAMP). It maps the abstract bearer interface and the
relay operations to HTTP requests and responses, defines the per-operation
paths, the request and response bodies, the bearer tokens and the
error encoding. It is one of the normative
bearer bindings.

--- middle

# Introduction

The binding works over HTTP/1.1 {{RFC9112}} and HTTP/2 {{RFC9113}}
alike and uses no transport-specific feature beyond request and
response bodies. HTTP semantics are those of {{RFC9110}}.

HTTPS is the rich bearer. It carries envelopes up to 1 MiB (size class
6), supports resume, supports push wake-up through Web Push
({{RFC8030}}, {{RFC8291}}), rekeys every 32 messages and applies the full
shaping level. A client that has HTTPS and
nothing else can do everything in the protocol except reach a peer that
has only a radio.

The binding is deliberately boring. It uses POST for every operation
(the one GET is the home key), CBOR for every body, and the relay error
map for every error. There is no
REST resource model and no content negotiation: the path names the
operation and the body names the arguments.

The binding's bearer capabilities (relay document) are:

~~~
bearer-capabilities = {
  1 => 1052672,              ; max frame: 1 MiB envelope + 4 KiB
  2 => true,                 ; supports resume
  3 => true,                 ; push wake-up: binding maximum; a home
                             ; may not support it
  4 => 32,                   ; rekey cadence: 32 messages
  5 => 3,                    ; shaping level: full
  6 => 7,                    ; or 7 days
}
~~~

## Requirements language

{::boilerplate bcp14-tagged}

# Terminology

| Term | Meaning |
|---|---|
| Endpoint | The HTTPS origin a home serves. |
| Operation path | The URL path that names a relay operation. |
| Bearer token | An HTTP authorization token carrying a capability. |
| Relay error | The CBOR error map of the relay document. |

# Endpoint and ALPN

A PAMP home serves HTTPS on a fixed origin, advertised by DNS discovery
(see the locator document). The use of the ALPN identifier `pamp/1` is
described under TLS.

The origin carries no HTML, no JavaScript and no landing page in the
protocol sense. It carries only the operation paths below. A home may
serve a human-readable page at `/` for browsers; that page is not part of
the protocol.

# Operation paths

Every operation is a POST to `/pamp/v1/<op>`, where `<op>` is the
operation name; `v1` is the binding version. The home's public key is
served by `GET /pamp/v1/home-key`, whose body is the canonical public
key encoding. The request body is a CBOR map whose keys are the field
numbers of the request maps in `cddl/envelope.cddl` (CDDL {{RFC8610}}),
or in `cddl/locator.cddl` for the three locator operations, with the
capability field omitted. The response body is a CBOR map. Both
bodies are deterministic CBOR {{RFC8949}} (RFC 8949 section 4.2).

| Operation | Path | Request fields | Response fields |
|---|---|---|---|
| deposit | `/pamp/v1/deposit` | mailbox-token, envelope (size-class inside) | ack (seq, sig, time bucket) |
| fetch | `/pamp/v1/fetch` | mailbox-token, cursor | envelopes, next-cursor |
| ack | `/pamp/v1/ack` | mailbox-token, seq | empty |
| capability-issue | `/pamp/v1/capability-issue` | mailbox-token, scope, expiry, hash of the new capability | empty |
| capability-revoke | `/pamp/v1/capability-revoke` | capability to revoke | empty |
| locator-get | `/pamp/v1/locator-get` | vrf-label, include-proof | record, proof, tree head |
| locator-resolve | `/pamp/v1/locator-resolve` | contact-token | vrf-label, tree head |
| locator-publish | `/pamp/v1/locator-publish` | signed record | expected tree size |
| prekey-count | `/pamp/v1/prekey-count` | (none) | reserved: `not_found` (relay document) |
| push-subscribe | `/pamp/v1/push-subscribe` | endpoint, keys | wake-token |
| mailbox-delete | `/pamp/v1/mailbox-delete` | mailbox-token | empty |
| home key | `GET /pamp/v1/home-key` | (none) | home public key |
| home custody | `GET /pamp/v1/home-custody` | (none) | custody declaration (threshold document) |

The capability an operation needs (delivery capability for deposit,
device capability otherwise) travels in the `Authorization` header and
never in the body.

A home that does not recognise a path returns 404 with a relay error.
A home that recognises the path but not the operation version returns 400
with relay error code 11, `version_unsupported`.

# Request headers

Every request carries:

- `Content-Type: application/cbor`
- `Accept: application/cbor`
- `Authorization: PAMP <capability>` where `<capability>` is the base64url
  encoding of the capability bytes, for operations that require one.

No PAMP-specific header is sent: a header naming the protocol would
undo the camouflage this binding exists for. The binding version is the
path segment `v1`.

A request without `Content-Type: application/cbor` is refused with 415.
A request without a valid `Authorization` for an operation that requires
one is refused with 401.

# Response headers

Every successful response carries:

- `Content-Type: application/cbor`

Locator responses carry the current tree head in their body.

A response body is always present, even for operations whose logical
result is empty: an empty CBOR map `{}`.

# Bearer tokens

A bearer token is the `Authorization` header value. It is `PAMP`
followed by a single space and the base64url-encoded capability bytes.
The home decodes it, looks up the capability hash and checks scope and
expiry. A token that does not decode to exactly 32 bytes is refused. A token
with a capability that is unknown, expired or revoked is refused.

A device capability and a delivery capability use the same header format.
The home tells them apart by the operation: deposit requires a delivery
capability, fetch requires a device capability.

# Locator freshness

Locator fetches are not conditional. A client MUST check that the tree
head in every locator response is at least as new as the newest head it
has seen for that log, and MUST re-run the proof check on every record
it receives. A home that keeps serving an old head is withholding,
which gossip reveals (locator document).

# Push wake-up

A home that supports push (field 3 of its bearer capabilities) offers a
subscription endpoint at `/pamp/v1/push-subscribe`. A client POSTs the
push endpoint and the subscription keys, with its device capability in
the `Authorization` header, and receives a
wake-up token. Two modes exist, chosen per device at subscription time:

- **Wake-up (default).** The home sends a content-free wake-up when an
  envelope arrives; the client then fetches. The wake-up contains no
  sender, no size, no count and no timing beyond the fact that something
  arrived. A home MUST NOT include any envelope data in a wake-up. A
  client that receives a wake-up with data MUST treat it as a protocol
  violation and log it.
- **Sealed push (opt-in).** The home pushes the sealed envelope itself
  as the push payload. The payload is opaque to the push provider: it
  is the same sealed body the fetch would have returned, and no
  provider key can open it. The client decrypts on arrival and MAY show
  a notification only if the user opted in to visible notifications. A
  home MUST NOT send a sealed push for an envelope whose size class
  exceeds the provider's payload cap; it falls back to a wake-up for
  those. Sealed push exists for latency and for homes that are briefly
  unreachable; it never replaces the fetch, and a client MUST still
  reconcile its state with a fetch.

Both modes are content-free from the provider's point of view: the
provider stores and forwards opaque bytes and learns nothing about
sender or content. It does learn which device it wakes and when.

On a censored or monitored path, a client SHOULD fetch on a shaped
schedule instead of on wake-ups: the fetch rhythm is metadata, and a
push-triggered fetch correlates an arrival with a network observation.
A shaped schedule keeps the rhythm content-independent, which is the
same discipline the size and time buckets apply to envelopes.

# Errors

The error object of the relay document is the base: the CBOR
`relay-error` map is defined once, for every bearer, and this binding
sends it as an `application/cbor` body with the following fields:

~~~
relay-error = {
  1 => uint,                 ; code
  2 => tstr,                 ; title
  3 => tstr,                 ; detail
}
~~~

The HTTP status code is derived from the relay error code:

| Relay code | HTTP status |
|---|---|
| 1, 2, 3 | 401 |
| 4 | 400 |
| 5 | 404 |
| 6 | 429 |
| 7, 11 | 400 |
| 8 | 409 |
| 9 | 404 |
| 10 | 500 |
| 12 | 415 |

A 429 response carries a `Retry-After` header with the number of seconds
the client should wait. A 500 response carries no retry hint; the client
uses its own backoff.

# TLS

This binding is one transport profile. The native channel of the
protocol is the direct document: two messages, authenticated by the
pinned home composite key, with no names and no certificates. TLS
remains here for camouflage. A TLS certificate cannot carry the home's
composite key. In this binding the home is authenticated by TLS for
every operation, and by its pinned composite key only where it signs:
its deposit receipts.

TLS 1.3 is required. A home MUST NOT accept TLS 1.2 or below. The
client verifies the server certificate against the system trust store.
A client MAY also pin the hash of the certificate's
SubjectPublicKeyInfo on first use; a mismatch of a pinned value is a
hard failure, not a warning.

ALPN `pamp/1` is an optimization, not an identifier: a client MAY offer
it on a direct, trusted connection to a home, and a client on a censored
or proxied path MUST offer only standard ALPN (`h2`, `http/1.1`) so no
protocol name exists for a censor to block. Homes MUST accept
connections without the `pamp/1` ALPN. A
deployment MAY terminate TLS in front of the home (the reference
architecture does this behind a proxy). In that case the proxy MUST pass
the PAMP origin through unchanged and MUST NOT terminate HTTP/2 without
forwarding the request body and headers; the home then relies on the
proxy's certificate check, and the proxy is part of the home's trust
boundary.

A home SHOULD support TLS session resumption and MUST NOT accept 0-RTT
data, because 0-RTT replays an envelope deposit.

A home behind a front SHOULD support Encrypted Client Hello (ECH)
{{RFC9849}}, so the
outer SNI names the front and the inner SNI names the home. A censor
then sees a TLS connection to an ordinary CDN host and learns no
protocol or destination from the handshake. Clients that support ECH
MUST offer it on fronted paths and MUST fall back to a plain outer SNI
when a front does not support it; a client MUST treat an ECH retry
signal from the network as ordinary congestion, never as an error
worthy of user attention, so that probing for the protocol's presence
learns nothing.

# Rate limits

A home enforces per-IP and per-capability rate limits. The defaults are
left to the operator and are published in the home's descriptor. A client
that hits a limit receives 429 and backs off. A client MUST NOT retry a
429 faster than the `Retry-After` value.

# Properties carried by this document

| ID | Property | Status in this draft |
|---|---|---|
| META-1 | Sealed sender | target |
| META-3 | Shaping bucket independence | target |
| AVAIL-1 | Delivery with two homes | target |
| REPL-1 | Replay rejected without a clock | target |

"target" means the statement exists and the artifact does not.

# Security considerations

This section follows {{RFC3552}}.

**The binding adds no security.** HTTPS provides confidentiality and
integrity in transit, but the envelopes are already sealed. A home that
breaks TLS still cannot read the content. The binding's job is to move
bytes, not to protect them.

**The capability is the only secret in the header.** A capability in a
log or a proxy grants what its scope grants: a delivery capability is a
deposit right; a device capability also allows fetch, ack and mailbox
deletion, and is the more dangerous leak. Rotating the
capability cuts off the leak. A client that logs requests with the
`Authorization` header is broken.

**0-RTT is not accepted.** A replayed deposit would store a duplicate
envelope. The home's byte-identical deduplication stops the duplicate
from being stored, but the replay still costs a round trip and a log
entry. Disabling 0-RTT removes the temptation.

# Privacy considerations

This section follows {{RFC6973}}.

**What an observer sees.** A network observer sees a TLS connection to
the home's address (or to its front), its timing and the sizes of the
records. The path and status code are visible only to the TLS
terminator, which is the home or a proxy inside its trust boundary.
Shaping at the bearer level bounds what sizes and timing reveal.

# IANA considerations

This document asks for the `PAMP` authentication scheme to be
registered in the HTTP Authentication Scheme Registry ({{RFC9110}},
Section 16.4), with this document as the reference. The ALPN
identifier `pamp/1` is requested by the architecture document. The
operation paths are fixed by this document and are not registered.

# Implementation status

This section follows {{RFC7942}}.

The binding is implemented in `stillpost-client` 0.5.3 (`HttpTransport`)
and exercised against `pamp-relay` 0.2.0. deposit, fetch, ack,
prekey-count (which the relay document now reserves), mailbox-delete
and push-subscribe work, and `GET
/pamp/v1/home-key` serves the home key. locator-get, locator-resolve
and locator-publish are declared and return an error until the relay
grows them. The transport does not send an ALPN value; the relay is
reached over HTTP in development and behind a TLS proxy in deployment.
The client still sends an `X-Pamp-Client-Edition` header, which is to
be removed to match this document.

--- back

# Appendix A. Operation path table

See the Operation paths section. The paths are fixed by this document and do not change
between editions without a new path prefix.

# Appendix B. Constants

| Constant | Value |
|---|---|
| ALPN | `pamp/1` |
| Max frame (HTTPS) | 1052672 bytes (1 MiB envelope plus 4 KiB) |
| Rekey cadence (HTTPS) | 32 messages or 7 days |
| Content-Type | `application/cbor` |
| Auth scheme | `PAMP` |