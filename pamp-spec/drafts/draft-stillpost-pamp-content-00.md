---
title: "PAMP Messages and Content Types"
abbrev: "PAMP Content"
docname: draft-stillpost-pamp-content-00
category: info
submissiontype: independent
ipr: trust200902
area: "Applications and Real-Time"
workgroup: "Independent Submission"
keyword:
  - messaging
  - content
  - cbor
date: 2026-12-13
author:
    name: Rajdeep Malakar
    organization: Stillpost
    email: "raj@isworking.dev"
normative:
  RFC8949:
  RFC8610:
informative:
  RFC3552:
  RFC6973:
  RFC7942:
--- abstract

This document defines the message content types of the Private
Asynchronous Messaging Protocol (PAMP). It fixes the set of content
types, their CDDL schemas and their semantics: text, attachment,
reaction, reply, edit, poll, view-once, thread, disappearing TTL and
receipts. It also defines typing and read state, which travel inside the
encrypted session. Every content type is a CBOR map and the schemas are
normative.

--- middle

# Introduction

A PAMP message is a sealed body inside an envelope. The body is a CBOR
map with a content type and a payload. This document fixes the content
types and their schemas. A client that receives a content type it does
not recognise MUST drop the message and log it; it MUST NOT crash.

The content types are deliberately few. A protocol that grows a new
content type for every feature ends up with a parser that nobody can
audit. New content types are added by edition, not by extension.

## Requirements language

{::boilerplate bcp14-tagged}

# Terminology

| Term | Meaning |
|---|---|
| Content type | A tagged CBOR map naming a message kind. |
| Body | The sealed payload of an envelope. |
| TTL | A signed time-to-live on a message. |
| View-once | A message that deletes itself after being read. |

# Envelope body

The plaintext of an envelope is a ratchet header followed by one content
item:

~~~
sealed-body = {
  1 => uint,                  ; ratchet counter
  2 => bytes,                 ; AEAD nonce (12 bytes)
  3 => bytes,                 ; per-message MAC (16 bytes)
  4 => content,               ; one item, below
  5 => bytes,                 ; shaping fill
}

content = {
  1 => content-type,          ; uint
  2 => bytes,                 ; payload (CBOR; depends on type)
  3 => uint,                  ; ttl seconds (0 = none)
  4 => uint,                  ; thread id (0 = none)
  5 => uint,                  ; parent message counter (0 = none)
}
~~~

`content-type` is a small integer registered in the PAMP Content Types
registry. The payload is deterministic CBOR {{RFC8949}} matching the schema for that
type. A reference to an earlier message is its ratchet counter, carried in
field 5; the protocol defines no separate message hash.

`sealed-body` and `envelope-body` in `cddl/envelope.cddl` (CDDL {{RFC8610}}) are the same
map. Field 5 carries random padding bytes so that the plaintext length
matches the size class.

Field 4 of the envelope is the 8-byte ratchet counter, then the 12-byte
AEAD nonce, then the AEAD ciphertext of this map. The receiver uses the
counter to pick the right chain and opens the ciphertext with the nonce
in front. The map repeats the counter and the nonce, and a receiver MUST
reject a mismatch. The per-message MAC input is the counter in network byte order,
the nonce, the deterministic CBOR of the content item and the fill bytes,
in that order.

# Content types

## 1. Text (type 1)

~~~
text-payload = {
  1 => tstr,                 ; text (UTF-8)
}
~~~

Plain text. No markup is defined by the protocol; a client may render
Markdown or plain text, but the protocol carries bytes.

## 2. Attachment (type 2)

~~~
attachment-payload = {
  1 => tstr,                 ; mime type
  2 => uint,                 ; size in bytes
  3 => bytes,                ; attachment key (32 bytes)
  4 => [1* chunk-ref],       ; where the bytes are, in order
}

chunk-ref = {
  1 => bytes,                ; chunk hash (SHA-256, 32 bytes)
  2 => uint,                 ; chunk size
  3 => uint,                 ; bearer profile that carries the chunk
}
~~~

The attachment itself travels out of band: over the relay as a separate
upload, over an envelope file, or over BLE. The message carries the key
and the list of chunks. A client fetches each chunk by its hash, verifies
the hash before decrypting, and rejects the attachment if any chunk is
missing.

## 3. Reaction (type 3)

~~~
reaction-payload = {
  1 => tstr,                 ; emoji or short token
}
~~~

The target is the `parent` field of `content`, not a field of the payload.
A reaction is a short token attached to a previous message. A client
aggregates reactions by parent and token. A reaction to a message the
recipient does not have is dropped.

## 4. Reply (type 4)

A reply is a text message whose `parent` field names the message it
answers. The payload is the text-payload of Section 3.1. The protocol does
not define a separate payload.

## 5. Edit (type 5)

~~~
edit-payload = {
  1 => tstr,                 ; new text
}
~~~

The target is the `parent` field. An edit replaces the text of a previous
message. The original is retained locally by the recipient; the protocol
does not delete it. A client shows both or only the latest, at the user's
choice.

## 6. Withdraw (type 6)

A withdraw has an empty payload and sets `parent` to the message it
withdraws. A client marks the target as withdrawn and keeps the earlier
ciphertext on disk if it already has it. The protocol cannot delete a
copy the recipient already holds.

## 7. Poll (type 7)

~~~
poll-payload = {
  1 => tstr,                 ; question
  2 => [2* tstr],            ; options
  3 => bool,                 ; anonymous
  4 => uint,                 ; close at (unix seconds, 0 = never)
}
~~~

A poll collects votes. A vote is a separate message of type 8.

## 8. Vote (type 8)

~~~
vote-payload = {
  1 => uint,                 ; option index
}
~~~

The target poll is the `parent` field.

## 9. Sticker (type 9)

~~~
sticker-payload = {
  1 => uint,                 ; sticker pack id
  2 => uint,                 ; sticker index
}
~~~

Stickers are small images from a numbered pack. The pack itself is
transferred out of band.

## 10. View-once (type 10)

A view-once message wraps another content item:

~~~
view-once-payload = {
  1 => content-type,         ; the wrapped type
  2 => bytes,                ; the wrapped payload
  3 => uint,                 ; view count (normally 1)
}
~~~

A client deletes the inner message from local storage after it has been
displayed the stated number of times. The protocol cannot enforce
deletion on the recipient's device; it asks, and the client complies or
does not.

## 11. Thread

A thread is a field, not a content type. It starts when a message sets
field 4 (`thread-id`) to a new random 32-bit value; subsequent messages in
the thread carry the same value. A thread has no separate state; it is a
grouping key.

## 12. Disappearing TTL

A disappearing message sets field 3 (`ttl-seconds`). The recipient's
client deletes the message after the TTL expires, measured from the time
of receipt, not from the time of sending. The sender's TTL is a hint; the
recipient enforces its own maximum.

## 13. Receipt (type 12)

~~~
receipt-payload = {
  1 => uint,                 ; status (0 = delivered, 1 = read)
}
~~~

The target message is the `parent` field. A receipt tells the sender that
a message was delivered or read. Receipts are optional: a user who
disables read state sends none. A receipt is not an acknowledgement at
the relay level; it is an application-level signal.

## 14. Typing (type 13)

~~~
typing-payload = {
  1 => bool,                 ; typing (true) or stopped (false)
}
~~~

Typing travels inside the encrypted session, never in clear. A client
rate-limits typing to once per 5 seconds and stops sending after 10
seconds of inactivity.

## 15. Read state (type 14)

~~~
read-state-payload = {
  1 => uint,                 ; highest read counter
}
~~~

Read state travels inside the encrypted session. It is not sent to the
relay and is not stored by the home.

# Media hygiene

Attachments leak before they are sealed, and hygiene is therefore
normative at sealing time. A client MUST strip the following from
every attachment before it enters the content item, and a receiving
client SHOULD verify emptiness and say so in the interface when it does
not hold:

| Type | Stripped |
|---|---|
| Images (type 2, image/*) | EXIF and all metadata segments: GPS, device, capture time, editing history |
| Audio and video (type 2, audio/*, video/*) | Container tags: author, tool, GPS, capture device |
| Documents (type 2, application/*) | Author, company, revision identifiers, template paths, embedded thumbnails with their own metadata |
| Files, general | Extended attributes, filesystem timestamps, source paths |

The sender's client strips before sealing. The receiver's client checks
after opening and reports a violation as a sender-client defect, not as
a protocol failure. The limit is stated once: hygiene is enforced by the sealing client. A
client that ignores it leaks what it ignores; the receiver's
verification makes the leak visible, but cannot prevent it.

# Abuse reporting (type 19)

A recipient can report a message to the account that sent it, and the
report is deniable. The mechanism is franking in the sense of WhatsApp's
abuse reporting, turned around: the proof travels to the reported
account's own devices, not to a moderation server.

Each sealed body is implicitly franked. The franking key is
`HMAC-SHA-512(K_mac_i, "pamp/franking/1")`, cut to 32 bytes, derived
from the message MAC key of the reported message, and the tag is
`HMAC-SHA-512(franking-key, SHA-512(envelope))`, cut to 32 bytes. Both
endpoints can derive the key and recompute the tag; nothing goes on the
wire with the ordinary message.

An abuse report is a content item of type 19:

~~~
abuse-report = {
  1 => bytes,                ; the reported sealed envelope, verbatim
  2 => bytes .size 32,       ; the franking tag over that envelope
}
~~~

A reported device recomputes the tag over the embedded envelope with
the franking key of the session in question. A match confirms that the
envelope is one the device sent. A client MUST treat the match as "the
recipient reports this message" and surface it to the user; it MUST
NOT treat it as proof of authorship beyond what the session already
proves.

The property is ABUSE-1: a report is deniable, because the tag is
computable by anyone who could read the message. The recipient cannot
prove the report's contents to a third party, the sender's devices
cannot distinguish a true report from a manufactured one, and no
moderation server exists to see either.

# Disappearing messages and TTL

A message with a TTL is deleted by the recipient's client after the TTL
expires. The sender's TTL is a hint; the recipient enforces a maximum
(default 30 days) and a minimum (default 0, meaning no expiry). A home
cannot enforce a message TTL: the TTL is inside the sealed body, and the
home holds a size class, a time class and ciphertext. A home deletes an
undelivered envelope only at its own retention limit.

A TTL is sealed with the message, so a home cannot shorten or extend it. A recipient that wants a longer life for a message copies it
out of the client before the TTL expires; the protocol does not stop
that.

# Properties carried by this document

The content types inherit CONF-1 and AUTH-1 from the core document.
One property is native to this document:

| ID | Property | Status in this draft |
|---|---|---|
| ABUSE-1 | Abuse reports are deniable | target |

"target" means the statement exists and the artifact does not.

# Security considerations

This section follows {{RFC3552}}.

**Content types are inside the seal.** A home cannot tell what a message
is. The content type is in the sealed body, not in the envelope header.

**Unknown types are dropped.** A client that receives a content type it
does not recognise drops the message and logs it. It does not attempt to
parse the payload.

**View-once is a request, not a guarantee.** The protocol asks the client
to delete the message after display. A malicious or modified client can
keep it. The property is best-effort.

**Disappearing messages are best-effort.** A recipient can screenshot,
copy or forward before the TTL expires. The TTL bounds exposure; it does
not prevent capture.

# Privacy considerations

This section follows {{RFC6973}}.

**Typing and read state are sealed.** They travel inside the encrypted
session and never reach the relay. A home learns nothing about who is
typing or reading.

**Receipts leak read state.** A receipt tells the sender that a message
was read. A user who disables receipts sends none. The default is to
send receipts only to contacts the user has marked as trusted.

# IANA considerations

This document asks for the PAMP Content Types registry to be populated
with the types above, with the following initial contents:

| Value | Name |
|---|---|
| 1 | text |
| 2 | attachment |
| 3 | reaction |
| 4 | reply |
| 5 | edit |
| 6 | withdraw |
| 7 | poll |
| 8 | vote |
| 9 | sticker |
| 10 | view-once |
| 11 | thread (reserved; a field, not a type) |
| 12 | receipt |
| 13 | typing |
| 14 | read state |

# Implementation status

This section follows {{RFC7942}}.

The `pamp` crate carries the generic content map and the attachment,
poll and view-once payload types. `stillpost-client` sends text, reaction,
reply, edit and withdraw. Typing, read state, receipts, stickers, polls
and votes are defined here but not implemented, and the proof models do
not consume them yet.

--- back

# Appendix A. Content type table

| Value | Name |
|---|---|
| 1 | Text |
| 2 | Attachment |
| 3 | Reaction |
| 4 | Reply |
| 5 | Edit |
| 6 | Withdraw |
| 7 | Poll |
| 8 | Vote |
| 9 | Sticker |
| 10 | View-once |
| 11 | Thread (reserved) |
| 12 | Receipt |
| 13 | Typing |
| 14 | Read state |
| 15 | Call control (defined by the calls document) |
| 16 | Channel post (defined by the rooms document) |
| 17 | Key transparency head (defined by the locator document) |

Values 18 to 255 are reserved for future editions. Values 256 and above
are private use. Typing and read state are never sent to a home, but they
still use content types because they travel as ordinary sealed messages. The full registry is in `registry/content-types.md`.