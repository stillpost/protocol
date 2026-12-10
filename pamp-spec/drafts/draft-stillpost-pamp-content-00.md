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
date: 2026-12-10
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

The sealed body of an envelope is:

```
message-body = {
  1 => content-type,          ; uint
  2 => bytes,                 ; payload (CBOR, type depends on content-type)
  3 => uint,                  ; ratchet counter
  4 => envelope-nonce,        ; 16 bytes
  5 => [ttl-seconds],         ; optional TTL
  6 => [thread-id],           ; optional thread
  7 => [reply-to],            ; optional reply reference
}
```

`content-type` is a small integer registered in the PAMP Content Types
registry. The payload is deterministic CBOR matching the schema for that
type.

# Content types

## 1. Text (type 1)

```
text-payload = {
  1 => tstr,                 ; text (UTF-8)
}
```

Plain text. No markup is defined by the protocol; a client may render
Markdown or plain text, but the protocol carries bytes.

## 2. Attachment (type 2)

```
attachment-payload = {
  1 => tstr,                 ; mime type
  2 => uint,                 ; size in bytes
  3 => bytes,                 ; content hash (SHA-256)
  4 => bytes,                 ; encrypted attachment key
  5 => tstr,                 ; transfer hint (URL or file id)
}
```

The attachment itself travels out of band: over the relay as a separate
upload, over an envelope file, or over BLE. The message carries the key
and the hash. A client that receives an attachment message fetches the
bytes using the hint and verifies the hash before decrypting.

## 3. Reaction (type 3)

```
reaction-payload = {
  1 => uint,                 ; target message hash
  2 => tstr,                 ; emoji or short token
}
```

A reaction is a short token attached to a previous message. A client
aggregates reactions by target and token. A reaction to a message the
recipient does not have is dropped.

## 4. Reply (type 4)

A reply is a text or attachment message with field 7 (`reply-to`) set to
the hash of the target message. The protocol does not define a separate
payload; the reply reference is in the envelope body.

## 5. Edit (type 5)

```
edit-payload = {
  1 => uint,                 ; target message hash
  2 => tstr,                 ; new text
}
```

An edit replaces the text of a previous message. The original is
retained locally by the recipient; the protocol does not delete it. A
client shows both or only the latest, at the user's choice.

## 6. Poll (type 6)

```
poll-payload = {
  1 => tstr,                 ; question
  2 => [2* tstr],            ; options
  3 => bool,                 ; anonymous
  4 => [uint],               ; close at (unix-seconds, optional)
}
```

A poll collects votes. A vote is a separate message of type 7.

## 7. Vote (type 7)

```
vote-payload = {
  1 => uint,                 ; poll message hash
  2 => uint,                 ; option index
}
```

## 8. View-once (type 8)

A view-once message is any other content type with a flag. The flag is a
boolean in the envelope body, field 8:

```
view-once = true
```

A client deletes the message from local storage after it has been
displayed once. The protocol cannot enforce deletion on the recipient's
device; it asks, and the client complies or does not.

## 9. Thread (type 9)

A thread is started by setting field 6 (`thread-id`) to a new random 16
bytes on a message. Subsequent messages in the thread carry the same
`thread-id`. A thread has no separate state; it is a grouping key.

## 10. Disappearing TTL (type 10)

A disappearing message carries field 5 (`ttl-seconds`). The recipient's
client deletes the message after the TTL expires, measured from the
time of receipt, not from the time of sending. The sender's TTL is a
hint; the recipient enforces its own maximum.

## 11. Receipt (type 11)

```
receipt-payload = {
  1 => uint,                 ; target message hash
  2 => uint,                 ; status (0 = delivered, 1 = read)
}
```

A receipt tells the sender that a message was delivered or read. Receipts
are optional: a user who disables read state sends none. A receipt is
not an acknowledgement at the relay level; it is an application-level
signal.

## 12. Typing (type 12)

```
typing-payload = {
  1 => bool,                 ; typing (true) or stopped (false)
}
```

Typing travels inside the encrypted session, never in clear. A client
rate-limits typing to once per 5 seconds and stops sending after 10
seconds of inactivity.

## 13. Read state (type 13)

```
read-state-payload = {
  1 => uint,                 ; highest read counter
}
```

Read state travels inside the encrypted session. It is not sent to the
relay and is not stored by the home.

## 14. Sticker (type 14)

```
sticker-payload = {
  1 => uint,                 ; sticker pack id
  2 => uint,                 ; sticker index
}
```

Stickers are small images from a numbered pack. The pack itself is
transferred out of band.

# Disappearing messages and TTL

A message with a TTL is deleted by the recipient's client after the TTL
expires. The sender's TTL is a hint; the recipient enforces a maximum
(default 30 days) and a minimum (default 0, meaning no expiry). A home
enforces the TTL only for undelivered ciphertext: if an envelope's TTL
expires before delivery, the home deletes it.

A TTL is signed inside the encrypted body, so a home cannot shorten or
extend it. A recipient that wants a longer life for a message copies it
out of the client before the TTL expires; the protocol does not stop
that.

# Properties carried by this document

The content types carry no property of their own; they inherit CONF-1 and
AUTH-1 from the core document. The content type identifier is the only
metadata visible inside the sealed body.

# Security considerations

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
| 6 | poll |
| 7 | vote |
| 8 | view-once (flag) |
| 9 | thread |
| 10 | disappearing |
| 11 | receipt |
| 12 | typing |
| 13 | read state |
| 14 | sticker |

# Implementation status

The reference implementation is the `pamp` crate. Content types are defined early because every
client and the proof models depend on them, but they are implemented
after the core.

# References

## Normative references

- {{RFC2119}}, {{RFC8174}}: requirement language.
- {{RFC8949}}: deterministic CBOR.
- {{RFC8610}}: CDDL.

## Informative references

- {{RFC3552}}: security considerations.
- {{RFC6973}}: privacy considerations.
- {{RFC7942}}: implementation status.

--- back

# Appendix A. Content type table

| Value | Name |
|---|---|
| 1 | Text |
| 2 | Attachment |
| 3 | Reaction |
| 4 | Reply |
| 5 | Edit |
| 6 | Poll |
| 7 | Vote |
| 8 | View-once |
| 9 | Thread |
| 10 | Disappearing TTL |
| 11 | Receipt |
| 12 | Typing |
| 13 | Read state |
| 14 | Sticker |
| 15 | Call control (defined by the calls document) |
| 16 | Channel post (defined by the rooms document) |
| 17 | Key transparency head (defined by the locator document) |

Values 18 to 255 are reserved for future editions. Values 256 and above
are private use. The full registry is in `registry/content-types.md`.