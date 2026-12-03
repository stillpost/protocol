# Changelog

## 0.2.1

- `new_message_id` op and shared message IDs: one letter, one ID across
  every device seal, so mirrors dedupe correctly.
- Replies (`reply_to`) surfaced end to end.

## 0.1.0

First public reference implementation of SPT/1.

- Post-quantum end-to-end encrypted letters (ML-KEM-1024, ML-DSA-87, CMS)
- Chosen handles and private addresses; profiles; groups (sender keys)
- Attachments of any size: 1 MiB AES-256-GCM chunks bound to file, position
  and manifest; resumable; streaming playback
- One-to-one and group calls (mesh of up to 8), SFrame-encrypted media
- Conformance vectors verified in both Go and Rust
