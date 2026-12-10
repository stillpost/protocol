# PAMP Algorithm Identifiers

Values are grouped by kind. The "Private Use" range is 0xF000-0xFFFF
for each kind.

## Hybrid KEM

| Value | Name | Reference |
|---|---|---|
| 1 | ML-KEM-1024 + X448 (X-Wing combiner) | core |
| 0xF000-0xFFFF | Private Use | |

## Signature

| Value | Name | Reference |
|---|---|---|
| 1 | ML-DSA-87 + Ed448 (composite) | core |
| 2 | Ed25519 (device and short-lived records only) | core |
| 0xF000-0xFFFF | Private Use | |

## AEAD

| Value | Name | Reference |
|---|---|---|
| 1 | AES-256-GCM | core |
| 2 | ChaCha20-Poly1305 | core |
| 0xF000-0xFFFF | Private Use | |

## Hash

| Value | Name | Output (bytes) | Reference |
|---|---|---|---|
| 1 | SHA-256 | 32 | core |
| 2 | SHA-512 | 64 | core |
| 0xF000-0xFFFF | Private Use | | |