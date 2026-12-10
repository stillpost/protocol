# pamp

The pure protocol implementation of the Private Asynchronous Messaging
Protocol (PAMP).

This crate has no I/O, no async runtime, and no networking. It contains
the wire types, the key schedule, and the ratchet. It is re-exported by
the `stillpost` crate and used by relays and clients.

The specification and the security models live beside it in
[`pamp-spec`](../pamp-spec) and [`pamp-proofs`](../pamp-proofs).
