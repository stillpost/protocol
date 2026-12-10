# PAMP Relay Error Codes

RFC 9457 problem details. Values are the `type` URI suffix.

| Suffix | Meaning | Reference |
|---|---|---|
| `mailbox-full` | Mailbox quota exceeded | relay |
| `capability-expired` | Delivery capability expired | relay |
| `capability-revoked` | Delivery capability revoked | relay |
| `not-found` | Mailbox or envelope not found | relay |
| `rate-limited` | Rate limit exceeded | https |
| `invalid-capability` | Capability signature invalid | relay |
| `locator-stale` | Locator record expired or superseded | locator |
| `kt-proof-missing` | Key-transparency proof absent | locator |