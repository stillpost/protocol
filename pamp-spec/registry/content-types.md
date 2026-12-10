# PAMP Content Types

Values 15 to 255 are reserved for future editions. Values 256 and above
are private use.

| Value | Name | Payload | Reference |
|---|---|---|---|
| 1 | Text | text-payload | content |
| 2 | Attachment | attachment-payload | content |
| 3 | Reaction | reaction-payload | content |
| 4 | Reply | text or attachment with reply-to set | content |
| 5 | Edit | edit-payload | content |
| 6 | Poll | poll-payload | content |
| 7 | Vote | vote-payload | content |
| 8 | View-once | view-once-payload | content |
| 9 | Thread | thread-payload | content |
| 10 | Disappearing TTL | disappearing-payload | content |
| 11 | Receipt | receipt-payload | content |
| 12 | Typing | typing-payload | content |
| 13 | Read state | read-state-payload | content |
| 14 | Sticker | sticker-payload | content |
| 15 | Call control | call-control-payload | calls |
| 16 | Channel post | channel-post-payload | rooms |
| 17 | Key transparency head | kt-head-payload | locator |