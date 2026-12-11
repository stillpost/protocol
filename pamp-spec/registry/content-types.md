# PAMP Content Types

Values 19 to 255 are reserved for future editions. Values 256 and above
are private use. The thread identifier and the parent counter are fields
4 and 5 of the content envelope, and the disappearing TTL is field 3;
they are envelope fields, not content types. Value 11 is unassigned.

| Value | Name | Payload | Reference |
|---|---|---|---|
| 1 | Text | text-payload | content |
| 2 | Attachment | attachment-payload | content |
| 3 | Reaction | reaction-payload | content |
| 4 | Reply | text or attachment with reply-to set | content |
| 5 | Edit | edit-payload | content |
| 6 | Withdraw | (empty) | content |
| 7 | Poll | poll-payload | content |
| 8 | Vote | vote-payload | content |
| 9 | Sticker | sticker-payload | content |
| 10 | View-once | view-once-payload | content |
| 11 | Unassigned | | |
| 12 | Receipt | receipt-payload | content |
| 13 | Typing | typing-payload | content |
| 14 | Read state | read-state-payload | content |
| 15 | Call control | call-control-payload | calls |
| 16 | Channel post | channel-post-payload | rooms |
| 17 | Key transparency head | kt-head-payload | locator |
| 18 | Sender epoch key | sender-epoch-key-payload | rooms |
| 19 | Abuse report | abuse-report-payload | content |
