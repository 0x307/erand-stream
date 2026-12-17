# Archive protocol v1

This protocol carries bounded reads over a session established by the caller. The session provider authenticates both endpoints, establishes encryption, and enforces request and session deadlines. The server passes a per-session authorization hook to `serve` and discards the session when serving returns. The loopback integration uses a test-only grant. Production authorization must bind claims to the authenticated peer identity and consult current trust and revocation state.

## Frame layout

Every frame begins with a 17-byte header in this order. All integers are unsigned and big-endian.

| Field | Size | Meaning |
| --- | --- | --- |
| Magic | 4 bytes | Literal `AST1`, selecting version 1 |
| Status | 1 byte | `0` request or success, `1` denied, `2` unavailable |
| Request ID | 8 bytes | Starts at 1 for each new session and increases by 1 |
| Body length | 4 bytes | Rejected before body allocation if it exceeds the operation budget |

A request contains a 32-byte network ID, a 64-byte genesis ID, the operation byte, and its fields. A block reference uses an 8-byte height and a 64-byte block ID. One session has one outstanding request at a time. Each response echoes the request ID and the complete canonical request. Error responses carry only the echo.

| Operation | Request fields | Success result after the echo |
| --- | --- | --- |
| `1` range | First height (8 bytes), record limit (1 byte) | Count (1 byte), followed by contiguous records. Each record has its block reference, 64-byte parent ID, 4-byte payload length and opaque payload. |
| `2` manifest | Checkpoint block reference | Total size (4 bytes) followed by 64-byte chunk hashes in order. The expected count follows from the size and fixed chunk length. |
| `3` chunk | Checkpoint block reference and zero-based index (2 bytes) | Raw chunk bytes. The client verifies their length and digest against the selected manifest before assembly. |

Range requests allow up to 8 records with at most 2 MiB of artifact bytes each. Snapshots are capped at 16 MiB with chunks of at most 256 KiB. A server checks policy before reading and again before writing the response. The current hook can stop a response before transmission. The session provider is responsible for interrupting I/O already in flight when authorization is revoked.

Archive responses are untrusted inputs to recovery. The receiving application validates snapshot state and finality against independently established checkpoints. Transport framing and chunk hashes support delivery and integrity checks. The chain remains the authority on which data to commit.