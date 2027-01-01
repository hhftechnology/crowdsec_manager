---
name: helper-protocol
description: Change the optional helper that runs on another machine. Use for pairing, messages, allowed operations or its permissions.
---

# The helper

It runs next to CrowdSec or a proxy on another machine and connects out to the manager. Changes here need the owner's approval and `security-reviewer`.

1. Every operation is a named type with typed fields. There is no "run this command".
2. The helper decides what is allowed, from its own local file. The manager cannot widen it.
3. Pairing codes work once, for 10 minutes. Then both sides use their own keys.
4. Long results are streamed in small frames with a limit. A slow manager slows the helper; it never fills memory.
5. Both sides send their version. If they differ, only `hello` and `update` work.
6. Never build your own encryption, framing or keep-alive: `internal/helper/link` has them, from the standard library.
7. A change has a number. Sent twice, it happens once.
8. Ending a helper in the UI closes its connection at once.

Test these: wrong code, used code, old version, lost connection in the middle of a change, unknown operation, path outside the allowed folder, huge result.
