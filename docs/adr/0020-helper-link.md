# 0020. How manager and helper talk

Status: our call, 1 January 2027. Built and tested in [`examples/go/helperlink`](../../examples/go/helperlink/link.go).

## Why
The helper must be very robust (owner). Most bugs in such programs sit in home-made framing, keep-alive and encryption.

## Decision
The helper opens one WebSocket to the manager. Inside it runs TLS 1.3 with both keys pinned, and inside that HTTP/2, **with the helper as server**. All three come from the Go standard library and one small package. We write no protocol of our own.

| Need | Comes from |
|---|---|
| Works behind NAT, tunnels, proxies | The helper calls out, as a normal web request |
| Nobody in between reads or changes anything, even on `http://` | TLS inside the connection |
| Many things at once; cancelling reaches the other side | HTTP/2 streams |
| A slow reader costs little memory and blocks nobody | HTTP/2 flow control |
| A dead line is noticed | HTTP/2 pings |

## Measured
- 31 answers waiting for slow readers: under 9 MB for both ends together.
- **A trap:** if the buffer of the whole connection is smaller than streams × buffer per stream, slow readers block everybody. It happened in our first try. A test guards it.
- A dead line is noticed after two ping times (2 s in the test).

## Not chosen
SSH (too much power). gRPC (several packages more for the same HTTP/2). Our own frames over WebSocket (every row above would be our code). Plain signed messages without inner TLS (a tunnel provider could read them).

## What follows
The manager sends ordinary HTTP requests to a helper, so handlers and tests on both sides are ordinary too.
