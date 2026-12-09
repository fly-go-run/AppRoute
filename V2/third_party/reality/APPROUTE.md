# github.com/xtls/reality, AppRoute fork

Upstream: https://github.com/XTLS/REALITY, MPL-2.0 (the Go-derived files keep their BSD-3 notice, `LICENSE-Go`).
Base: `v0.0.0-20260908062103-8cdf7bf9c7f0`, the version Xray-core v26.9.30 requires. This is the unmodified module
tree except for the changes below; it is wired in with a `replace` in `V2/go.mod` and `core/go.mod` (a `replace` is
not inherited, both modules need it).

Why: the server's fallback rate limiter used `github.com/juju/ratelimit`, LGPL-3.0 with a static-linking exception.
AppRoute's license gate allows no LGPL module in the closure, and the client never runs that code.

Changes (5 files, +56 / -6):

- `tls.go`: no `juju/ratelimit` import; `RatelimitedConn.Bucket` is our `*bucket`, `newBucket(rate, capacity)` builds it.
- `bucket.go` (new, ours): a token bucket with the one operation the caller used, `Wait(count)`.
- `bucket_test.go` (new, ours): a burst is free, 50 kB at 100 kB/s takes about half a second.
- `go.mod`, `go.sum`: the `juju/ratelimit` lines removed.

To update: copy the module version Xray requires over this directory, re-apply the changes above, run the bucket test.
