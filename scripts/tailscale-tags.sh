#!/bin/sh
# Prints the build tags of the embedded Tailscale node (scripts/tailscale-tags.txt) comma-separated, for `go build -tags`,
# `go test -tags` and LICENSE_GATE_TAGS.
cd "$(dirname "$0")" && grep -v '^[[:space:]]*#' tailscale-tags.txt | grep -v '^[[:space:]]*$' | paste -sd, -
