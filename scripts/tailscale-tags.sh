#!/bin/sh
# Build tags for the isolated tsnet test peer.
cd "$(dirname "$0")" && grep -v '^[[:space:]]*#' tailscale-tags.txt | grep -v '^[[:space:]]*$' | paste -sd, -
