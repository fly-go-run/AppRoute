package tailscale

import (
	"regexp"
	"strings"
)

var (
	keyPattern = regexp.MustCompile(`tskey-[A-Za-z0-9_-]+|privkey:[0-9a-fA-F]+`)
	// Any URL that carries a path or a query. A login link (https://login.tailscale.com/a/<token>) is a one-time
	// secret, and control URLs with a query carry node keys; a bare origin stays readable.
	urlPattern = regexp.MustCompile(`https?://[^\s"'<>/?#]+[/?#][^\s"'<>]*`)
)

// Redact removes the auth key (when given), any tskey-* token, private keys and any URL with a path from a log line.
// tsnet prints its login link through UserLogf by design, and may echo more in Logf; nothing it prints reaches the core's
// log unredacted.
func Redact(s, authKey string) string {
	if authKey != "" {
		s = strings.ReplaceAll(s, authKey, "[redacted]")
	}
	s = keyPattern.ReplaceAllString(s, "[redacted]")
	return urlPattern.ReplaceAllString(s, "[redacted-url]")
}
