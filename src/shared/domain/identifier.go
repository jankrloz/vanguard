package domain

import "strings"

// IsSafeIdentifier rejects CLI flag injection (leading hyphen) or control characters
// in package or manager identifiers before passing them to subprocesses.
func IsSafeIdentifier(s string) bool {
	if s == "" || strings.HasPrefix(s, "-") {
		return false
	}
	return !strings.ContainsAny(s, "\x00\r\n\t;&|`$")
}
