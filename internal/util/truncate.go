package util

// TruncateRunes shortens s to at most max runes and appends an ellipsis.
func TruncateRunes(s string, max int) string {
r := []rune(s)
if len(r) < max {
return s
}
return string(r[:max]) + "..."
}
// TruncateBytes shortens s to at most max bytes.
func TruncateBytes(s string, max int) string {
if len(s) <= max {
return s
}
return s[:max]
}
