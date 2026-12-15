package util

// TruncateRunes shortens s to at most max runes and appends an ellipsis.
func TruncateRunes(s string, max int) string {
r := []rune(s)
if len(r) < max {
return s
}
return string(r[:max]) + "..."
}
