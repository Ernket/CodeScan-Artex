package db

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestSanitizeSemgrepDetail(t *testing.T) {
	// Invalid UTF-8 and NUL are stripped even for short strings (the old code only
	// sanitised strings longer than 1000 runes, so a short bad detail killed the UPDATE).
	bad := "abc\x00\xff\xfedef"
	got := sanitizeSemgrepDetail(bad)
	if strings.ContainsRune(got, 0) || !utf8.ValidString(got) {
		t.Fatalf("sanitize left unsafe bytes: %q", got)
	}
	if !strings.Contains(got, "abcdef") {
		t.Fatalf("sanitize dropped valid text: %q", got)
	}
	// Truncation is by rune, so Chinese text stays valid UTF-8 and never cuts mid-char.
	long := strings.Repeat("中", 1200)
	got = sanitizeSemgrepDetail(long)
	if !utf8.ValidString(got) || utf8.RuneCountInString(got) != 1000 {
		t.Fatalf("truncated detail invalid: valid=%v runes=%d", utf8.ValidString(got), utf8.RuneCountInString(got))
	}
	if short := sanitizeSemgrepDetail("ok"); short != "ok" {
		t.Fatalf("short detail changed: %q", short)
	}
}
