package server

import (
	"fmt"
	"strings"
)

// rfc5987Escape encodes s for use in an RFC 5987 / RFC 6266 `filename*` value.
// Only RFC 5987 §3.2.1 attr-char (ALPHA / DIGIT / "!#$&+-.^_`|~") pass through
// untouched; every other byte is percent-encoded with uppercase hex. In
// particular spaces, ":", "=", "@", "'" and "%" are escaped, and we deliberately
// do not use url.QueryEscape (which turns spaces into "+" and leaves some
// characters browsers may mishandle).
func rfc5987Escape(s string) string {
	const hex = "0123456789ABCDEF"
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if isRFC5987AttrChar(c) {
			b.WriteByte(c)
			continue
		}
		b.WriteByte('%')
		b.WriteByte(hex[c>>4])
		b.WriteByte(hex[c&0x0f])
	}
	return b.String()
}

func isRFC5987AttrChar(c byte) bool {
	if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
		return true
	}
	switch c {
	case '!', '#', '$', '&', '+', '-', '.', '^', '_', '`', '|', '~':
		return true
	}
	return false
}

// isSafeASCIIFilename reports whether name can be emitted verbatim inside a
// quoted `filename="..."` parameter: printable ASCII only, no quote, backslash
// or semicolon that would break the header grammar.
func isSafeASCIIFilename(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c < 0x20 || c > 0x7e || c == '"' || c == '\\' || c == ';' {
			return false
		}
	}
	return true
}

// asciiFilenameFallback turns an arbitrary filename into a plain ASCII fallback
// for the legacy `filename=` parameter, preserving the extension. Non-ASCII and
// unsafe characters become "_"; leading/trailing "." and "_" are stripped from
// the stem; an empty stem falls back to "download".
func asciiFilenameFallback(name string) string {
	if name == "" {
		return "download"
	}
	stem, ext := name, ""
	if i := strings.LastIndexByte(name, '.'); i > 0 {
		stem, ext = name[:i], name[i:]
	}
	clean := func(s string) string {
		var b strings.Builder
		for _, r := range s {
			if (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') ||
				r == '.' || r == '_' || r == '-' {
				b.WriteByte(byte(r))
				continue
			}
			b.WriteByte('_')
		}
		return b.String()
	}
	stem = strings.Trim(clean(stem), "._")
	if ext != "" {
		ext = strings.Trim(clean(strings.TrimPrefix(ext, ".")), "._")
		if ext != "" {
			ext = "." + ext
		}
	}
	if stem == "" {
		stem = "download"
	}
	return stem + ext
}

// contentDisposition builds a Content-Disposition header value that browsers on
// every platform decode as UTF-8. Safe ASCII names use a single quoted
// filename; anything else gets an ASCII fallback plus RFC 5987 filename*.
func contentDisposition(filename string) string {
	if filename == "" {
		return `attachment; filename="download"`
	}
	if isSafeASCIIFilename(filename) {
		return `attachment; filename="` + filename + `"`
	}
	return fmt.Sprintf(`attachment; filename="%s"; filename*=UTF-8''%s`,
		asciiFilenameFallback(filename), rfc5987Escape(filename))
}
