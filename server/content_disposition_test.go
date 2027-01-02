package server

import (
	"net/url"
	"strings"
	"testing"
)

func TestContentDispositionASCIIUnchanged(t *testing.T) {
	for _, name := range []string{
		"findings-20260101-120000.md",
		"report.pdf",
		"foo bar.txt",
		"a+b-c_d.e~f.txt",
		"report:2026=1@2'3%4.pdf",
	} {
		got := contentDisposition(name)
		want := `attachment; filename="` + name + `"`
		if got != want {
			t.Errorf("contentDisposition(%q) = %q, want %q", name, got, want)
		}
	}
}

func TestContentDispositionNonASCII(t *testing.T) {
	for _, name := range []string{
		"漏洞报告.pdf",
		"漏洞 报告 2026.pdf",
		"漏洞:2026=1@2'3%4.pdf",
		`漏洞"引号\反斜杠;分号.txt`,
		"测试;报告.md",
		"报告 (最终版).docx",
	} {
		got := contentDisposition(name)
		const prefix = `attachment; filename="`
		if !strings.HasPrefix(got, prefix) {
			t.Errorf("contentDisposition(%q) = %q, missing filename= prefix", name, got)
			continue
		}
		rest := strings.TrimPrefix(got, prefix)
		end := strings.IndexByte(rest, '"')
		if end < 0 {
			t.Errorf("contentDisposition(%q) = %q, unterminated filename", name, got)
			continue
		}
		fallback := rest[:end]
		tail := rest[end+1:]
		if !strings.HasPrefix(tail, "; filename*=UTF-8''") {
			t.Errorf("contentDisposition(%q) = %q, missing filename*=UTF-8''", name, got)
			continue
		}
		if !isSafeASCIIFilename(fallback) {
			t.Errorf("contentDisposition(%q) fallback %q is not safe ASCII", name, fallback)
		}
		for i := 0; i < len(fallback); i++ {
			if fallback[i] >= 0x80 {
				t.Errorf("contentDisposition(%q) fallback %q contains non-ASCII", name, fallback)
				break
			}
		}
		encoded := strings.TrimPrefix(tail, "; filename*=UTF-8''")
		decoded, err := url.PathUnescape(encoded)
		if err != nil {
			t.Errorf("contentDisposition(%q) encoded value %q not unescapable: %v", name, encoded, err)
			continue
		}
		if decoded != name {
			t.Errorf("contentDisposition(%q) decoded filename* = %q", name, decoded)
		}
	}
}

func TestContentDispositionEncodesSpecialChars(t *testing.T) {
	name := "漏洞 a b:c=d@e'f%g.pdf"
	got := contentDisposition(name)
	for _, want := range []string{"%20", "%3A", "%3D", "%40", "%27", "%25"} {
		if !strings.Contains(got, want) {
			t.Errorf("contentDisposition(%q) = %q, missing %s", name, got, want)
		}
	}
	if strings.Contains(got, "+") {
		t.Errorf("contentDisposition(%q) = %q, must not use query escaping (+)", name, got)
	}
}

func TestRFC5987Escape(t *testing.T) {
	const attrChars = "AZaz09!#$&+-.^_`|~"
	if got := rfc5987Escape(attrChars); got != attrChars {
		t.Errorf("rfc5987Escape(%q) = %q, want unchanged", attrChars, got)
	}
	if got, want := rfc5987Escape("a b:c=d@e'f%g"), "a%20b%3Ac%3Dd%40e%27f%25g"; got != want {
		t.Errorf("rfc5987Escape = %q, want %q", got, want)
	}
	if got, want := rfc5987Escape("报告"), "%E6%8A%A5%E5%91%8A"; got != want {
		t.Errorf("rfc5987Escape = %q, want %q", got, want)
	}
}

func TestAsciiFilenameFallback(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"report.pdf", "report.pdf"},
		{"漏洞报告.pdf", "download.pdf"},
		{"漏洞 报告.pdf", "download.pdf"},
		{"漏洞:2026=1@2'3%4.pdf", "2026_1_2_3_4.pdf"},
		{`quo"te\back;slash.txt`, "quo_te_back_slash.txt"},
		{"", "download"},
		{"..", "download"},
		{".hidden", "hidden"},
		{"archive.tar.gz", "archive.tar.gz"},
	} {
		if got := asciiFilenameFallback(tc.in); got != tc.want {
			t.Errorf("asciiFilenameFallback(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
