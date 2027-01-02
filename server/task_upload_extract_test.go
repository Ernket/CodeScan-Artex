package server

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"hash/crc32"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type extractTestEntry struct {
	name string
	body string
}

// writeExtractTestZip builds a normal zip whose headers carry the real sizes.
func writeExtractTestZip(t *testing.T, entries ...extractTestEntry) string {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, e := range entries {
		w, err := zw.Create(e.name)
		if err != nil {
			t.Fatalf("Create(%q): %v", e.name, err)
		}
		if _, err := w.Write([]byte(e.body)); err != nil {
			t.Fatalf("write %q: %v", e.name, err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zip close: %v", err)
	}
	p := filepath.Join(t.TempDir(), "test.zip")
	if err := os.WriteFile(p, buf.Bytes(), 0o600); err != nil {
		t.Fatalf("write zip: %v", err)
	}
	return p
}

// writeZipWithDeclaredSize builds a zip with optional normal entries followed
// by one raw entry whose header declares an arbitrary UncompressedSize64 while
// the actual payload is small. Used to forge zip64 bombs (e.g. >= 2^63).
func writeZipWithDeclaredSize(t *testing.T, prefix []extractTestEntry, name string, declared uint64, body []byte) string {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, e := range prefix {
		w, err := zw.Create(e.name)
		if err != nil {
			t.Fatalf("Create(%q): %v", e.name, err)
		}
		if _, err := w.Write([]byte(e.body)); err != nil {
			t.Fatalf("write %q: %v", e.name, err)
		}
	}
	hdr := &zip.FileHeader{
		Name:               name,
		Method:             zip.Store,
		CRC32:              crc32.ChecksumIEEE(body),
		CompressedSize64:   uint64(len(body)),
		UncompressedSize64: declared,
	}
	w, err := zw.CreateRaw(hdr)
	if err != nil {
		t.Fatalf("CreateRaw(%q): %v", name, err)
	}
	if _, err := w.Write(body); err != nil {
		t.Fatalf("write raw %q: %v", name, err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zip close: %v", err)
	}
	p := filepath.Join(t.TempDir(), "raw.zip")
	if err := os.WriteFile(p, buf.Bytes(), 0o600); err != nil {
		t.Fatalf("write zip: %v", err)
	}
	return p
}

// maxBytes=-1 时不能再用 LimitReader(rc, -1)（会立即 EOF 把文件写成 0 字节），
// 必须完整写出内容并正确累计 stats.Bytes。
func TestExtractZipUnlimitedContent(t *testing.T) {
	body := strings.Repeat("hello-unlimited-", 8)
	zipPath := writeExtractTestZip(t, extractTestEntry{"src/main.go", body})
	dest := filepath.Join(t.TempDir(), "out")
	stats, err := extractZipArchiveOpts(zipPath, dest, extractOptions{
		MaxBytes: -1,
		MaxFiles: -1,
	})
	if err != nil {
		t.Fatalf("unlimited 解压失败: %v", err)
	}
	if stats.Files != 1 || stats.Bytes != int64(len(body)) {
		t.Fatalf("stats = %+v，期望 1 个文件 / %d 字节", stats, len(body))
	}
	got, err := os.ReadFile(filepath.Join(dest, "src", "main.go"))
	if err != nil {
		t.Fatalf("读取解压结果失败: %v", err)
	}
	if string(got) != body {
		t.Fatalf("解压内容长度 = %d，期望 %d（内容不匹配）", len(got), len(body))
	}
}

// 声明大小 >= 2^63（zip64）或 MaxInt64 且 stats.Bytes > 0 时，旧的
// int64 加法会溢出成负数从而绕过限额；必须一律拒绝。
func TestExtractZipRejectsHugeDeclaredSize(t *testing.T) {
	body := []byte("package main\n")
	cases := []struct {
		name     string
		declared uint64
		maxBytes int64
		prefix   []extractTestEntry
	}{
		{name: "zip64-2^63-default-limit", declared: 1 << 63, maxBytes: 0},
		{name: "zip64-2^63-small-limit", declared: 1 << 63, maxBytes: 1024},
		{name: "zip64-2^63-unlimited", declared: 1 << 63, maxBytes: -1},
		{
			name:     "maxint64-after-nonempty-file",
			declared: math.MaxInt64,
			maxBytes: math.MaxInt64,
			prefix:   []extractTestEntry{{name: "src/a.go", body: "package a\n"}},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			zipPath := writeZipWithDeclaredSize(t, tc.prefix, "src/big.go", tc.declared, body)

			// 确认测试构造的 zip 本身可解析，且确实携带了声明的超大尺寸。
			zr, err := zip.OpenReader(zipPath)
			if err != nil {
				t.Fatalf("测试 zip 无法解析: %v", err)
			}
			found := false
			for _, f := range zr.File {
				if f.Name == "src/big.go" {
					found = true
					if f.UncompressedSize64 != tc.declared {
						t.Fatalf("声明大小 = %d，期望 %d", f.UncompressedSize64, tc.declared)
					}
				}
			}
			_ = zr.Close()
			if !found {
				t.Fatal("测试 zip 缺少 src/big.go")
			}

			dest := filepath.Join(t.TempDir(), "out")
			_, err = extractZipArchiveOpts(zipPath, dest, extractOptions{
				MaxBytes: tc.maxBytes,
				MaxFiles: 100,
			})
			if !errors.Is(err, errTooLargeExtract) {
				t.Fatalf("期望 errTooLargeExtract，得到 %v", err)
			}
			for _, leftover := range []string{dest, dest + ".raw"} {
				if _, statErr := os.Stat(leftover); !os.IsNotExist(statErr) {
					t.Errorf("拒绝后不应残留 %s（stat err=%v）", leftover, statErr)
				}
			}
		})
	}
}

// 单条目和多个条目累计超过 maxBytes 都必须被拒绝。
func TestExtractZipRejectsOverBudget(t *testing.T) {
	t.Run("single-entry", func(t *testing.T) {
		zipPath := writeExtractTestZip(t, extractTestEntry{"src/big.go", strings.Repeat("a", 120)})
		dest := filepath.Join(t.TempDir(), "out")
		_, err := extractZipArchiveOpts(zipPath, dest, extractOptions{MaxBytes: 100, MaxFiles: 100})
		if !errors.Is(err, errTooLargeExtract) {
			t.Fatalf("期望 errTooLargeExtract，得到 %v", err)
		}
		if _, statErr := os.Stat(dest); !os.IsNotExist(statErr) {
			t.Errorf("拒绝后不应残留目标目录（stat err=%v）", statErr)
		}
	})
	t.Run("cumulative-two-entries", func(t *testing.T) {
		zipPath := writeExtractTestZip(t,
			extractTestEntry{"a.go", strings.Repeat("a", 60)},
			extractTestEntry{"b.go", strings.Repeat("b", 60)},
		)
		dest := filepath.Join(t.TempDir(), "out")
		stats, err := extractZipArchiveOpts(zipPath, dest, extractOptions{MaxBytes: 100, MaxFiles: 100})
		if !errors.Is(err, errTooLargeExtract) {
			t.Fatalf("期望 errTooLargeExtract，得到 %v", err)
		}
		if stats.Files != 1 || stats.Bytes != 60 {
			t.Errorf("拒绝前统计 = %+v，期望 1 个文件 / 60 字节", stats)
		}
		if _, statErr := os.Stat(dest); !os.IsNotExist(statErr) {
			t.Errorf("拒绝后不应残留目标目录（stat err=%v）", statErr)
		}
	})
}

// ctx 已取消时解压应立即返回 ctx 错误，并清理临时目录。
func TestExtractZipCanceledContext(t *testing.T) {
	zipPath := writeExtractTestZip(t, extractTestEntry{"src/main.go", "package main\n"})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	dest := filepath.Join(t.TempDir(), "out")
	if _, err := extractZipArchiveCtx(ctx, zipPath, dest); !errors.Is(err, context.Canceled) {
		t.Fatalf("期望 context.Canceled，得到 %v", err)
	}
	for _, leftover := range []string{dest, dest + ".raw"} {
		if _, statErr := os.Stat(leftover); !os.IsNotExist(statErr) {
			t.Errorf("取消后不应残留 %s（stat err=%v）", leftover, statErr)
		}
	}

	dest2 := filepath.Join(t.TempDir(), "out2")
	if _, err := extractZipArchiveOpts(zipPath, dest2, extractOptions{
		MaxBytes: -1,
		MaxFiles: -1,
		Context:  ctx,
	}); !errors.Is(err, context.Canceled) {
		t.Fatalf("unlimited + canceled ctx 期望 context.Canceled，得到 %v", err)
	}
}

// 依赖包解压同样要拒绝声明大小溢出并响应 ctx 取消。
func TestExtractDepsZipBudgetAndContext(t *testing.T) {
	t.Run("declared-size-overflow", func(t *testing.T) {
		zipPath := writeZipWithDeclaredSize(t, nil, "repo/demo-1.0.jar", 1<<63, []byte("jar"))
		dest := filepath.Join(t.TempDir(), "jars")
		if _, err := extractDepsZip(context.Background(), zipPath, dest); !errors.Is(err, errTooLargeExtract) {
			t.Fatalf("期望 errTooLargeExtract，得到 %v", err)
		}
	})
	t.Run("canceled-context", func(t *testing.T) {
		zipPath := writeExtractTestZip(t, extractTestEntry{"repo/demo-1.0.jar", "jar"})
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		dest := filepath.Join(t.TempDir(), "jars")
		if _, err := extractDepsZip(ctx, zipPath, dest); !errors.Is(err, context.Canceled) {
			t.Fatalf("期望 context.Canceled，得到 %v", err)
		}
	})
}
