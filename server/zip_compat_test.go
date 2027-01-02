package server

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/hex"
	"hash/crc32"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const compatSource = "package demo\n"

// bzip2 压缩后的 "package demo\n"（Python bz2.compress 生成）。标准库只有
// bzip2 解压器没有压缩器，测试用 CreateRaw 把这份真实码流按 method 12 封进 ZIP。
const compatSourceBzip2Hex = "425a68393141592653597e867d020000065180001040002e8ac00020003100d34d0518693f48262412637a2ee48a70a120fd0cfa04"

// rawMethodZip builds a ZIP entry whose payload is already compressed in the
// given method, so tests can exercise decoders that Go's zip.Writer cannot encode.
func rawMethodZip(t *testing.T, name string, method uint16, compressedHex string, plain []byte) []byte {
	t.Helper()
	compressed, err := hex.DecodeString(compressedHex)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	hdr := &zip.FileHeader{
		Name:               name,
		Method:             method,
		CRC32:              crc32.ChecksumIEEE(plain),
		CompressedSize64:   uint64(len(compressed)),
		UncompressedSize64: uint64(len(plain)),
	}
	w, err := zw.CreateRaw(hdr)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(compressed); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func compatSourceZip(t *testing.T, name string, method uint16) []byte {
	t.Helper()
	if method == zipMethodBzip2 {
		return rawMethodZip(t, name, method, compatSourceBzip2Hex, []byte(compatSource))
	}
	return buildZip(t, zipFile{name: name, body: compatSource, method: method})
}

// 源码包、仓库归档和历史快照都走 extractZipArchiveOpts，必须与技能包一样
// 支持 WinZip / 7-Zip 写出的额外压缩方法，而不只是标准库的 Store / Deflate。
func TestExtractSourceZipSupportsCompatMethods(t *testing.T) {
	tests := []struct {
		name   string
		method uint16
	}{
		{"store", zipMethodStore},
		{"deflate", zipMethodDeflate},
		{"bzip2", zipMethodBzip2},
		{"zstd-winzip-method-93", zipMethodZstd},
		{"zstd-pkware-method-20", zipMethodZstdPKW},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			zipPath := filepath.Join(t.TempDir(), "source.zip")
			if err := os.WriteFile(zipPath, compatSourceZip(t, "project-abc/src/main.go", tt.method), 0o600); err != nil {
				t.Fatal(err)
			}
			dest := filepath.Join(t.TempDir(), "source")
			stats, err := extractZipArchiveOpts(zipPath, dest, extractOptions{
				WrapperPrefix: "project-",
				MaxBytes:      maxExtractBytes,
				MaxFiles:      maxExtractFiles,
			})
			if err != nil {
				t.Fatalf("解压 method %d 失败: %v", tt.method, err)
			}
			if stats.Files != 1 || stats.Bytes != int64(len(compatSource)) {
				t.Fatalf("解压统计 = %+v，期望 1 个文件 / %d 字节", stats, len(compatSource))
			}
			got, err := os.ReadFile(filepath.Join(dest, "src", "main.go"))
			if err != nil {
				t.Fatalf("读取解压结果失败: %v", err)
			}
			if string(got) != compatSource {
				t.Fatalf("解压内容 = %q，期望 %q", got, compatSource)
			}
			if _, err := os.Stat(dest + ".raw"); !os.IsNotExist(err) {
				t.Fatalf("解压成功后不应残留 raw 临时目录（stat err=%v）", err)
			}
		})
	}
}

func TestExtractSourceZipRejectsUnsupportedAndEncrypted(t *testing.T) {
	encrypted := buildZip(t, zipFile{name: "src/main.go", body: compatSource, method: zipMethodDeflate})
	local := bytes.Index(encrypted, []byte("PK\x03\x04"))
	central := bytes.Index(encrypted, []byte("PK\x01\x02"))
	if local < 0 || central < 0 {
		t.Fatal("测试包缺少 ZIP 本地头或中央目录头")
	}
	encrypted[local+6] |= 1
	encrypted[central+8] |= 1

	tests := []struct {
		name string
		data []byte
		want []string
	}{
		{
			name: "deflate64",
			data: buildZip(t, zipFile{name: "src/main.go", body: compatSource, method: zipMethodDeflate64}),
			want: []string{"不支持的压缩方式", "Deflate64(method 9)", "src/main.go"},
		},
		{
			name: "aes",
			data: rawMethodZip(t, "src/main.go", zipMethodAES, hex.EncodeToString([]byte(compatSource)), []byte(compatSource)),
			want: []string{"已加密", "src/main.go"},
		},
		{
			name: "zipcrypto",
			data: encrypted,
			want: []string{"已加密", "未加密的 zip", "src/main.go"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			zipPath := filepath.Join(t.TempDir(), "source.zip")
			if err := os.WriteFile(zipPath, tt.data, 0o600); err != nil {
				t.Fatal(err)
			}
			dest := filepath.Join(t.TempDir(), "source")
			_, err := extractZipArchive(zipPath, dest)
			if err == nil {
				t.Fatal("应当拒绝该压缩包，实际解压成功")
			}
			for _, want := range tt.want {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("错误 %q 不含 %q", err.Error(), want)
				}
			}
			for _, leftover := range []string{dest, dest + ".raw"} {
				if _, statErr := os.Stat(leftover); !os.IsNotExist(statErr) {
					t.Errorf("拒绝后不应残留 %s（stat err=%v）", leftover, statErr)
				}
			}
		})
	}
}

// 依赖包上传走 extractDepsZip，同样补齐 bzip2 / 两种 zstd 编号。
func TestExtractDepsZipSupportsCompatMethods(t *testing.T) {
	tests := []struct {
		name   string
		method uint16
	}{
		{"bzip2", zipMethodBzip2},
		{"zstd-winzip-method-93", zipMethodZstd},
		{"zstd-pkware-method-20", zipMethodZstdPKW},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			zipPath := filepath.Join(t.TempDir(), "deps.zip")
			if err := os.WriteFile(zipPath, compatSourceZip(t, "repo/demo-1.0.jar", tt.method), 0o600); err != nil {
				t.Fatal(err)
			}
			dest := filepath.Join(t.TempDir(), "jars")
			stats, err := extractDepsZip(context.Background(), zipPath, dest)
			if err != nil {
				t.Fatalf("解压依赖包 method %d 失败: %v", tt.method, err)
			}
			if stats.jars != 1 || stats.files != 1 || stats.bytes != int64(len(compatSource)) {
				t.Fatalf("解压统计 = %+v，期望 1 个 jar / %d 字节", stats, len(compatSource))
			}
			got, err := os.ReadFile(filepath.Join(dest, "repo", "demo-1.0.jar"))
			if err != nil {
				t.Fatalf("读取解压出的 jar 失败: %v", err)
			}
			if !bytes.Equal(got, []byte(compatSource)) {
				t.Fatalf("jar 内容 = %q，期望 %q", got, compatSource)
			}
		})
	}
}
