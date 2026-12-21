package server

import (
	"archive/zip"
	"bytes"
	"compress/bzip2"
	"fmt"
	"io"

	"github.com/klauspost/compress/zstd"
)

// ZIP 兼容解压层：Go 的 archive/zip 只内置 Store(0) 和 Deflate(8) 两种解压器，
// 压缩软件在非默认档位下经常写出别的方法（7-Zip 的 bzip2、WinZip 的 zstd），
// 所以所有用户归档入口共用这里补充的纯 Go 解压器；仍解不了的方法和加密包
// （Deflate64 / LZMA / XZ / PPMd / AES 等）在解压前就报出明确的中文提示。
const (
	zipMethodStore     = 0
	zipMethodDeflate   = 8
	zipMethodDeflate64 = 9
	zipMethodBzip2     = 12
	zipMethodLZMA      = 14
	zipMethodZstdPKW   = 20 // PKWARE 早期给 zstd 分配的编号
	zipMethodZstd      = 93
	zipMethodXZ        = 95
	zipMethodJPEG      = 96
	zipMethodWavPack   = 97
	zipMethodPPMd      = 98
	zipMethodAES       = 99
)

var zipMethodNames = map[uint16]string{
	zipMethodStore:     "Store",
	zipMethodDeflate:   "Deflate",
	zipMethodDeflate64: "Deflate64",
	zipMethodBzip2:     "bzip2",
	zipMethodLZMA:      "LZMA",
	zipMethodZstdPKW:   "Zstandard",
	zipMethodZstd:      "Zstandard",
	zipMethodXZ:        "XZ",
	zipMethodJPEG:      "JPEG",
	zipMethodWavPack:   "WavPack",
	zipMethodPPMd:      "PPMd",
	zipMethodAES:       "AES 加密",
}

func zipMethodName(m uint16) string {
	if n, ok := zipMethodNames[m]; ok {
		return n
	}
	return "未知"
}

// zipZstdDecompressor 自带 Decoder 连接池，可安全复用于多个 *zip.Reader；
// ZipDecompressor 为每个条目强制单并发解码并限制最大窗口。
var zipZstdDecompressor = zstd.ZipDecompressor(zstd.WithDecoderConcurrency(1))

// registerZipDecompressors 为一次 ZIP 读取补上 bzip2 和两种 zstd 方法编号
// （WinZip 的 93 与 PKWARE 早期的 20）。
func registerZipDecompressors(zr *zip.Reader) {
	zr.RegisterDecompressor(zipMethodBzip2, func(r io.Reader) io.ReadCloser {
		return io.NopCloser(bzip2.NewReader(r))
	})
	zr.RegisterDecompressor(zipMethodZstd, zipZstdDecompressor)
	zr.RegisterDecompressor(zipMethodZstdPKW, zipZstdDecompressor)
}

// newCompatZipReader 解析内存中的 ZIP 并挂上兼容解压器（技能包上传使用）。
func newCompatZipReader(buf []byte) (*zip.Reader, error) {
	zr, err := zip.NewReader(bytes.NewReader(buf), int64(len(buf)))
	if err != nil {
		return nil, fmt.Errorf("无法解析压缩包(需为 zip 格式)：%w", err)
	}
	registerZipDecompressors(zr)
	return zr, nil
}

// checkZipEntrySupported 在真正解压某个条目之前校验加密标志和压缩方法。
// name 是用于报错的展示名：技能包用 GBK 兜底解码后的名字，其余入口用归档内原名。
func checkZipEntrySupported(f *zip.File, name string) error {
	if f.Flags&0x1 != 0 || f.Method == zipMethodAES {
		return fmt.Errorf("压缩包已加密(%s)，请上传未加密的 zip", name)
	}
	switch f.Method {
	case zipMethodStore, zipMethodDeflate, zipMethodBzip2, zipMethodZstd, zipMethodZstdPKW:
		return nil
	default:
		return fmt.Errorf("压缩包使用了不支持的压缩方式 %s(method %d)：%s。"+
			"请改用「存储」或「Deflate」重新打包(7-Zip/WinRAR 的压缩方式选 Deflate，"+
			"或直接用系统自带的“压缩/发送到压缩文件夹”、命令行 zip -r)",
			zipMethodName(f.Method), f.Method, name)
	}
}
