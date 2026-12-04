package server

import (
	"archive/zip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/evidence"
	"github.com/Autumn-27/artex/report"
)

func writeFindingsEvidenceZip(out io.Writer, findings []*db.DBFinding, stage string, now time.Time) error {
	zw := zip.NewWriter(out)
	if err := writeFindingsZipEntries(zw, findings, stage, now); err != nil {
		zw.Close()
		return err
	}
	return zw.Close()
}

// writeZipText 写一个纯文本条目。报文正文可能为空（校验失败的报文照样导出），
// 空内容也要建条目，否则 zip 里少一个文件、markdown 里的相对链接就点不开。
func writeZipText(zw *zip.Writer, name, body string) error {
	w, err := zw.Create(name)
	if err != nil {
		return err
	}
	_, err = io.WriteString(w, body)
	return err
}

func writeFindingsZipEntries(zw *zip.Writer, findings []*db.DBFinding, stage string, now time.Time) error {
	store := evidence.New(nil, nil, stage) // private export copy; not subject to GC
	used := map[string]int{}
	for _, f := range findings {
		base := report.FindingFilename(f)
		name := base
		if n := used[base]; n > 0 {
			name = fmt.Sprintf("%s-%d.md", strings.TrimSuffix(base, ".md"), n+1)
		}
		used[base]++
		w, err := zw.Create(name)
		if err != nil {
			return err
		}
		if _, err = io.WriteString(w, report.SingleFindingMarkdown(f, now)); err != nil {
			return err
		}
		// AI 推演复测报文：落成独立文件，和抓包证据分目录存放（packets/ vs evidence/）。
		// 混在一起会让人把模型推演的东西当成真实流量——这正是 finding_packets 一直
		// 刻意避开 evidence/ 目录的原因，导出也必须守住这条线。
		//
		// PacketBodiesLoaded=false 说明调用方只取了归属两列（CSV 那条轻量路径），此时没有
		// 正文可落盘：硬写会往 zip 里塞一堆空 .http，还让 markdown 里的链接指向空文件。
		//
		// 这里**必须只跳过 packets 段**：用 continue 会连带跳过后面的 evidence/ 循环，
		// 把真实抓包证据一起丢掉——那和「没有推演报文正文」完全是两件事。
		if f.PacketBodiesLoaded {
			for _, p := range f.Packets {
				if p == nil {
					continue
				}
				prefix := fmt.Sprintf("packets/%d/%d/", f.ID, p.AssetID)
				if err := writeZipText(zw, prefix+"request.http", p.RawRequest); err != nil {
					return err
				}
				if strings.TrimSpace(p.RawResponse) != "" {
					if err := writeZipText(zw, prefix+"response.http", p.RawResponse); err != nil {
						return err
					}
				}
				meta, err := json.Marshal(p)
				if err != nil {
					return err
				}
				if err := writeZipText(zw, prefix+"packet.json", string(meta)); err != nil {
					return err
				}
			}
		}
		for _, b := range f.TrafficBindings {
			prefix := fmt.Sprintf("evidence/%d/%d/", f.ID, b.ID)
			w, err := zw.Create(prefix + "manifest.json")
			if err != nil {
				return err
			}
			if err = json.NewEncoder(w).Encode(b); err != nil {
				return err
			}
			for _, side := range []string{"request", "response"} {
				if err := func() error {
					body, _, err := store.OpenBody(b.Snapshot, side)
					if err != nil {
						return err
					}
					defer body.Close()
					w, err := zw.Create(prefix + side + ".http")
					if err != nil {
						return err
					}
					head := b.Snapshot.ReqHead
					if side == "response" {
						head = b.Snapshot.RespHead
					}
					if _, err = io.WriteString(w, strings.TrimRight(head, "\r\n")+"\n\n"); err != nil {
						return err
					}
					if _, err = io.Copy(w, body); err != nil {
						return err
					}
					if _, err = body.Seek(0, io.SeekStart); err != nil {
						return err
					}
					w, err = zw.Create(prefix + side + ".bin")
					if err != nil {
						return err
					}
					_, err = io.Copy(w, body)
					return err
				}(); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func buildFindingsEvidenceZip(path string, findings []*db.DBFinding, stage string, now time.Time) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	writeErr := writeFindingsEvidenceZip(f, findings, stage, now)
	syncErr := f.Sync()
	closeErr := f.Close()
	if err := errors.Join(writeErr, syncErr, closeErr); err != nil {
		return err
	}
	// Re-read every compressed entry to validate the finished ZIP, including CRCs,
	// before the caller starts an HTTP download response.
	archive, err := zip.OpenReader(path)
	if err != nil {
		return err
	}
	defer archive.Close()
	for _, entry := range archive.File {
		r, err := entry.Open()
		if err != nil {
			return err
		}
		_, readErr := io.Copy(io.Discard, r)
		if err := errors.Join(readErr, r.Close()); err != nil {
			return err
		}
	}
	return nil
}
