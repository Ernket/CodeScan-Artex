package server

import (
	"context"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/noir"
	"github.com/Autumn-27/artex/srcindex"
)

// settingNoirBin is the settings-page override for the optional Noir executable.
// An empty stored value means "no override": config.json / env still applies. Disabling a
// config-file path is done in the config file (or ARTEX_NOIR=off), which keeps one owner
// for the on/off decision instead of a sentinel value in the UI.
const settingNoirBin = "noir_bin"

type noirSettingsView struct {
	Stored    string
	Config    string
	Effective string
	Timeout   int
}

// noirSettings resolves the effective binary with precedence:
//
//	settings page (DB)  >  env / config.json  >  disabled
//
// The binary is never bundled or searched on PATH: Noir is large, and silently picking one
// up would turn a second scanner on for users who never configured it.
func (s *Server) noirSettings() (bin string, timeout time.Duration) {
	cfg := config.NoirSettings()
	bin = strings.TrimSpace(cfg.Bin)
	timeout = time.Duration(cfg.TimeoutSeconds) * time.Second
	if s != nil && s.m != nil && s.m.pg != nil {
		if v, ok, err := s.m.pg.GetSetting(settingNoirBin); err == nil && ok {
			if v = strings.TrimSpace(v); v != "" {
				bin = v
			}
		}
	}
	return resolveNoirBin(bin), timeout
}

func (s *Server) noirSettingsView() noirSettingsView {
	stored := ""
	if s != nil && s.m != nil && s.m.pg != nil {
		if v, _, err := s.m.pg.GetSetting(settingNoirBin); err == nil {
			stored = strings.TrimSpace(v)
		}
	}
	cfg := strings.TrimSpace(config.NoirSettings().Bin)
	bin, timeout := s.noirSettings()
	return noirSettingsView{
		Stored:    stored,
		Config:    cfg,
		Effective: bin,
		Timeout:   int(timeout / time.Second),
	}
}

// resolveNoirBin accepts either the executable itself or the directory that contains it,
// so "C:\Tools\noir" works as well as "C:\Tools\noir\noir.exe".
func resolveNoirBin(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	info, err := os.Stat(p)
	if err != nil {
		// Keep the path: the scan will fail with a concrete error and INDEX.md will say so.
		return p
	}
	if !info.IsDir() {
		return p
	}
	for _, name := range []string{"noir.exe", "noir"} {
		c := filepath.Join(p, name)
		if fi, err := os.Stat(c); err == nil && !fi.IsDir() {
			return c
		}
	}
	return p
}

// noirFingerprint changes when the binary path, size or mtime changes. "off" is a real
// value: an index built without Noir must not be reused after Noir is enabled (and vice
// versa), otherwise the denominator keeps rows from a tool the user just disabled.
func noirFingerprint(bin string) string {
	if bin == "" {
		return "off"
	}
	fi, err := os.Stat(bin)
	if err != nil {
		return "missing:" + bin
	}
	return fmt.Sprintf("%s|%d|%d", bin, fi.Size(), fi.ModTime().Unix())
}

// externalIndexCurrent reports whether an existing index was built with the same external
// tool state. Legacy indexes without the marker count as "off", because that is what they
// were built with.
func externalIndexCurrent(indexPath, want string) bool {
	got, ok := srcindex.ReadExternalFingerprint(indexPath)
	if !ok {
		return want == "off"
	}
	return got == want
}

// scanNoir runs the external recognizer once. It deliberately returns no error: a missing
// binary, a crash or a timeout must degrade to the built-in index, never fail a task. The
// note is written into INDEX.md so the reader knows the second source did not contribute.
func (s *Server) scanNoir(srcRoot string) (rows []string, note, fp string) {
	bin, timeout := s.noirSettings()
	fp = noirFingerprint(bin)
	if bin == "" {
		return nil, "", fp
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	rows, err := noir.Scan(ctx, bin, srcRoot)
	if err != nil {
		log.Printf("[noir] 扫描失败（降级为内置索引）: %v", err)
		// Do not persist the fingerprint on failure: the index would then look "current"
		// for this binary and a transient crash would stick until the source changes.
		// Leaving it unwritten makes the next build retry, still bounded by the timeout.
		return nil, "Noir 未生效：" + err.Error(), ""
	}
	log.Printf("[noir] 识别 %d 条接口", len(rows))
	return rows, fmt.Sprintf("Noir 识别 %d 条", len(rows)), fp
}
