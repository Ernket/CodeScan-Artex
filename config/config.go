// Package config loads runtime configuration from a JSON file, with environment
// variables taking precedence. Currently it carries the PostgreSQL connection.
package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Database is the PostgreSQL connection config. Either set DSN directly, or set
// the component fields and a DSN is assembled from them.
type Database struct {
	DSN      string `json:"dsn"`
	Host     string `json:"host"`
	Port     int    `json:"port"`
	User     string `json:"user"`
	Password string `json:"password"`
	DBName   string `json:"dbname"`
	SSLMode  string `json:"sslmode"`
}

// JavaDecompiler configures reading and decompiling Java dependencies (see
// docs/java-m2依赖读取与反编译方案.md). Every field is optional: the platform
// auto-detects `java` on PATH, falls back to a CFR jar compiled into the binary
// (extracted under <data>/cache/decompiler), and prefers any jar under
// <data>/tools. When nothing usable is found, dependency *reading* still works
// (manifest + class index); only on-demand decompilation is unavailable.
type JavaDecompiler struct {
	// JavaPath is the java executable. Empty = search PATH.
	JavaPath string `json:"java_path"`
	// VineflowerJar / CFRJar are decompiler jars. Vineflower needs JRE 17+ and is
	// preferred when available (multithreaded, better modern-Java support); CFR
	// runs on JRE 6+ and is the fallback.
	VineflowerJar string `json:"vineflower_jar"`
	CFRJar        string `json:"cfr_jar"`
	// TimeoutSeconds caps one jar's decompilation. Default 180.
	TimeoutSeconds int `json:"timeout_seconds"`
	// MaxHeap caps the decompiler JVM heap, e.g. "2g". Default 2g.
	MaxHeap string `json:"max_heap"`
	// LocalRepo is a local Maven repository directory (the one that holds
	// <group as dirs>/<artifact>/<version>/... — normally ~/.m2/repository).
	//
	// When set, a task can pull a jar BY COORDINATE from it instead of requiring an
	// upload, which is what makes "configure once, every task benefits" possible.
	// It is a READ-ONLY source: the platform never writes into it, never walks it
	// (a lookup names one coordinate and touches only the files it maps to), and
	// imported jars are hardlinked (or copied) into the task's own deps/jars.
	LocalRepo string `json:"local_repo"`
}

// GitHubImport configures importing a public repository as task source
// (see docs/github-source-import.md). Zero values mean "use the defaults", so an
// absent config block keeps the feature on with sane limits.
type GitHubImport struct {
	// Disabled turns the whole feature off; every import request answers 503.
	Disabled bool `json:"disabled"`
	// MaxZipBytes is the soft limit. Downloading is never interrupted for it:
	// codeload has no Range support, so stopping would mean re-downloading from
	// zero. Instead the user is asked to confirm (before downloading, using the
	// API's size estimate, or after, using the exact byte count).
	MaxZipBytes int64 `json:"max_zip_bytes"`
	// HardMaxZipBytes is never exceeded and cannot be confirmed away.
	HardMaxZipBytes int64 `json:"hard_max_zip_bytes"`
	// MaxExtractBytes applies when the user did not confirm a large import.
	MaxExtractBytes int64 `json:"max_extract_bytes"`
	// HardMaxExtractBytes is the ceiling after a confirmed import. Raising it with
	// the confirmed zip size avoids "downloaded 1.2 GB but failed extracting".
	HardMaxExtractBytes int64 `json:"hard_max_extract_bytes"`
	// MaxFiles caps the entry count of one archive.
	MaxFiles int `json:"max_files"`
	// TimeoutSeconds bounds the download phase only (not the confirm wait).
	TimeoutSeconds int `json:"timeout_seconds"`
	// ConfirmTimeoutSeconds is how long an awaiting_confirm row survives.
	ConfirmTimeoutSeconds int `json:"confirm_timeout_seconds"`
	// Proxy is an explicit proxy for GitHub traffic, empty = direct. The platform
	// global proxy is deliberately not reused: it carries offensive traffic.
	Proxy string `json:"proxy"`
	// ExtraHosts allows self-hosted code hosts (GitLab or GitHub Enterprise) in
	// addition to github.com / gitlab.com. Each entry is a hostname or IP literal;
	// scheme, port and path are ignored. Declaring a host is the whole setup: the
	// platform is probed automatically (GitLab first, then GitHub Enterprise).
	ExtraHosts []string `json:"extra_hosts"`
	// AllowPrivateNetwork lets imports dial private / loopback addresses, which is
	// what intranet hosts need. nil means true; cloud metadata addresses
	// (169.254.0.0/16, fe80::/10) are blocked either way.
	AllowPrivateNetwork *bool `json:"allow_private_network"`
}

// Semgrep configures the optional static-scan lead engine (see semgrep/README.md).
//
// Semgrep is NOT bundled with the release package, exactly like OWASP Noir. It is
// an external tool the user installs and points at explicitly: an empty Bin means
// "disabled" (never searched on PATH, never auto-detected next to the executable).
// Only a configured executable enables scanning. `disabled: true` (or
// ARTEX_SEMGREP=off) keeps the feature off even when a path is present.
type Semgrep struct {
	// Disabled turns the whole feature off; no scan runs and no status row is written.
	Disabled bool `json:"disabled"`
	// Bin is the semgrep executable, or the directory that contains semgrep(.exe).
	// A bare command name such as "semgrep" is resolved through PATH, but only when
	// it is configured explicitly. Empty = disabled. A configured-but-missing path
	// is reported as an error rather than silently skipped: someone who pinned a
	// path wants to know it is wrong.
	Bin string `json:"bin"`
	// RulesDir is an optional user-maintained rule directory (.yml / .yaml files).
	// Empty = use the built-in rule packs embedded in the binary. Non-empty = use ONLY
	// this directory's rule files; edits are picked up on the next scan without
	// rebuilding. A configured-but-missing/empty directory fails the scan with a clear
	// reason instead of silently falling back to the built-in rules.
	RulesDir string `json:"rules_dir"`
	// TimeoutSeconds caps one whole scan. Default 600.
	TimeoutSeconds int `json:"timeout_seconds"`
	// MaxLeads caps how many leads reach leads.txt. Default 400.
	//
	// This is a budget, not a safety valve: each lead costs the agent roughly one Read
	// (~2–4k tokens), so 400 is already ~1.5M tokens. Raising it does not make an
	// audit better, it makes the agent spend its context on the scanner.
	MaxLeads int `json:"max_leads"`
	// Jobs is semgrep's worker count. Default 4 — scans share the host with running
	// audit sessions, so saturating every core is the wrong default.
	Jobs int `json:"jobs"`
	// Concurrency caps how many scans may run at the same time across ALL tasks.
	// Default 2.
	//
	// The per-task single-flight lock only stops one task from starting twice; without
	// this cap, ten tasks uploaded together start ten semgrep processes, each with its
	// own Jobs workers. The requests still return immediately (the scan is a goroutine),
	// so nothing else throttles them — the host just gets 40 processes.
	Concurrency int `json:"concurrency"`
}

// SemgrepSettings resolves the scan settings with precedence:
//
//	env (ARTEX_SEMGREP / ARTEX_SEMGREP_BIN / ARTEX_SEMGREP_RULES_DIR /
//	     ARTEX_SEMGREP_TIMEOUT / ARTEX_SEMGREP_MAX_LEADS /
//	     ARTEX_SEMGREP_JOBS / ARTEX_SEMGREP_CONCURRENCY)
//	  >  config file (semgrep.*)
//	  >  defaults (no executable configured = disabled)
//
// The settings page stores its own executable/rules-directory overrides in the DB;
// the server applies those on top of this, so a UI value can replace a config.json
// path. Disabled (disabled:true / ARTEX_SEMGREP=off) always wins and clears Bin and
// RulesDir.
//
// It never fails; impossible values fall back instead of rejecting, so a bad config
// cannot take the platform (or a task) down.
func SemgrepSettings() Semgrep {
	s := Load().Semgrep
	if v := strings.TrimSpace(os.Getenv("ARTEX_SEMGREP_BIN")); v != "" {
		s.Bin = v
	}
	if v := strings.TrimSpace(os.Getenv("ARTEX_SEMGREP_RULES_DIR")); v != "" {
		s.RulesDir = v
	}
	if v := strings.TrimSpace(os.Getenv("ARTEX_SEMGREP")); v != "" {
		switch strings.ToLower(v) {
		case "off", "false", "no", "0", "disabled":
			s.Disabled = true
			// ARTEX_SEMGREP=off is the last word and clears any configured path.
			s.Bin = ""
			s.RulesDir = ""
		case "on", "true", "yes", "1":
			// ARTEX_SEMGREP=on explicitly re-enables a config file with disabled:true.
			s.Disabled = false
		default:
			// A typo such as "disabled!" or "enable" must not silently flip the
			// feature: log it and keep whatever the config file decided.
			log.Printf("[config] 忽略无法识别的 ARTEX_SEMGREP=%q（可选 on/off/true/false/yes/no/1/0/disabled）", v)
		}
	}
	if v := strings.TrimSpace(os.Getenv("ARTEX_SEMGREP_TIMEOUT")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			s.TimeoutSeconds = n
		}
	}
	if v := strings.TrimSpace(os.Getenv("ARTEX_SEMGREP_MAX_LEADS")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			s.MaxLeads = n
		}
	}
	if v := strings.TrimSpace(os.Getenv("ARTEX_SEMGREP_JOBS")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			s.Jobs = n
		}
	}
	if v := strings.TrimSpace(os.Getenv("ARTEX_SEMGREP_CONCURRENCY")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			s.Concurrency = n
		}
	}
	if s.TimeoutSeconds <= 0 {
		s.TimeoutSeconds = 600
	}
	if s.MaxLeads <= 0 {
		s.MaxLeads = 400
	}
	if s.Jobs <= 0 {
		s.Jobs = 4
	}
	if s.Concurrency <= 0 {
		s.Concurrency = 2
	}
	// Per-lead budget is ~2–4k tokens; 2000 leads would be 6M+ and no session survives
	// that. Clamp rather than reject so a typo cannot hang an audit.
	if s.MaxLeads > 2000 {
		s.MaxLeads = 2000
	}
	// 同一条理由也适用于超时：把毫秒填成秒（600000）会让一次扫描占住全局并发槽近一周，
	// concurrency=2 时后面所有任务的扫描都排不上。上限按「单次审计合理上限」取 1 小时。
	if s.TimeoutSeconds > 3600 {
		s.TimeoutSeconds = 3600
	}
	if s.Jobs > 32 {
		s.Jobs = 32
	}
	if s.Concurrency > 16 {
		s.Concurrency = 16
	}
	s.Bin = strings.TrimSpace(s.Bin)
	s.RulesDir = strings.TrimSpace(s.RulesDir)
	if s.Disabled {
		s.Bin = ""
		s.RulesDir = ""
	}
	return s
}

// PrivateNetworkAllowed reports whether imports may dial private / loopback IPs.
func (g GitHubImport) PrivateNetworkAllowed() bool {
	if g.AllowPrivateNetwork == nil {
		return true
	}
	return *g.AllowPrivateNetwork
}

// Noir is the optional OWASP Noir route extractor. The binary is NOT bundled: it is a
// large standalone executable, so the feature stays off until the user points at one in
// config.json or in 系统设置. An empty Bin means "disabled", not "search PATH" — a silent
// PATH lookup would turn the feature on for users who never asked for a second scanner.
type Noir struct {
	// Bin is the noir executable, or the directory that contains noir(.exe).
	Bin string `json:"bin"`
	// TimeoutSeconds caps one scan. Default 120. A scan that exceeds it degrades to the
	// built-in index only; it never fails a task.
	TimeoutSeconds int `json:"timeout_seconds"`
}

// NoirSettings resolves the external route extractor settings with precedence:
//
//	env (ARTEX_NOIR / ARTEX_NOIR_BIN / ARTEX_NOIR_TIMEOUT)
//	  >  config file (noir.*)
//	  >  disabled
//
// The settings page stores its own override in the DB; the server applies that on top of
// this, so a UI value can both replace and explicitly disable a config.json value.
func NoirSettings() Noir {
	n := Load().Noir
	if v := strings.TrimSpace(os.Getenv("ARTEX_NOIR_BIN")); v != "" {
		n.Bin = v
	}
	// Off wins over a bin path, including one from ARTEX_NOIR_BIN or config.json: it is the
	// explicit "do not run the second scanner" switch. The settings page uses a DB override
	// on top of this, where storing "" plays the same role.
	if v := strings.TrimSpace(os.Getenv("ARTEX_NOIR")); v != "" {
		off := v == "0" || strings.EqualFold(v, "off") || strings.EqualFold(v, "false") || strings.EqualFold(v, "no")
		if off {
			n.Bin = ""
		}
	}
	if v := strings.TrimSpace(os.Getenv("ARTEX_NOIR_TIMEOUT")); v != "" {
		if sec, err := strconv.Atoi(v); err == nil && sec > 0 {
			n.TimeoutSeconds = sec
		}
	}
	if n.TimeoutSeconds <= 0 {
		n.TimeoutSeconds = 120
	}
	n.Bin = strings.TrimSpace(n.Bin)
	return n
}

// Config is the on-disk config file shape.
type Config struct {
	Database Database `json:"database"`
	SkillDir string   `json:"skill_dir"`
	// KnowledgeDir points at the cross-target knowledge base home (the directory
	// containing knowledge.db + pocs/, i.e. the DSH redteam home). Empty =
	// feature disabled.
	KnowledgeDir string         `json:"knowledge_dir"`
	Java         JavaDecompiler `json:"java"`
	GitHubImport GitHubImport   `json:"github_import"`
	Semgrep      Semgrep        `json:"semgrep"`
	Noir         Noir           `json:"noir"`
}

// KnowledgeDir returns the cross-target knowledge base home with precedence:
//
//	env ARTEX_KB_DIR  >  config file (knowledge_dir)  >  ~/.dsh/redteam (when it
//	already contains knowledge.db)
//
// Returns "" when nothing resolves — the knowledge base simply stays disabled.
func KnowledgeDir() string {
	if v := strings.TrimSpace(os.Getenv("ARTEX_KB_DIR")); v != "" {
		return v
	}
	if v := strings.TrimSpace(Load().KnowledgeDir); v != "" {
		return v
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		d := filepath.Join(home, ".dsh", "redteam")
		if _, err := os.Stat(filepath.Join(d, "knowledge.db")); err == nil {
			return d
		}
	}
	return ""
}

// 默认限额。软/硬上限分开：软上限只是「问一句」，硬上限才是闸门。
const (
	defaultGitHubMaxZipMB         = 512
	defaultGitHubHardMaxZipMB     = 4096
	defaultGitHubMaxExtractMB     = 4096
	defaultGitHubHardMaxExtractMB = 12288
	defaultGitHubMaxFiles         = 100000
	defaultGitHubTimeoutSeconds   = 600
	defaultGitHubConfirmSeconds   = 600
)

// GitHubSettings resolves the import settings with precedence:
//
//	env (ARTEX_GITHUB_IMPORT / ARTEX_GITHUB_MAX_MB / ARTEX_GITHUB_HARD_MAX_MB /
//	     ARTEX_GITHUB_MAX_EXTRACT_MB / ARTEX_GITHUB_TIMEOUT /
//	     ARTEX_GITHUB_CONFIRM_TIMEOUT / ARTEX_GITHUB_PROXY /
//	     ARTEX_GITHUB_EXTRA_HOSTS / ARTEX_GITHUB_ALLOW_PRIVATE_NETWORK)
//	  >  config file (github_import.*)
//	  >  defaults
//
// It never fails; impossible combinations are corrected instead of rejected so a
// bad config cannot take the feature (or the process) down.
func GitHubSettings() GitHubImport {
	g := Load().GitHubImport

	if v := strings.TrimSpace(os.Getenv("ARTEX_GITHUB_IMPORT")); v != "" {
		g.Disabled = v == "0" || strings.EqualFold(v, "off") || strings.EqualFold(v, "false")
	}
	if v := strings.TrimSpace(os.Getenv("ARTEX_GITHUB_MAX_MB")); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > 0 {
			g.MaxZipBytes = n << 20
		}
	}
	if v := strings.TrimSpace(os.Getenv("ARTEX_GITHUB_HARD_MAX_MB")); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > 0 {
			g.HardMaxZipBytes = n << 20
		}
	}
	if v := strings.TrimSpace(os.Getenv("ARTEX_GITHUB_MAX_EXTRACT_MB")); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > 0 {
			g.MaxExtractBytes = n << 20
		}
	}
	if v := strings.TrimSpace(os.Getenv("ARTEX_GITHUB_TIMEOUT")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			g.TimeoutSeconds = n
		}
	}
	if v := strings.TrimSpace(os.Getenv("ARTEX_GITHUB_CONFIRM_TIMEOUT")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			g.ConfirmTimeoutSeconds = n
		}
	}
	if v := strings.TrimSpace(os.Getenv("ARTEX_GITHUB_PROXY")); v != "" {
		g.Proxy = v
	}
	if v := strings.TrimSpace(os.Getenv("ARTEX_GITHUB_EXTRA_HOSTS")); v != "" {
		for _, h := range strings.Split(v, ",") {
			if h = strings.TrimSpace(h); h != "" {
				g.ExtraHosts = append(g.ExtraHosts, h)
			}
		}
	}
	if v := strings.TrimSpace(os.Getenv("ARTEX_GITHUB_ALLOW_PRIVATE_NETWORK")); v != "" {
		b := !(v == "0" || strings.EqualFold(v, "off") || strings.EqualFold(v, "false"))
		g.AllowPrivateNetwork = &b
	}

	if g.MaxZipBytes <= 0 {
		g.MaxZipBytes = defaultGitHubMaxZipMB << 20
	}
	// 硬上限必须先落默认值再做「不小于软上限」的纠正。只做纠正是不够的：
	// 配置文件缺失时 HardMaxZipBytes 是 0，会被直接抬成软上限，于是「512 MiB
	// 问一句、4 GiB 才硬拦」退化成两者都是 512 MiB —— 确认弹窗从此再也放不过
	// 任何大仓库（单测 TestGitHubSettingsDefaultsAndEnv 就是照这个坑写的）。
	if g.HardMaxZipBytes <= 0 {
		g.HardMaxZipBytes = defaultGitHubHardMaxZipMB << 20
	}
	if g.HardMaxZipBytes < g.MaxZipBytes {
		g.HardMaxZipBytes = g.MaxZipBytes
	}
	if g.MaxExtractBytes <= 0 {
		g.MaxExtractBytes = defaultGitHubMaxExtractMB << 20
	}
	if g.HardMaxExtractBytes <= 0 {
		g.HardMaxExtractBytes = defaultGitHubHardMaxExtractMB << 20
	}
	if g.HardMaxExtractBytes < g.MaxExtractBytes {
		g.HardMaxExtractBytes = g.MaxExtractBytes
	}
	if g.MaxFiles <= 0 {
		g.MaxFiles = defaultGitHubMaxFiles
	}
	if g.TimeoutSeconds <= 0 {
		g.TimeoutSeconds = defaultGitHubTimeoutSeconds
	}
	if g.ConfirmTimeoutSeconds <= 0 {
		g.ConfirmTimeoutSeconds = defaultGitHubConfirmSeconds
	}
	return g
}

// JavaSettings resolves the Java decompiler settings with precedence:
//
//	env (ARTEX_JAVA_PATH / ARTEX_VINEFLOWER_JAR / ARTEX_CFR_JAR /
//	     ARTEX_DECOMPILE_TIMEOUT / ARTEX_DECOMPILE_MAX_HEAP /
//	     ARTEX_JAVA_LOCAL_REPO)
//	  >  config file (java.*)
//	  >  auto-detection by the caller (java on PATH, jars under <data>/tools,
//	     the CFR jar compiled into the binary)
//
// It never fails: an empty result simply means "let the caller auto-detect".
func JavaSettings() JavaDecompiler {
	j := Load().Java
	if v := strings.TrimSpace(os.Getenv("ARTEX_JAVA_PATH")); v != "" {
		j.JavaPath = v
	}
	if v := strings.TrimSpace(os.Getenv("ARTEX_VINEFLOWER_JAR")); v != "" {
		j.VineflowerJar = v
	}
	if v := strings.TrimSpace(os.Getenv("ARTEX_CFR_JAR")); v != "" {
		j.CFRJar = v
	}
	if v := strings.TrimSpace(os.Getenv("ARTEX_DECOMPILE_TIMEOUT")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			j.TimeoutSeconds = n
		}
	}
	if v := strings.TrimSpace(os.Getenv("ARTEX_DECOMPILE_MAX_HEAP")); v != "" {
		j.MaxHeap = v
	}
	if v := strings.TrimSpace(os.Getenv("ARTEX_JAVA_LOCAL_REPO")); v != "" {
		j.LocalRepo = v
	}
	return j
}

// BaseDir is the directory that anchors all runtime artifacts (config.json and
// the data/ store). It is the directory the running binary lives in, so a
// distributed executable keeps its files next to itself on any OS (Windows,
// Linux, …) regardless of the working directory it is launched from.
//
// When launched via `go run`, the binary is throwaway: it sits either in a temp
// build dir (cache miss → fresh link) OR straight inside the Go build cache
// (cache hit → run from $GOCACHE/.../...-d). We detect both and fall back to the
// current working directory so dev artifacts (data/, transcripts) and config
// resolve against the project dir, not the throwaway binary's location.
func BaseDir() string {
	exe, err := os.Executable()
	if err != nil {
		return "."
	}
	dir := filepath.Dir(exe)
	if isGoRunDir(dir) {
		return "." // throwaway `go run` binary → use CWD
	}
	return dir
}

// isGoRunDir reports whether dir is where `go run` parked its executable: under
// the system temp dir (cache miss), or anywhere inside a Go build cache
// (…/go-build/…, the cache-hit case — NOT under os.TempDir(), which is why the
// old temp-only check failed intermittently). In both cases the binary is
// throwaway, so config/data must resolve against the CWD.
func isGoRunDir(dir string) bool {
	if tmp := os.TempDir(); tmp != "" {
		if rel, err := filepath.Rel(tmp, dir); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return true
		}
	}
	for _, seg := range strings.Split(filepath.ToSlash(dir), "/") {
		if seg == "go-build" {
			return true
		}
	}
	return false
}

// Path returns the config file path. Resolution order:
//  1. env ARTEX_CONFIG (explicit override)
//  2. ./config.json in the current working directory (running from the project
//     dir — robust no matter where `go run` placed the temp/cached binary)
//  3. config.json next to the executable (a distributed binary keeps it beside)
//
// The first existing file wins. If none exist, the CWD path is returned so the
// "not found" message points at the project dir the user most likely expected.
func Path() string {
	if v := strings.TrimSpace(os.Getenv("ARTEX_CONFIG")); v != "" {
		return v
	}
	var candidates []string
	if cwd, err := os.Getwd(); err == nil {
		candidates = append(candidates, filepath.Join(cwd, "config.json"))
	}
	candidates = append(candidates, filepath.Join(BaseDir(), "config.json"))
	for _, c := range candidates {
		if _, err := os.Stat(c); err == nil {
			return c
		}
	}
	return candidates[0]
}

// Load reads and parses the config file. A missing/unreadable file yields a zero
// Config (so callers fall back to defaults) rather than an error.
func Load() Config {
	var c Config
	b, err := os.ReadFile(Path())
	if err != nil {
		return c
	}
	// 容忍 UTF-8 BOM：Windows 上记事本 / PowerShell 5.1 的 `Set-Content -Encoding UTF8`
	// 都会写出 EF BB BF 前缀，而 encoding/json 遇到 BOM 直接报错。原实现把错误丢掉，
	// 于是配置文件明明存在、字段也填了，程序却报「未提供 database」—— 排查成本极高，
	// 而这不是用户的错。
	b = bytes.TrimPrefix(b, []byte{0xEF, 0xBB, 0xBF})
	if err := json.Unmarshal(b, &c); err != nil {
		// 解析失败不能再静默：把原因写进日志，否则现象还是「配置没生效」。
		log.Printf("[config] %s 解析失败（将按未配置处理）: %v", Path(), err)
	}
	return c
}

// SkillDir returns the skill root directory with precedence:
//
//	env ARTEX_SKILL_DIR  >  config file (skill_dir)  >  BaseDir()/skills
//
// The directory is created if it does not exist.
func SkillDir() string {
	var d string
	if v := strings.TrimSpace(os.Getenv("ARTEX_SKILL_DIR")); v != "" {
		d = v
	} else if v := strings.TrimSpace(Load().SkillDir); v != "" {
		d = v
	} else {
		d = filepath.Join(BaseDir(), "skills")
	}
	_ = os.MkdirAll(d, 0o755)
	return d
}

// PostgresDSN resolves the connection string with precedence:
//
//	env ARTEX_PG_DSN  >  config file (database.dsn, or assembled from fields)
//
// There is NO built-in fallback: when neither source supplies a database config,
// it returns an error naming the config path it inspected, so startup fails loudly
// instead of silently connecting to a wrong default. source describes where the
// DSN came from (for startup logging).
func PostgresDSN() (dsn, source string, err error) {
	if v := strings.TrimSpace(os.Getenv("ARTEX_PG_DSN")); v != "" {
		return v, "环境变量 ARTEX_PG_DSN", nil
	}
	db := Load().Database
	if d := strings.TrimSpace(db.DSN); d != "" {
		return d, "配置文件 " + Path() + " (database.dsn)", nil
	}
	if db.Host != "" || db.DBName != "" || db.User != "" {
		return db.buildDSN(), "配置文件 " + Path() + " (database 字段)", nil
	}
	return "", "", fmt.Errorf("未找到数据库配置：环境变量 ARTEX_PG_DSN 未设置，且配置文件 %s 未提供 database（dsn 或 host/user/dbname）。请创建该配置文件或设置环境变量后重试", Path())
}

func (d Database) buildDSN() string {
	host := d.Host
	if host == "" {
		host = "127.0.0.1"
	}
	port := d.Port
	if port == 0 {
		port = 5432
	}
	ssl := d.SSLMode
	if ssl == "" {
		ssl = "disable"
	}
	u := url.URL{
		Scheme: "postgres",
		Host:   host + ":" + strconv.Itoa(port),
		Path:   "/" + d.DBName,
	}
	if d.User != "" {
		if d.Password != "" {
			u.User = url.UserPassword(d.User, d.Password)
		} else {
			u.User = url.User(d.User)
		}
	}
	u.RawQuery = url.Values{"sslmode": {ssl}}.Encode()
	return u.String()
}

// String is a redacted view of the resolved DSN (password masked) for logging.
func Redact(dsn string) string {
	u, err := url.Parse(dsn)
	if err != nil {
		return dsn
	}
	if u.User != nil {
		if _, hasPw := u.User.Password(); hasPw {
			u.User = url.UserPassword(u.User.Username(), "****")
		}
	}
	return fmt.Sprintf("%s", u.String())
}
