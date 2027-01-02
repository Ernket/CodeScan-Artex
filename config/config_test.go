package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPostgresDSNPrecedence(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	os.WriteFile(cfgPath, []byte(`{"database":{"host":"10.1.2.3","port":6000,"user":"u","password":"p","dbname":"d","sslmode":"require"}}`), 0o644)
	t.Setenv("ARTEX_CONFIG", cfgPath)

	// no env DSN → built from config file fields
	t.Setenv("ARTEX_PG_DSN", "")
	got, _, err := PostgresDSN()
	want := "postgres://u:p@10.1.2.3:6000/d?sslmode=require"
	if err != nil || got != want {
		t.Fatalf("from file: got %q err %v want %q", got, err, want)
	}

	// env wins over config file
	t.Setenv("ARTEX_PG_DSN", "postgres://envwins/x")
	if got, _, err := PostgresDSN(); err != nil || got != "postgres://envwins/x" {
		t.Fatalf("env should win, got %q err %v", got, err)
	}

	// no env, no file → error (no built-in default)
	t.Setenv("ARTEX_PG_DSN", "")
	t.Setenv("ARTEX_CONFIG", filepath.Join(dir, "nope.json"))
	if got, _, err := PostgresDSN(); err == nil {
		t.Fatalf("missing config should error, got %q", got)
	}

	// full dsn in config file is used verbatim
	os.WriteFile(cfgPath, []byte(`{"database":{"dsn":"postgres://full/dsn"}}`), 0o644)
	t.Setenv("ARTEX_CONFIG", cfgPath)
	if got, _, err := PostgresDSN(); err != nil || got != "postgres://full/dsn" {
		t.Fatalf("file dsn verbatim, got %q err %v", got, err)
	}
}

func TestGitHubSettingsExtraHosts(t *testing.T) {
	t.Setenv("ARTEX_CONFIG", filepath.Join(t.TempDir(), "absent.json"))
	for _, k := range []string{"ARTEX_GITHUB_EXTRA_HOSTS", "ARTEX_GITHUB_ALLOW_PRIVATE_NETWORK"} {
		t.Setenv(k, "")
	}

	g := GitHubSettings()
	if !g.PrivateNetworkAllowed() {
		t.Error("默认应允许访问内网地址")
	}
	if len(g.ExtraHosts) != 0 {
		t.Errorf("默认不应有自定义 host: %#v", g.ExtraHosts)
	}

	t.Setenv("ARTEX_GITHUB_EXTRA_HOSTS", "gitlab.corp.local, 192.168.1.50")
	t.Setenv("ARTEX_GITHUB_ALLOW_PRIVATE_NETWORK", "0")
	g = GitHubSettings()
	if len(g.ExtraHosts) != 2 || g.ExtraHosts[0] != "gitlab.corp.local" || g.ExtraHosts[1] != "192.168.1.50" {
		t.Errorf("extra hosts 解析不对: %#v", g.ExtraHosts)
	}
	if g.PrivateNetworkAllowed() {
		t.Error("显式 0 应关闭内网访问")
	}
}

// TestGitHubSettingsDefaultsAndEnv 覆盖导入限额的解析与「自愈」规则。
//
// 关键约束：配置写错不能把功能或进程带崩，只能被纠正。
func TestGitHubSettingsDefaultsAndEnv(t *testing.T) {
	t.Setenv("ARTEX_CONFIG", filepath.Join(t.TempDir(), "absent.json"))
	for _, k := range []string{"ARTEX_GITHUB_IMPORT", "ARTEX_GITHUB_MAX_MB", "ARTEX_GITHUB_HARD_MAX_MB",
		"ARTEX_GITHUB_MAX_EXTRACT_MB", "ARTEX_GITHUB_TIMEOUT", "ARTEX_GITHUB_CONFIRM_TIMEOUT", "ARTEX_GITHUB_PROXY"} {
		t.Setenv(k, "")
	}

	g := GitHubSettings()
	if g.Disabled {
		t.Error("默认应开启")
	}
	if g.MaxZipBytes != defaultGitHubMaxZipMB<<20 || g.HardMaxZipBytes != defaultGitHubHardMaxZipMB<<20 {
		t.Errorf("默认限额不对: soft=%d hard=%d", g.MaxZipBytes, g.HardMaxZipBytes)
	}
	if g.MaxFiles != defaultGitHubMaxFiles || g.TimeoutSeconds != defaultGitHubTimeoutSeconds ||
		g.ConfirmTimeoutSeconds != defaultGitHubConfirmSeconds {
		t.Errorf("默认阈值不对: %+v", g)
	}
	if g.HardMaxZipBytes < g.MaxZipBytes || g.HardMaxExtractBytes < g.MaxExtractBytes {
		t.Errorf("硬上限必须不小于软上限: %+v", g)
	}

	t.Setenv("ARTEX_GITHUB_MAX_MB", "8")
	t.Setenv("ARTEX_GITHUB_MAX_EXTRACT_MB", "16")
	t.Setenv("ARTEX_GITHUB_TIMEOUT", "90")
	t.Setenv("ARTEX_GITHUB_CONFIRM_TIMEOUT", "30")
	g = GitHubSettings()
	if g.MaxZipBytes != 8<<20 || g.MaxExtractBytes != 16<<20 || g.TimeoutSeconds != 90 || g.ConfirmTimeoutSeconds != 30 {
		t.Errorf("环境变量未生效: %+v", g)
	}

	// 硬上限小于软上限 → 抬到软上限，而不是报错或让闸门形同虚设。
	t.Setenv("ARTEX_GITHUB_HARD_MAX_MB", "2")
	if g = GitHubSettings(); g.HardMaxZipBytes != 8<<20 {
		t.Errorf("硬上限应被抬到软上限，实得 %d", g.HardMaxZipBytes)
	}

	// 非法/零值视为未设置，回落到默认，不能变成「谁都导不进来」。
	t.Setenv("ARTEX_GITHUB_MAX_MB", "0")
	t.Setenv("ARTEX_GITHUB_MAX_MB", "abc")
	if g = GitHubSettings(); g.MaxZipBytes != defaultGitHubMaxZipMB<<20 {
		t.Errorf("非法值应回落默认，实得 %d", g.MaxZipBytes)
	}

	for _, v := range []string{"off", "0", "false", "OFF", "False"} {
		t.Setenv("ARTEX_GITHUB_IMPORT", v)
		if !GitHubSettings().Disabled {
			t.Errorf("%q 应判定为关闭", v)
		}
	}
	t.Setenv("ARTEX_GITHUB_IMPORT", "on")
	if GitHubSettings().Disabled {
		t.Error("on 不该判定为关闭")
	}
}

// TestLoadToleratesUTF8BOM pins a Windows-specific footgun: 记事本 / PowerShell 5.1 的
// `Set-Content -Encoding UTF8` 会写出 EF BB BF 前缀，而 encoding/json 遇到 BOM 直接报错。
// 原实现把错误丢掉，于是"配置文件在、字段也填了"，程序却报「未提供 database」。
// 打包冒烟测试正是踩到这个坑才发现的。
func TestLoadToleratesUTF8BOM(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	body := `{"database":{"host":"127.0.0.1","port":5433,"user":"artex","password":"p","dbname":"artex"}}`
	withBOM := append([]byte{0xEF, 0xBB, 0xBF}, []byte(body)...)
	if err := os.WriteFile(cfgPath, withBOM, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARTEX_CONFIG", cfgPath)
	t.Setenv("ARTEX_PG_DSN", "") // 确保走配置文件分支

	dsn, source, err := PostgresDSN()
	if err != nil {
		t.Fatalf("带 BOM 的 config.json 应该能读: %v", err)
	}
	if !strings.Contains(dsn, "5433") || !strings.Contains(dsn, "artex") {
		t.Fatalf("dsn=%q 未反映配置内容（source=%s）", dsn, source)
	}
}

// TestSemgrepSettingsDefaultsAndClamps pins the values the scanner runs with, because
// they are budgets, not preferences: the defaults are what every deployment gets, and
// the upper bounds are what keeps a typo from parking the global concurrency slot.
func TestSemgrepSettingsDefaultsAndClamps(t *testing.T) {
	t.Setenv("ARTEX_CONFIG", filepath.Join(t.TempDir(), "absent.json"))
	for _, k := range []string{"ARTEX_SEMGREP", "ARTEX_SEMGREP_BIN", "ARTEX_SEMGREP_RULES_DIR", "ARTEX_SEMGREP_TIMEOUT",
		"ARTEX_SEMGREP_MAX_LEADS", "ARTEX_SEMGREP_JOBS", "ARTEX_SEMGREP_CONCURRENCY"} {
		t.Setenv(k, "")
	}

	s := SemgrepSettings()
	if s.Disabled {
		t.Error("默认不是显式 disabled：未配置引擎只是未启用")
	}
	if s.Bin != "" {
		t.Errorf("默认不应自动发现引擎（Bin 必须为空 = 未启用），得到 %q", s.Bin)
	}
	if s.RulesDir != "" {
		t.Errorf("默认应使用内置规则包（RulesDir 为空），得到 %q", s.RulesDir)
	}
	if s.TimeoutSeconds != 600 || s.MaxLeads != 400 || s.Jobs != 4 || s.Concurrency != 2 {
		t.Errorf("默认值不对: %+v", s)
	}

	// 配置文件里的超限值也必须被钳制，不能只钳环境变量。
	p := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(p, []byte(`{"semgrep":{"timeout_seconds":600000,"max_leads":9999,"jobs":99,"concurrency":99}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARTEX_CONFIG", p)
	s = SemgrepSettings()
	if s.TimeoutSeconds != 3600 || s.MaxLeads != 2000 || s.Jobs != 32 || s.Concurrency != 16 {
		t.Errorf("钳制没生效（毫秒填成秒会占住并发槽近一周）: %+v", s)
	}
}

// TestSemgrepSettingsEnvPrecedence: env > config file, and a garbage env value must fall
// back to the file instead of zeroing it — a typo may not silently disable the feature.
func TestSemgrepSettingsEnvPrecedence(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.json")
	body := `{"semgrep":{"disabled":true,"bin":"/opt/semgrep","rules_dir":"/opt/rules","timeout_seconds":120,"max_leads":50,"jobs":2,"concurrency":1}}`
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARTEX_CONFIG", p)
	for _, k := range []string{"ARTEX_SEMGREP_TIMEOUT", "ARTEX_SEMGREP_MAX_LEADS",
		"ARTEX_SEMGREP_JOBS", "ARTEX_SEMGREP_CONCURRENCY", "ARTEX_SEMGREP_BIN", "ARTEX_SEMGREP_RULES_DIR"} {
		t.Setenv(k, "")
	}

	t.Setenv("ARTEX_SEMGREP", "on")
	s := SemgrepSettings()
	if s.Disabled {
		t.Error("ARTEX_SEMGREP=on 应覆盖文件里的 disabled:true")
	}
	if s.Bin != "/opt/semgrep" || s.RulesDir != "/opt/rules" || s.TimeoutSeconds != 120 || s.MaxLeads != 50 || s.Jobs != 2 || s.Concurrency != 1 {
		t.Errorf("文件值没生效: %+v", s)
	}

	t.Setenv("ARTEX_SEMGREP_TIMEOUT", "abc")
	t.Setenv("ARTEX_SEMGREP_MAX_LEADS", "-3")
	t.Setenv("ARTEX_SEMGREP_JOBS", "0")
	s = SemgrepSettings()
	if s.TimeoutSeconds != 120 || s.MaxLeads != 50 || s.Jobs != 2 {
		t.Errorf("垃圾环境变量不应清零配置值: %+v", s)
	}

	for _, v := range []string{"off", "OFF", "false", "0"} {
		t.Setenv("ARTEX_SEMGREP", v)
		if got := SemgrepSettings(); !got.Disabled || got.Bin != "" || got.RulesDir != "" {
			t.Errorf("ARTEX_SEMGREP=%q 应关闭扫描", v)
		}
	}
	t.Setenv("ARTEX_SEMGREP", "1")
	if got := SemgrepSettings(); got.Disabled || got.Bin != "/opt/semgrep" || got.RulesDir != "/opt/rules" {
		t.Errorf("ARTEX_SEMGREP=1 应重新允许扫描并保留文件里的 bin，得到 %+v", got)
	}
}

// TestSemgrepSettingsOptIn: an absent bin stays empty (disabled) instead of the old
// auto-detect behaviour; the only ways to enable scanning are an explicit bin or a
// configured path from the environment / config file / system settings.
func TestSemgrepSettingsOptIn(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(p, []byte(`{"semgrep":{"disabled":true,"bin":"/opt/semgrep","rules_dir":"/opt/rules"}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARTEX_CONFIG", p)
	t.Setenv("ARTEX_SEMGREP", "")
	t.Setenv("ARTEX_SEMGREP_BIN", "")
	t.Setenv("ARTEX_SEMGREP_RULES_DIR", "")
	if got := SemgrepSettings(); !got.Disabled || got.Bin != "" || got.RulesDir != "" {
		t.Fatalf("disabled:true 应关闭并清空 Bin/RulesDir，得到 %+v", got)
	}

	if err := os.WriteFile(p, []byte(`{"semgrep":{"bin":"  /usr/local/bin/semgrep  ","rules_dir":"  /srv/custom-rules  "}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := SemgrepSettings(); got.Disabled || got.Bin != "/usr/local/bin/semgrep" || got.RulesDir != "/srv/custom-rules" {
		t.Fatalf("配置文件显式 bin 应启用并去除空白，得到 %+v", got)
	}

	t.Setenv("ARTEX_SEMGREP_BIN", "/opt/other/semgrep")
	t.Setenv("ARTEX_SEMGREP_RULES_DIR", "/opt/other-rules")
	if got := SemgrepSettings(); got.Bin != "/opt/other/semgrep" || got.RulesDir != "/opt/other-rules" {
		t.Fatalf("环境变量应覆盖配置文件，得到 %+v", got)
	}
}

func TestNoirSettingsConfigEnvAndOff(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(p, []byte(`{"noir":{"bin":"C:\\Tools\\noir.exe","timeout_seconds":30}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARTEX_CONFIG", p)
	t.Setenv("ARTEX_NOIR", "")
	t.Setenv("ARTEX_NOIR_BIN", "")
	t.Setenv("ARTEX_NOIR_TIMEOUT", "")

	n := NoirSettings()
	if n.Bin != `C:\Tools\noir.exe` || n.TimeoutSeconds != 30 {
		t.Fatalf("NoirSettings() = %+v, want config file values", n)
	}

	t.Setenv("ARTEX_NOIR_BIN", "/opt/noir")
	t.Setenv("ARTEX_NOIR_TIMEOUT", "90")
	n = NoirSettings()
	if n.Bin != "/opt/noir" || n.TimeoutSeconds != 90 {
		t.Fatalf("NoirSettings() = %+v, want env overrides", n)
	}

	t.Setenv("ARTEX_NOIR", "off")
	if got := NoirSettings(); got.Bin != "" {
		t.Fatalf("ARTEX_NOIR=off 应关闭，得到 %+v", got)
	}
}

func TestNoirSettingsDefaultTimeout(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(p, []byte(`{"noir":{"bin":"/usr/local/bin/noir"}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARTEX_CONFIG", p)
	t.Setenv("ARTEX_NOIR", "")
	t.Setenv("ARTEX_NOIR_BIN", "")
	t.Setenv("ARTEX_NOIR_TIMEOUT", "")
	if got := NoirSettings().TimeoutSeconds; got != 120 {
		t.Fatalf("默认超时 = %d, want 120", got)
	}
}

// TestSemgrepSettingsStrictEnvParsing: ARTEX_SEMGREP accepts only known on/off
// spellings. A typo such as "disabled!" must not re-enable the feature (the old code
// treated every non-off value as on) and must keep the config-file default.
func TestSemgrepSettingsStrictEnvParsing(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "config.json")
	body := `{"semgrep":{"disabled":true,"bin":"/opt/semgrep","rules_dir":"/opt/rules"}}`
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARTEX_CONFIG", p)
	for _, k := range []string{"ARTEX_SEMGREP_BIN", "ARTEX_SEMGREP_RULES_DIR", "ARTEX_SEMGREP_TIMEOUT",
		"ARTEX_SEMGREP_MAX_LEADS", "ARTEX_SEMGREP_JOBS", "ARTEX_SEMGREP_CONCURRENCY"} {
		t.Setenv(k, "")
	}

	for _, v := range []string{"off", "OFF", "false", "False", "no", "0", "disabled", "Disabled"} {
		t.Setenv("ARTEX_SEMGREP", v)
		got := SemgrepSettings()
		if !got.Disabled || got.Bin != "" || got.RulesDir != "" {
			t.Errorf("ARTEX_SEMGREP=%q should disable and clear paths, got %+v", v, got)
		}
	}
	for _, v := range []string{"on", "ON", "true", "True", "yes", "1"} {
		t.Setenv("ARTEX_SEMGREP", v)
		got := SemgrepSettings()
		if got.Disabled || got.Bin != "/opt/semgrep" || got.RulesDir != "/opt/rules" {
			t.Errorf("ARTEX_SEMGREP=%q should re-enable config file paths, got %+v", v, got)
		}
	}
	// Unknown spellings keep the config-file default (disabled:true) instead of flipping it.
	for _, v := range []string{"disabled!", "enabled", "maybe", "2"} {
		t.Setenv("ARTEX_SEMGREP", v)
		got := SemgrepSettings()
		if !got.Disabled || got.Bin != "" || got.RulesDir != "" {
			t.Errorf("ARTEX_SEMGREP=%q should be ignored and keep disabled:true, got %+v", v, got)
		}
	}

	// With an enabled config file, an unknown value must not disable it either.
	if err := os.WriteFile(p, []byte(`{"semgrep":{"bin":"/opt/semgrep"}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARTEX_SEMGREP", "enable")
	if got := SemgrepSettings(); got.Disabled || got.Bin != "/opt/semgrep" {
		t.Errorf("unknown value should keep config-file default (enabled), got %+v", got)
	}
}
