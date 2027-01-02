package server

import (
	"database/sql"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// TestDecideBuiltinPromptUpgrade pins the hash-safe upgrade policy offline:
// old system defaults are upgraded, user edits and hash mismatches are kept,
// and an already-current prompt is a no-op (so fresh DBs never get a duplicate
// version).
func TestDecideBuiltinPromptUpgrade(t *testing.T) {
	const tmpl = "new default"
	old := "old default"
	cases := []struct {
		name       string
		hasCurrent bool
		text       string
		updatedBy  string
		knownHash  string
		want       builtinPromptAction
	}{
		{"no current prompt", false, "", "", "", builtinPromptInsert},
		{"already latest", true, tmpl, "system", "", builtinPromptNoop},
		{"old system default without hash", true, old, "system", "", builtinPromptUpgrade},
		{"old system default with matching hash", true, old, "system", hashPrompt(old), builtinPromptUpgrade},
		{"user edited", true, "custom", "ui", "", builtinPromptKeep},
		{"user edited with empty updated_by", true, "custom", "", hashPrompt(old), builtinPromptKeep},
		{"system owner but hash mismatch", true, old, "system", hashPrompt("someone else"), builtinPromptKeep},
	}
	for _, c := range cases {
		if got := decideBuiltinPromptUpgrade(c.hasCurrent, c.text, c.updatedBy, c.knownHash, tmpl); got != c.want {
			t.Errorf("%s: got %v want %v", c.name, got, c.want)
		}
	}
}

// TestBuiltinPromptMigrationFlagsBumped pins the v2 migration flags so prompt
// changes shipped in this round actually reach databases that already ran v1
// (hash-safe upgrade still preserves user edits).
func TestBuiltinPromptMigrationFlagsBumped(t *testing.T) {
	if settingSemgrepLeadsPromptMigrated != "prompts_semgrep_leads_v2" {
		t.Fatalf("planner/worker prompt migration flag = %q, want prompts_semgrep_leads_v2", settingSemgrepLeadsPromptMigrated)
	}
	if settingRetesterLeadsSourceMigrated != "retester.leads_source_v2" {
		t.Fatalf("retester leads migration flag = %q, want retester.leads_source_v2", settingRetesterLeadsSourceMigrated)
	}
}

type promptSnapshot struct {
	agentID       int64
	currentPrompt sql.NullInt64
	maxVersion    int
}

func snapshotAgentPrompt(t *testing.T, pg *db.DB, key string) promptSnapshot {
	t.Helper()
	var snap promptSnapshot
	if err := pg.QueryRow(`SELECT id, current_prompt_id FROM agents WHERE key=$1`, key).Scan(&snap.agentID, &snap.currentPrompt); err != nil {
		t.Skipf("agent %s not available in test DB (%v)", key, err)
	}
	if err := pg.QueryRow(`SELECT COALESCE(max(version),0) FROM agent_prompts WHERE agent_id=$1`, snap.agentID).Scan(&snap.maxVersion); err != nil {
		t.Fatal(err)
	}
	return snap
}

func snapshotSetting(t *testing.T, pg *db.DB, key string) (string, bool) {
	t.Helper()
	v, ok, err := pg.GetSetting(key)
	if err != nil {
		t.Fatal(err)
	}
	return v, ok
}

func restoreSetting(t *testing.T, pg *db.DB, key, value string, existed bool) {
	t.Helper()
	if existed {
		if err := pg.SetSetting(key, value); err != nil {
			t.Errorf("restore setting %s: %v", key, err)
		}
		return
	}
	if _, err := pg.Exec(`DELETE FROM settings WHERE key=$1`, key); err != nil {
		t.Errorf("delete setting %s: %v", key, err)
	}
}

func promptVersionCount(t *testing.T, pg *db.DB, agentID int64) int {
	t.Helper()
	var n int
	if err := pg.QueryRow(`SELECT count(*) FROM agent_prompts WHERE agent_id=$1`, agentID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// TestReseedPromptsSemgrepLeadsMigration exercises the one-time planner/worker
// prompt migration against PostgreSQL. It skips when no test DB is configured
// (the baseline environment for this repo).
func TestReseedPromptsSemgrepLeadsMigration(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("test postgres not configured (%v)", err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer pg.Close()

	s := &Server{m: &Manager{pg: pg}}
	seeds := agent.BuiltinPromptSeeds()
	keys := []string{"planner", "worker"}
	snaps := make(map[string]promptSnapshot, len(keys))
	for _, key := range keys {
		snaps[key] = snapshotAgentPrompt(t, pg, key)
	}
	settingKeys := []string{settingSemgrepLeadsPromptMigrated, "planner_prompt_hash", "worker_prompt_hash"}
	origSettings := make(map[string]struct {
		value string
		ok    bool
	}, len(settingKeys))
	for _, k := range settingKeys {
		v, ok := snapshotSetting(t, pg, k)
		origSettings[k] = struct {
			value string
			ok    bool
		}{v, ok}
	}
	t.Cleanup(func() {
		for _, key := range keys {
			snap := snaps[key]
			_, _ = pg.Exec(`UPDATE agents SET current_prompt_id=$1 WHERE id=$2`, snap.currentPrompt, snap.agentID)
			_, _ = pg.Exec(`DELETE FROM agent_prompts WHERE agent_id=$1 AND version>$2`, snap.agentID, snap.maxVersion)
		}
		for _, k := range settingKeys {
			orig := origSettings[k]
			restoreSetting(t, pg, k, orig.value, orig.ok)
		}
	})

	clearMigrationState := func() {
		if _, err := pg.Exec(`DELETE FROM settings WHERE key IN ($1,$2,$3)`,
			settingSemgrepLeadsPromptMigrated, "planner_prompt_hash", "worker_prompt_hash"); err != nil {
			t.Fatal(err)
		}
	}
	setPrompt := func(key, text, by string) {
		if _, err := pg.SavePrompt(snaps[key].agentID, text, "test prompt migration", by); err != nil {
			t.Fatal(err)
		}
	}
	assertCurrent := func(key, want string) {
		t.Helper()
		cur, err := pg.CurrentPrompt(snaps[key].agentID)
		if err != nil {
			t.Fatal(err)
		}
		if cur != want {
			t.Fatalf("%s prompt = %q, want %q", key, cur, want)
		}
	}

	// 1) Fresh DB (prompt already equals the latest default): no duplicate version.
	clearMigrationState()
	for _, key := range keys {
		setPrompt(key, seeds[key], "system")
	}
	before := map[string]int{}
	for _, key := range keys {
		before[key] = promptVersionCount(t, pg, snaps[key].agentID)
	}
	s.reseedPromptsSemgrepLeads()
	for _, key := range keys {
		assertCurrent(key, seeds[key])
		if got := promptVersionCount(t, pg, snaps[key].agentID); got != before[key] {
			t.Fatalf("%s fresh default inserted duplicate version: %d -> %d", key, before[key], got)
		}
	}
	if v, _, _ := pg.GetSetting(settingSemgrepLeadsPromptMigrated); v != "true" {
		t.Fatal("migration flag was not set after a successful run")
	}

	// 2) Old system-owned default prompts are upgraded to the latest defaults.
	clearMigrationState()
	for _, key := range keys {
		setPrompt(key, "旧版系统默认提示词（无 leads / 拷打 / 不可信数据声明）", "system")
	}
	s.reseedPromptsSemgrepLeads()
	for _, key := range keys {
		assertCurrent(key, seeds[key])
	}

	// 3) User-edited prompts stay untouched; a system prompt in the same run is
	//    still upgraded.
	clearMigrationState()
	setPrompt("planner", "用户自定义 planner 提示词", "ui")
	setPrompt("worker", "旧版系统默认提示词", "system")
	s.reseedPromptsSemgrepLeads()
	assertCurrent("planner", "用户自定义 planner 提示词")
	assertCurrent("worker", seeds["worker"])

	// 4) System owner with a recorded hash that no longer matches the current
	//    text means it was edited outside the UI: preserve it.
	clearMigrationState()
	setPrompt("planner", "被外部改过的系统提示词", "system")
	if err := pg.SetSetting("planner_prompt_hash", hashPrompt("上一版系统提示词")); err != nil {
		t.Fatal(err)
	}
	s.reseedPromptsSemgrepLeads()
	assertCurrent("planner", "被外部改过的系统提示词")

	// 5) Flag already set: the migration is a no-op on subsequent starts.
	if _, err := pg.Exec(`DELETE FROM settings WHERE key=$1`, settingSemgrepLeadsPromptMigrated); err != nil {
		t.Fatal(err)
	}
	if err := pg.SetSetting(settingSemgrepLeadsPromptMigrated, "true"); err != nil {
		t.Fatal(err)
	}
	setPrompt("planner", "旧版系统默认提示词（flag 已置位）", "system")
	s.reseedPromptsSemgrepLeads()
	assertCurrent("planner", "旧版系统默认提示词（flag 已置位）")
}
