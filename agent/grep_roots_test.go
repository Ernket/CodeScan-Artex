package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

func grepToolFrom(t *testing.T, tools []actool.CoreTool) actool.CoreTool {
	t.Helper()
	for _, tool := range tools {
		if tool.Name() == "Grep" {
			return tool
		}
	}
	t.Fatalf("Grep missing from %v", toolNames(tools))
	return nil
}

func callGrepTool(t *testing.T, tool actool.CoreTool, wd string, in map[string]any) actool.Result {
	t.Helper()
	raw, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	res, err := tool.Call(context.Background(), raw, &actool.ToolContext{WorkingDir: wd})
	if err != nil {
		t.Fatalf("Grep call failed: %v", err)
	}
	return res
}

// The production tool constructors must hand Grep the run's allowed roots;
// otherwise a worker could search sibling tasks or the host filesystem.
func TestAuditAgentGrepIsBoundToTaskRoot(t *testing.T) {
	// Force the pure-Go path: this test must never spawn real rg or npm.
	t.Setenv("NORMA_DISABLE_RIPGREP", "1")
	root := t.TempDir()
	taskDir := filepath.Join(root, "tasks", "7")
	sourceDir := filepath.Join(taskDir, "source")
	runDir := filepath.Join(taskDir, "i3")
	sibling := filepath.Join(root, "tasks", "8", "source")
	for path, content := range map[string]string{
		filepath.Join(sourceDir, "a.go"):       "needleAllowed\n",
		filepath.Join(runDir, "local.txt"):     "needleLocal\n",
		filepath.Join(sibling, "b.go"):         "needleSibling\n",
		filepath.Join(root, "host-secret.txt"): "needleHost\n",
	} {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	for name, tools := range map[string][]actool.CoreTool{
		"CodeAuditTools":    CodeAuditTools(taskDir),
		"readOnlyFileTools": readOnlyFileTools(taskDir),
		"retesterChat":      chatBaseTools(db.FindingRetestAgentKey, taskDir),
		"workerChat":        chatBaseTools("worker", taskDir),
	} {
		grep := grepToolFrom(t, tools)
		ok := callGrepTool(t, grep, runDir, map[string]any{"pattern": "needleAllowed", "path": "../source"})
		if ok.IsError || !strings.Contains(ok.Flatten(), "a.go") {
			t.Fatalf("%s: legitimate ../source search failed: err=%v out=%q", name, ok.IsError, ok.Flatten())
		}
		for _, in := range []map[string]any{
			{"pattern": "needleSibling", "path": "../../8/source"},
			{"pattern": "needleHost", "path": root},
		} {
			res := callGrepTool(t, grep, runDir, in)
			if !res.IsError || !strings.Contains(res.Flatten(), "outside the allowed search roots") {
				t.Fatalf("%s: out-of-task search should be rejected: err=%v out=%q", name, res.IsError, res.Flatten())
			}
		}
	}
}
