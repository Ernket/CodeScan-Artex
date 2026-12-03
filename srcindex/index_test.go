package srcindex

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// writeFile is a small helper: create parent dirs then write body.
func writeFile(t *testing.T, root, rel, body string) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func readOut(t *testing.T, root, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
	if err != nil {
		t.Fatalf("read %s: %v", rel, err)
	}
	return string(b)
}

// TestIndexBuildsCandidateSurface covers the whole point of the package: entrypoints,
// authorization markers and sinks get located with file:line, and noise directories
// are skipped so the map stays usable.
func TestIndexBuildsCandidateSurface(t *testing.T) {
	src := t.TempDir()
	writeFile(t, src, "src/main/java/com/acme/UserController.java", `package com.acme;

@RestController
@RequestMapping("/api/user")
public class UserController {
    @GetMapping("/list")
    @PreAuthorize("hasRole('ADMIN')")
    public List<User> list() { return dao.list(); }

    @PostMapping(value = "/update", method = RequestMethod.POST)
    public void update(@RequestParam String id) throws Exception {
        String sql = "select * from users where id=" + id;
        stmt.executeQuery(sql);
    }
}
`)
	writeFile(t, src, "web/routes.js", `const router = require('express').Router();
router.get('/api/health', (req, res) => res.send('ok'));
router.post("/api/login", requireAuth, handler);
app.use('/admin', adminRouter);
`)
	writeFile(t, src, "svc/app.py", `from flask import Flask
app = Flask(__name__)

@app.route("/api/ping")
def ping():
    return "pong"

@app.get('/api/run')
@login_required
def run():
    return os.system(request.args["cmd"])
`)
	writeFile(t, src, "node_modules/pkg/index.js", `router.get('/should/not/appear', h)`+"\n")
	writeFile(t, src, "dist/bundle.js", `router.get('/also/not', h)`+"\n")
	writeFile(t, src, "README.md", "# docs are not indexed\n")
	writeFile(t, src, "assets/logo.png", "\x00\x01binary")

	out := t.TempDir()
	st, err := Index(src, out, Options{})
	if err != nil {
		t.Fatalf("Index: %v", err)
	}

	routes := readOut(t, out, "index/routes.txt")
	for _, want := range []string{
		"GET\t/list\tsrc/main/java/com/acme/UserController.java:6\tspring",
		"POST\t/update\tsrc/main/java/com/acme/UserController.java:10\tspring",
		"ANY\t/api/user\tsrc/main/java/com/acme/UserController.java:4\tspring",
		"GET\t/api/health\tweb/routes.js:2\tnode",
		"POST\t/api/login\tweb/routes.js:3\tnode",
		"ANY\t/admin\tweb/routes.js:4\tnode",
		"ANY\t/api/ping\tsvc/app.py:4\tpython",
		"GET\t/api/run\tsvc/app.py:8\tpython",
	} {
		if !strings.Contains(routes, want) {
			t.Errorf("routes.txt missing %q\n--- got ---\n%s", want, routes)
		}
	}
	if strings.Contains(routes, "should/not/appear") || strings.Contains(routes, "/also/not") {
		t.Errorf("excluded directories leaked into routes.txt:\n%s", routes)
	}

	auth := readOut(t, out, "index/auth.txt")
	for _, want := range []string{"java-annotation\t@PreAuthorize", "requireAuth", "login_required"} {
		if !strings.Contains(auth, want) {
			t.Errorf("auth.txt missing %q\n--- got ---\n%s", want, auth)
		}
	}

	sinks := readOut(t, out, "index/sinks.txt")
	for _, want := range []string{"sql\t", "executeQuery", "command\t", "os.system"} {
		if !strings.Contains(sinks, want) {
			t.Errorf("sinks.txt missing %q\n--- got ---\n%s", want, sinks)
		}
	}

	files := readOut(t, out, "index/files.txt")
	if strings.Contains(files, "node_modules") || strings.Contains(files, "dist/") {
		t.Errorf("files.txt should not list excluded dirs:\n%s", files)
	}
	if strings.Contains(files, "logo.png") || strings.Contains(files, "README.md") {
		t.Errorf("files.txt should not list non-source files:\n%s", files)
	}
	if !strings.Contains(files, "src/main/java/com/acme/UserController.java") {
		t.Errorf("files.txt missing indexed java file:\n%s", files)
	}

	mods := readOut(t, out, "index/modules.txt")
	if !strings.Contains(mods, "src\t1\t") || !strings.Contains(mods, "web\t1\t") {
		t.Errorf("modules.txt unexpected:\n%s", mods)
	}

	md := readOut(t, out, "INDEX.md")
	if !strings.Contains(md, "候选面清单") {
		t.Errorf("INDEX.md missing the candidate-surface disclaimer:\n%s", md)
	}
	if st.Routes < 8 {
		t.Errorf("Stats.Routes = %d, want >= 8", st.Routes)
	}
	if st.Auths == 0 || st.Sinks == 0 || st.Files == 0 {
		t.Errorf("stats look empty: %+v", st)
	}
}

// TestIndexCapsLists makes sure a runaway tree cannot blow up the output: the caps
// must apply and INDEX.md must say so instead of silently truncating.
func TestIndexCapsLists(t *testing.T) {
	src := t.TempDir()
	var b strings.Builder
	for i := 0; i < 50; i++ {
		b.WriteString("router.get('/api/x" + string(rune('a'+i%26)) + "', h);\n")
	}
	writeFile(t, src, "routes.js", b.String())

	out := t.TempDir()
	st, err := Index(src, out, Options{MaxEntriesPerList: 5})
	if err != nil {
		t.Fatalf("Index: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(readOut(t, out, "index/routes.txt")), "\n")
	if len(lines) > 5 {
		t.Fatalf("routes.txt has %d lines, cap was 5", len(lines))
	}
	if len(st.Truncated) == 0 {
		t.Fatal("expected a truncation note in Stats")
	}
	if md := readOut(t, out, "INDEX.md"); !strings.Contains(md, "截断") {
		t.Fatalf("INDEX.md must disclose truncation:\n%s", md)
	}
}

// TestIndexRejectsMissingRoot keeps the error contract obvious for the caller.
func TestIndexRejectsMissingRoot(t *testing.T) {
	if _, err := Index(filepath.Join(t.TempDir(), "nope"), t.TempDir(), Options{}); err == nil {
		t.Fatal("expected an error for a missing source root")
	}
}

// TestIndexDisclosesEveryTruncation covers the "silent data loss" class: every cap that
// can drop records must show up in Stats.Truncated AND in INDEX.md. The mechanism used to
// be broken for the file cap (note() only set `cut`, while truncatedNotes read `cutInfo`),
// so the index claimed to be complete while missing files.
func TestIndexDisclosesEveryTruncation(t *testing.T) {
	src := t.TempDir()
	for i := 0; i < 6; i++ {
		writeFile(t, src, "src/C"+string(rune('A'+i))+".java", "@GetMapping(\"/p"+string(rune('a'+i))+"\")\nclass C {}\n")
	}
	out := t.TempDir()
	st, err := Index(src, out, Options{MaxFiles: 2})
	if err != nil {
		t.Fatalf("Index: %v", err)
	}
	if st.Files != 2 {
		t.Fatalf("Files=%d, want 2 (cap enforced)", st.Files)
	}
	if len(st.Truncated) == 0 {
		t.Fatal("Stats.Truncated is empty: a capped run must disclose that files were dropped")
	}
	md := readOut(t, out, "INDEX.md")
	if !strings.Contains(md, "不完整") || !strings.Contains(md, "文件数达到上限") {
		t.Fatalf("INDEX.md must disclose the file cap, got:\n%s", md)
	}
}

// TestIndexRecordsOverlongLineLoss pins the second silent-loss path: bufio.Scanner stops
// at the first overlong line, so everything after it in that file is never examined. That
// must be counted and disclosed instead of looking like "indexed, no routes found".
func TestIndexRecordsOverlongLineLoss(t *testing.T) {
	src := t.TempDir()
	body := "var blob = \"" + strings.Repeat("A", 200<<10) + "\";\n" +
		"router.get('/api/after-big-line', h);\n"
	writeFile(t, src, "web/big.js", body)
	out := t.TempDir()
	// 64 KiB scanner budget: the first line blows it.
	st, err := Index(src, out, Options{MaxLineLen: 64 << 10})
	if err != nil {
		t.Fatalf("Index: %v", err)
	}
	if st.TooLong != 1 {
		t.Fatalf("TooLong=%d, want 1", st.TooLong)
	}
	md := readOut(t, out, "INDEX.md")
	if !strings.Contains(md, "超长单行") {
		t.Fatalf("INDEX.md must disclose the overlong-line stop, got:\n%s", md)
	}
	if routes := readOut(t, out, "index/routes.txt"); strings.Contains(routes, "after-big-line") {
		t.Fatalf("the line after an overlong line cannot have been scanned:\n%s", routes)
	}
}

// TestIndexExcludesWeakDirsOnlyAtRoot guards the coverage hole: a business package named
// `build`/`target` at depth is real source and must be indexed; only the repository-root
// build output is noise.
func TestIndexExcludesWeakDirsOnlyAtRoot(t *testing.T) {
	src := t.TempDir()
	writeFile(t, src, "build/gen.js", "router.get('/from-root-build', h);\n")
	writeFile(t, src, "services/order/build/Order.java", "@GetMapping(\"/from-nested-build\")\nclass Order {}\n")
	writeFile(t, src, "node_modules/pkg/i.js", "router.get('/from-node-modules', h);\n")
	out := t.TempDir()
	if _, err := Index(src, out, Options{}); err != nil {
		t.Fatalf("Index: %v", err)
	}
	routes := readOut(t, out, "index/routes.txt")
	if strings.Contains(routes, "from-root-build") {
		t.Errorf("root build/ must be excluded:\n%s", routes)
	}
	if !strings.Contains(routes, "from-nested-build") {
		t.Errorf("nested build/ is real source and must be indexed:\n%s", routes)
	}
	if strings.Contains(routes, "from-node-modules") {
		t.Errorf("node_modules must be excluded at any depth:\n%s", routes)
	}
	md := readOut(t, out, "INDEX.md")
	if !strings.Contains(md, "被整体跳过的目录") {
		t.Errorf("INDEX.md must list excluded directories so the holes are visible:\n%s", md)
	}
}

// TestRulesClassifyAndIgnoreNoise pins three ways the candidate lists used to lie:
// command execution classified as "expression", a content-type taking the path slot, and
// an import/comment counted as an authorization point.
func TestRulesClassifyAndIgnoreNoise(t *testing.T) {
	src := t.TempDir()
	writeFile(t, src, "src/Run.java", `package com.acme;
import com.acme.util.PermissionUtil;
// TODO checkPermission()
@RestController
public class Run {
    @GetMapping(produces = "application/json", value = "/real")
    @PreAuthorize("hasRole('ADMIN')")
    public void real() throws Exception {
        Runtime.getRuntime().exec(cmd);
    }
}
`)
	out := t.TempDir()
	if _, err := Index(src, out, Options{}); err != nil {
		t.Fatalf("Index: %v", err)
	}
	routes := readOut(t, out, "index/routes.txt")
	if !strings.Contains(routes, "GET\t/real\t") {
		t.Errorf("path must come from value=, not from produces=:\n%s", routes)
	}
	if strings.Contains(routes, "application/json") {
		t.Errorf("content type leaked into the route path:\n%s", routes)
	}
	sinks := readOut(t, out, "index/sinks.txt")
	if !strings.Contains(sinks, "command\t") {
		t.Errorf("Runtime.getRuntime().exec must be classified as command:\n%s", sinks)
	}
	auth := readOut(t, out, "index/auth.txt")
	if strings.Contains(auth, "import ") || strings.Contains(auth, "TODO") {
		t.Errorf("imports/comments must not count as authorization points:\n%s", auth)
	}
	if !strings.Contains(auth, "@PreAuthorize") {
		t.Errorf("the real annotation must still be recorded:\n%s", auth)
	}
}
