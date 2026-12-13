package srcindex

import (
	"os"
	"path/filepath"
	"strconv"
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
		// The class-level @RequestMapping("/api/user") is a PREFIX, not an interface:
		// method paths must inherit it and no `ANY /api/user` row may exist.
		"GET\t/api/user/list\tsrc/main/java/com/acme/UserController.java:6\tspring",
		"POST\t/api/user/update\tsrc/main/java/com/acme/UserController.java:10\tspring",
		"GET\t/api/health\tweb/routes.js:2\tnode",
		"POST\t/api/login\tweb/routes.js:3\tnode",
		"MOUNT\t/admin\tweb/routes.js:4\tnode",
		"ANY\t/api/ping\tsvc/app.py:4\tpython",
		"GET\t/api/run\tsvc/app.py:8\tpython",
	} {
		if !strings.Contains(routes, want) {
			t.Errorf("routes.txt missing %q\n--- got ---\n%s", want, routes)
		}
	}
	if strings.Contains(routes, "ANY\t/api/user\t") {
		t.Errorf("class-level @RequestMapping leaked as a route row:\n%s", routes)
	}
	if strings.Contains(routes, "should/not/appear") || strings.Contains(routes, "/also/not") {
		t.Errorf("excluded directories leaked into routes.txt:\n%s", routes)
	}
	// 7 rows, but `app.use('/admin', ...)` is a MOUNT: the reconciliation denominator must
	// be the 6 real interfaces, not the row count.
	if st.RoutesExpected != 6 {
		t.Errorf("RoutesExpected = %d, want 6 (rows=%d)\n%s", st.RoutesExpected, st.Routes, routes)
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
	if st.Routes < 7 {
		t.Errorf("Stats.Routes = %d, want >= 7", st.Routes)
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

// TestIndexExcludesBuildOutputAtAnyDepth covers the failure mode the whole package exists to
// prevent, one layer down: a JS repo that ships its build output (.next) or a Go module that
// vendors its dependencies gets hundreds of thousands of minified/third-party lines scanned.
// The line budget then runs out and the index is TRUNCATED — so the denominator is short, the
// reconciliation looks healthy, and no one can tell which interfaces were never mapped.
func TestIndexExcludesBuildOutputAtAnyDepth(t *testing.T) {
	src := t.TempDir()
	writeFile(t, src, "web/.next/server/pages/api/x.js", "router.get('/from-next-build', h);\n")
	writeFile(t, src, "module/vendor/lib/x.go", `r.HandleFunc("/from-vendor", h)`+"\n")
	writeFile(t, src, "svc/handler.go", `r.HandleFunc("/from-real-source", h)`+"\n")
	out := t.TempDir()
	st, err := Index(src, out, Options{})
	if err != nil {
		t.Fatalf("Index: %v", err)
	}
	routes := readOut(t, out, "index/routes.txt")
	if !strings.Contains(routes, "from-real-source") {
		t.Errorf("real source must be indexed:\n%s", routes)
	}
	for _, bad := range []string{"from-next-build", "from-vendor"} {
		if strings.Contains(routes, bad) {
			t.Errorf("%s must not be indexed:\n%s", bad, routes)
		}
	}
	if st.Files != 1 {
		t.Errorf("Files = %d, want 1 (build output and vendor are not source)", st.Files)
	}
	md := readOut(t, out, "INDEX.md")
	for _, want := range []string{"web/.next/", "module/vendor/"} {
		if !strings.Contains(md, want) {
			t.Errorf("INDEX.md must disclose the skipped directory %q:\n%s", want, md)
		}
	}
}

// TestFingerprintDetectsReplacedSource pins the reuse contract: EnsureSourceIndex reuses an
// existing index, which is only correct while the source tree is the same one. Without a
// fingerprint a re-uploaded source keeps serving the previous routes.txt (and the previous
// routes_expected), so the map disagrees with the code while still looking authoritative.
func TestFingerprintDetectsReplacedSource(t *testing.T) {
	src := t.TempDir()
	writeFile(t, src, "a.js", "router.get('/a', h);\n")
	out := t.TempDir()
	st, err := Index(src, out, Options{})
	if err != nil {
		t.Fatalf("Index: %v", err)
	}
	if st.SourceFingerprint == "" {
		t.Fatal("Stats.SourceFingerprint is empty: the index cannot be validated for reuse")
	}
	if md := readOut(t, out, "INDEX.md"); !strings.Contains(md, fingerprintPrefix+st.SourceFingerprint) {
		t.Fatalf("INDEX.md must carry the fingerprint:\n%s", md)
	}
	read, ok := ReadFingerprint(filepath.Join(out, IndexFile))
	if !ok || read != st.SourceFingerprint {
		t.Fatalf("ReadFingerprint = (%q, %v), want (%q, true)", read, ok, st.SourceFingerprint)
	}
	// The same tree must reproduce the same value, or every launch would rebuild.
	if cur, err := Fingerprint(src); err != nil || cur != st.SourceFingerprint {
		t.Fatalf("Fingerprint of an unchanged tree = (%q, %v), want %q", cur, err, st.SourceFingerprint)
	}
	// A replaced tree must not.
	writeFile(t, src, "b.js", "router.get('/b', h);\n")
	if cur, _ := Fingerprint(src); cur == st.SourceFingerprint {
		t.Fatal("a new source file must change the fingerprint")
	}
}

// TestIndexMDTableNotInterrupted guards the shape of the 清单文件 table.
//
// A blank line or a blockquote between two `|` rows ends the Markdown table: everything
// after it renders as loose text, so the agent reads auth.txt / sinks.txt as a paragraph
// instead of a table row. The explanatory notes therefore have to live AFTER the table.
func TestIndexMDTableNotInterrupted(t *testing.T) {
	md := renderIndexMD(&Stats{})
	lines := strings.Split(md, "\n")
	start := -1
	for i, l := range lines {
		if strings.HasPrefix(l, "| `index/routes.txt`") {
			start = i
			break
		}
	}
	if start < 0 {
		t.Fatalf("清单文件表格缺少 routes.txt 行:\n%s", md)
	}
	for k := 1; k <= 4; k++ {
		if start+k >= len(lines) {
			t.Fatalf("清单文件表格在 routes.txt 之后提前结束")
		}
		if !strings.HasPrefix(lines[start+k], "| `index/") {
			t.Fatalf("清单文件表格被第 %d 行打断（应为表格行）：%q", start+k, lines[start+k])
		}
	}
}

// TestIndexMarksCompleteRouteDenominator pins the happy half of the completeness contract:
// an untruncated pass must SAY the denominator is complete, otherwise a reader cannot tell
// "nothing was cut" from "nobody wrote the marker" (the latter is a legacy index).
func TestIndexMarksCompleteRouteDenominator(t *testing.T) {
	src := t.TempDir()
	writeFile(t, src, "routes.js", "router.get('/a', h);\nrouter.post('/b', h);\n")
	out := t.TempDir()
	st, err := Index(src, out, Options{})
	if err != nil {
		t.Fatalf("Index: %v", err)
	}
	if !st.RoutesComplete {
		t.Fatalf("RoutesComplete=false on an untruncated pass (truncated=%v)", st.Truncated)
	}
	complete, ok := ReadRoutesComplete(filepath.Join(out, IndexFile))
	if !ok || !complete {
		t.Fatalf("ReadRoutesComplete = (%v, %v), want (true, true)", complete, ok)
	}
	// Excluded dependency dirs are not a reason to downgrade the denominator.
	writeFile(t, src, "node_modules/x/i.js", "router.get('/dep', h);\n")
	if _, err := Index(src, out, Options{}); err != nil {
		t.Fatalf("Index with excluded dir: %v", err)
	}
	if complete, ok := ReadRoutesComplete(filepath.Join(out, IndexFile)); !ok || !complete {
		t.Fatalf("an excluded dependency dir must not mark the denominator incomplete, got (%v, %v)", complete, ok)
	}
}

// TestIndexTruncatedRouteDenominatorIsLowerBound is the failure this flag exists for: the
// route list cap (like every other budget) silently shrinks the reconciliation denominator,
// so a reader that only gets routes_expected can reach 100% while whole controllers were
// never indexed. The cap must flip the marker AND INDEX.md must say "下界".
func TestIndexTruncatedRouteDenominatorIsLowerBound(t *testing.T) {
	src := t.TempDir()
	var b strings.Builder
	for i := 0; i < 20; i++ {
		b.WriteString("router.get('/api/x" + strconv.Itoa(i) + "', h);\n")
	}
	writeFile(t, src, "routes.js", b.String())
	out := t.TempDir()
	st, err := Index(src, out, Options{MaxEntriesPerList: 3})
	if err != nil {
		t.Fatalf("Index: %v", err)
	}
	if st.RoutesComplete {
		t.Fatalf("RoutesComplete=true although the route list was capped (routes=%d, truncated=%v)", st.Routes, st.Truncated)
	}
	complete, ok := ReadRoutesComplete(filepath.Join(out, IndexFile))
	if !ok || complete {
		t.Fatalf("ReadRoutesComplete = (%v, %v), want (false, true)", complete, ok)
	}
	md := readOut(t, out, "INDEX.md")
	if !strings.Contains(md, completenessPrefix+"下界") {
		t.Fatalf("INDEX.md must state that the denominator is a lower bound:\n%s", md)
	}
}

func TestMergeExternalDedupesByVerbAndPath(t *testing.T) {
	w := newCollector(10)
	w.routes = []string{"GET\t/users\tapp.py:1\tpython"}
	n := mergeExternal(w, []string{
		"GET\t/users\tnoir.py:9\tnoir",       // same interface, different source: dropped
		"POST\t/users\tnoir.py:10\tnoir",     // new
		"GET\t/users/{id}\tnoir.py:11\tnoir", // new (parameter spelling already normalized)
		"not-a-row",
	})
	if n != 2 {
		t.Fatalf("mergeExternal added %d, want 2", n)
	}
	if len(w.routes) != 3 {
		t.Fatalf("routes = %v, want 3 rows", w.routes)
	}
	if !w.routesComplete() {
		t.Fatal("a merge that fits the cap must not clear completeness")
	}
}

func TestMergeExternalCapClearsCompleteness(t *testing.T) {
	w := newCollector(1)
	w.routes = []string{"GET\t/a\tx:1\tgo"}
	if n := mergeExternal(w, []string{"GET\t/b\ty:2\tnoir"}); n != 0 {
		t.Fatalf("mergeExternal added %d rows past the cap, want 0", n)
	}
	if w.routesComplete() {
		t.Fatal("dropping an external row must be disclosed as an incomplete denominator")
	}
}

func TestIndexRecordsExternalSourceInIndexMD(t *testing.T) {
	src := t.TempDir()
	if err := os.WriteFile(filepath.Join(src, "routes.php"), []byte("<?php\nRoute::get('/base', 'C@base');\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	out := t.TempDir()
	opt := Defaults()
	opt.ExternalRoutes = []string{
		"GET\t/base\troutes.php:2\tnoir", // duplicate of the built-in row
		"POST\t/extra\tnoir.php:7\tnoir", // new
	}
	opt.ExternalNote = "Noir 识别 2 条"
	opt.ExternalFingerprint = "/usr/bin/noir|123|1700000000"
	st, err := Index(src, out, opt)
	if err != nil {
		t.Fatal(err)
	}
	if st.ExternalRoutes != 1 {
		t.Fatalf("ExternalRoutes = %d, want 1", st.ExternalRoutes)
	}
	md, err := os.ReadFile(filepath.Join(out, IndexFile))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Noir 识别 2 条", "去重后新增 1 行", externalPrefix} {
		if !strings.Contains(string(md), want) {
			t.Fatalf("INDEX.md missing %q:\n%s", want, md)
		}
	}
	got, ok := ReadExternalFingerprint(filepath.Join(out, IndexFile))
	if !ok || got != opt.ExternalFingerprint {
		t.Fatalf("ReadExternalFingerprint = %q/%v, want %q/true", got, ok, opt.ExternalFingerprint)
	}
	routes, err := os.ReadFile(filepath.Join(out, DirName, "routes.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(routes), "POST\t/extra") {
		t.Fatalf("routes.txt missing external row:\n%s", routes)
	}
}

// TestFingerprintDetectsRename: aggregate counts cannot see a rename. `a.js -> b.js` keeps
// the file count, the byte total and the newest mtime identical, so the old fingerprint
// matched, the index was reused, and routes.txt went on pointing at `a.js:42` — a line in a
// file that no longer exists. The paths are folded into the hash to close that.
func TestFingerprintDetectsRename(t *testing.T) {
	src := t.TempDir()
	body := "router.get('/a', h);\n"
	writeFile(t, src, "a.js", body)
	before, err := Fingerprint(src)
	if err != nil {
		t.Fatalf("Fingerprint: %v", err)
	}
	if err := os.Rename(filepath.Join(src, "a.js"), filepath.Join(src, "b.js")); err != nil {
		t.Fatal(err)
	}
	after, err := Fingerprint(src)
	if err != nil {
		t.Fatalf("Fingerprint after rename: %v", err)
	}
	if before == after {
		t.Fatalf("renaming a.js to b.js must change the fingerprint (both %q): the index "+
			"would be reused and every routes.txt coordinate would point at the old path", before)
	}
	// Content changes at the same size must be caught as well.
	writeFile(t, src, "b.js", "router.get('/b', h);\n")
	changed, err := Fingerprint(src)
	if err != nil {
		t.Fatalf("Fingerprint after edit: %v", err)
	}
	if changed == after {
		t.Fatalf("editing a file must change the fingerprint (both %q)", after)
	}
}
