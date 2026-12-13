package srcindex

import (
	"strings"
	"testing"
)

// runLines pushes a file's lines through scanLine the way indexFile does, and returns
// the routes.txt records.
//
// Testing at the line level (rather than through Index) is deliberate: these cases are
// about a state machine carrying context across lines, and a whole-tree fixture would
// hide which line produced which row.
func runLines(lang string, lines []string) []string {
	return runFile(lang, "f."+lang, lines)
}

// runFile is runLines with an explicit relative path. Django and Rails scanners are
// gated by file name (urls.py / routes.rb), so those tests must not use the generic name.
func runFile(lang, rel string, lines []string) []string {
	w := newCollector(1 << 10)
	fs := &fileState{}
	for i, l := range lines {
		scanLine(lang, rel, i+1, l, w, fs)
	}
	finishFile(w, fs)
	return w.routes
}

func wantRoutes(t *testing.T, got []string, want ...string) {
	t.Helper()
	joined := strings.Join(got, "\n")
	for _, w := range want {
		if !strings.Contains(joined, w) {
			t.Fatalf("routes missing %q\n--- got ---\n%s", w, joined)
		}
	}
}

func wantNoRoute(t *testing.T, got []string, bad string) {
	t.Helper()
	if strings.Contains(strings.Join(got, "\n"), bad) {
		t.Fatalf("routes must not contain %q\n--- got ---\n%s", bad, strings.Join(got, "\n"))
	}
}

// runSinks pushes a file's lines through scanLine and returns the sinks.txt records, keyed by
// line number so a test can assert the CATEGORY a line was classified into.
func runSinks(lang string, lines []string) map[string]string {
	w := newCollector(1 << 10)
	fs := &fileState{}
	for i, l := range lines {
		scanLine(lang, "f."+lang, i+1, l, w, fs)
	}
	out := make(map[string]string, len(w.sinks))
	for _, rec := range w.sinks {
		if f := strings.Split(rec, "\t"); len(f) >= 2 {
			out[f[1]] = f[0]
		}
	}
	return out
}

// TestJavaMultiVerbMappingEmitsEveryVerb pins a silent false negative that no other check
// could catch: `method = {RequestMethod.GET, RequestMethod.POST}` names TWO interfaces, and
// reading only the first verb put the other one out of routes.txt entirely. The denominator
// then matched, the map looked complete, and the POST interface was never audited.
func TestJavaMultiVerbMappingEmitsEveryVerb(t *testing.T) {
	got := runLines("java", []string{
		`@RequestMapping("/api")`,
		"public class U {",
		`  @RequestMapping(value = "/x", method = {RequestMethod.GET, RequestMethod.POST})`,
		"  public void x() {}",
		"}",
	})
	wantRoutes(t, got,
		"GET\t/api/x\tf.java:3\tspring",
		"POST\t/api/x\tf.java:3\tspring",
	)
	if n := ExpectedRoutes(got); n != 2 {
		t.Fatalf("ExpectedRoutes = %d, want 2 (one per verb)\n%s", n, strings.Join(got, "\n"))
	}

	// A repeated verb is still one interface: the rows must not double the denominator.
	dup := runLines("java", []string{
		`@RequestMapping("/api")`,
		"public class U {",
		`  @RequestMapping(value = "/y", method = {RequestMethod.GET, RequestMethod.GET})`,
		"  public void y() {}",
		"}",
	})
	if n := ExpectedRoutes(dup); n != 1 {
		t.Fatalf("duplicate verbs must collapse to 1 interface, got %d\n%s", n, strings.Join(dup, "\n"))
	}
}

// TestPHPSinksAreNotMissed covers the language the platform audits most: PHP was absent from
// the `command` rule (only the Java/Node/Python spellings were listed), so `shell_exec`,
// `system(`, `popen(` produced no row at all and the most important sink class in PHP was
// silently missing from sinks.txt. Dynamic `include $x` was missed for the same reason: the
// rule required parentheses, which PHP's include/require syntax does not use.
func TestPHPSinksAreNotMissed(t *testing.T) {
	kinds := runSinks("php", []string{
		`<?php`,                             // 1
		`$out = shell_exec($cmd);`,          // 2
		`exec($cmd);`,                       // 3
		`system($cmd);`,                     // 4
		`$h = popen($cmd, 'r');`,            // 5
		`passthru($cmd);`,                   // 6
		`$p = proc_open($cmd, $spec, $pp);`, // 7
		`include $file;`,                    // 8
		`require_once $tpl;`,                // 9
		`$data = file_get_contents($url);`,  // 10
		`$r = curl_exec($ch);`,              // 11
	})
	want := map[string]string{
		"f.php:2": "command", "f.php:3": "command", "f.php:4": "command",
		"f.php:5": "command", "f.php:6": "command", "f.php:7": "command",
		"f.php:8": "include", "f.php:9": "include",
		"f.php:10": "file", "f.php:11": "ssrf",
	}
	for loc, kind := range want {
		if got := kinds[loc]; got != kind {
			t.Errorf("%s classified as %q, want %q (all: %v)", loc, got, kind, kinds)
		}
	}
}

// TestRegexExecIsNotCommandExecution keeps the PHP fix from over-reaching: `re.exec(str)` is a
// RegExp call and appears on a large share of JS lines. A bare `exec\(` pattern would turn all
// of them into command-execution sinks and drown the real ones.
func TestRegexExecIsNotCommandExecution(t *testing.T) {
	for _, line := range []string{
		`const m = re.exec(str);`,
		`while ((m = pattern.exec(text)) !== null) {}`,
		`const ok = matcher.system(x);`,
	} {
		if kinds := runSinks("js", []string{line}); len(kinds) != 0 {
			t.Errorf("%q was classified as a sink: %v", line, kinds)
		}
	}
}

func TestJavaClassPrefixAppliesToMethods(t *testing.T) {
	got := runLines("java", []string{
		"@RestController",
		`@RequestMapping("/api/user")`,
		"public class UserController {",
		`    @GetMapping("/{id}")`,
		"    public User get(Long id) { return null; }",
		"",
		`    @PostMapping`,
		"    public void create() {}",
		"}",
	})
	wantRoutes(t, got,
		"GET\t/api/user/{id}\t",
		// A method mapping with no path of its own IS the class prefix.
		"POST\t/api/user\t",
	)
	// The prefix must not survive as a route row of its own — that row is not an
	// interface, and it would inflate the reconciliation denominator.
	wantNoRoute(t, got, "ANY\t/api/user\t")
}

func TestJavaClassPrefixOnSameLine(t *testing.T) {
	got := runLines("java", []string{
		`@RequestMapping("/svc") public class Svc {`,
		`    @GetMapping(value = "/ping", produces = "text/plain")`,
		"    public String ping() { return \"ok\"; }",
		"}",
	})
	wantRoutes(t, got, "GET\t/svc/ping\t")
	wantNoRoute(t, got, "ANY\t/svc\t")
}

func TestJavaPrefixDoesNotLeakToNextClass(t *testing.T) {
	got := runLines("java", []string{
		`@RequestMapping("/api/user")`,
		"public class A {",
		`    @GetMapping("/a")`,
		"    public void a() {}",
		"}",
		"public class B {",
		`    @GetMapping("/b")`,
		"    public void b() {}",
		"}",
	})
	wantRoutes(t, got, "GET\t/api/user/a\t", "GET\t/b\t")
	wantNoRoute(t, got, "GET\t/api/user/b\t")
}

func TestJavaAnnotationRunDoesNotResolvePrefixEarly(t *testing.T) {
	// @SuppressWarnings sits between the mapping and the type. Resolving on it would emit
	// `ANY /api` (a phantom interface) and drop the prefix for every method.
	got := runLines("java", []string{
		`@RequestMapping("/api")`,
		`@SuppressWarnings("unchecked")`,
		"public class C {",
		`    @GetMapping("/x")`,
		"    public void x() {}",
		"}",
	})
	wantRoutes(t, got, "GET\t/api/x\t")
	wantNoRoute(t, got, "ANY\t/api\t")
}

// TestJavaNonPathArgumentsAreNotPaths pins the bug that made the index invent routes:
// `produces`/`consumes` are media types, not paths, and "the first string literal in
// the parentheses" is not the path. `GET /api/application/json` was a real output of
// this scanner, and the agent registers routes.txt coordinates as endpoint assets — so
// a fabricated path becomes a fabricated asset and a phantom denominator entry.
func TestJavaNonPathArgumentsAreNotPaths(t *testing.T) {
	for _, ann := range []string{
		`@GetMapping(produces = "application/json")`,
		`@PostMapping(consumes = "application/json")`,
		`@PostMapping(consumes = "application/json", produces = {"a", "b"})`,
		`@RequestMapping(method = RequestMethod.POST)`,
		`@GetMapping(headers = "X-Api-Version=2")`,
	} {
		got := runLines("java", []string{
			`@RequestMapping("/api")`,
			"public class U {",
			"  " + ann,
			"  public void u() {}",
			"}",
		})
		// The interface exists and its path IS the class prefix: this stays a real row.
		wantRoutes(t, got, "\t/api\t")
		wantNoRoute(t, got, "application/json")
		wantNoRoute(t, got, "X-Api-Version")
	}
}

// TestJavaUnreadablePathIsNotTheClassPrefix covers the other half: a path that exists
// but cannot be read (`@GetMapping(PATH)`, `@GetMapping(BASE + "/x")`) must degrade to
// the placeholder, not to the class prefix. Rendering the prefix there emits a path
// that is real for a DIFFERENT interface — the denial-of-coverage trap this whole
// package exists to avoid.
func TestJavaUnreadablePathIsNotTheClassPrefix(t *testing.T) {
	for _, ann := range []string{
		`@GetMapping(PATH)`,
		`@GetMapping(BASE + "/x")`,
		`@RequestMapping(value = BASE)`,
		`@GetMapping(value = BASE, produces = "text/plain")`,
	} {
		got := runLines("java", []string{
			`@RequestMapping("/api")`,
			"public class U {",
			"  " + ann,
			"  public void u() {}",
			"}",
		})
		wantRoutes(t, got, "(见注解/类级前缀)")
		wantNoRoute(t, got, "/api\t")
	}
}

// TestJavaEmptyArgumentListIsTheClassPrefix is the complement: `@GetMapping` and
// `@GetMapping()` really do mean "the class prefix", so they must keep emitting it.
func TestJavaEmptyArgumentListIsTheClassPrefix(t *testing.T) {
	for _, ann := range []string{"@GetMapping", "@GetMapping()"} {
		got := runLines("java", []string{
			`@RequestMapping("/api")`,
			"public class U {",
			"  " + ann,
			"  public void u() {}",
			"}",
		})
		wantRoutes(t, got, "GET\t/api\t")
		wantNoRoute(t, got, "(见注解/类级前缀)")
	}
}

// TestJavaArrayAndKotlinPathForms covers the two array spellings — @RequestMapping({"/a"})
// and, because .kt is scanned as "java", Kotlin's @RequestMapping(value = ["/a"]).
//
// A multi-path annotation is SEVERAL interfaces: Spring registers every element, so
// `class @RequestMapping({"/api","/v2"}) × method @GetMapping({"/a","/b"})` is four
// routes. Recording only the first was a silent false negative — the alias never reached
// the agent, so nobody ever audited it and the reconciliation denominator was short.
func TestJavaArrayAndKotlinPathForms(t *testing.T) {
	got := runLines("java", []string{
		`@RequestMapping({"/api", "/v2"})`,
		"public class U {",
		`  @GetMapping({"/a", "/b"})`,
		"  public void a() {}",
		"}",
	})
	wantRoutes(t, got,
		"GET\t/api/a\t", "GET\t/api/b\t",
		"GET\t/v2/a\t", "GET\t/v2/b\t",
	)
	if len(got) != 4 {
		t.Fatalf("2×2 aliases must produce 4 rows, got %d:\n%s", len(got), strings.Join(got, "\n"))
	}
	wantNoRoute(t, got, "(见注解/类级前缀)")

	got = runLines("java", []string{
		`@RequestMapping(value = ["/k"])`,
		"class K {",
		`  @PostMapping(value = ["/x"], produces = ["application/json"])`,
		"  fun x() {}",
		"}",
	})
	wantRoutes(t, got, "POST\t/k/x\t")
	wantNoRoute(t, got, "application/json")
}

// TestJavaUnreadableClassPrefixKeepsTheReadableHalf covers the class-level counterpart of
// the method-level unknown path.
//
// `@RequestMapping(ApiConst.ROOT)` names a real prefix the index cannot read. Rendering
// the bare method path drops a segment, and rendering one shared marker makes two
// different controllers written the same way collapse into the same (verb, path) — the
// collision that makes one of the two interfaces never get audited while coverage still
// looks complete. Keeping the readable method path keeps them apart.
func TestJavaUnreadableClassPrefixKeepsTheReadableHalf(t *testing.T) {
	users := runLines("java", []string{
		`@RequestMapping(ApiConst.ROOT)`,
		"public class UserController {",
		`  @GetMapping("/users")`,
		"  public void users() {}",
		"}",
	})
	wantRoutes(t, users, "GET\t(未解析类前缀)/users\t")
	// The prefix must NOT be treated as "" — that would emit /users, a path that belongs
	// to a different interface.
	wantNoRoute(t, users, "GET\t/users\t")

	orders := runLines("java", []string{
		`@RequestMapping(ApiConst.ROOT)`,
		"public class OrderController {",
		`  @GetMapping("/orders")`,
		"  public void orders() {}",
		"}",
	})
	if strings.Join(users, "\n") == strings.Join(orders, "\n") {
		t.Fatalf("two controllers under the same unreadable prefix must not collapse:\n%s", strings.Join(users, "\n"))
	}

	// No readable half at all: the honest placeholder, not `(未解析类前缀)/`.
	none := runLines("java", []string{
		`@RequestMapping(ApiConst.ROOT)`,
		"public class Empty {",
		"  @GetMapping",
		"  public void e() {}",
		"}",
	})
	wantRoutes(t, none, "GET\t(见注解/类级前缀)\t")
}

// TestJavaParamsMentioningValueIsNotAPath guards the hand-written attribute scan:
// `params = "value=1"` contains the word `value=` inside a string literal, and reading it
// as a path would emit `GET /api/1` — the same "invented route" class as the media-type
// bug, one layer deeper.
func TestJavaParamsMentioningValueIsNotAPath(t *testing.T) {
	for _, ann := range []string{
		`@GetMapping(params = "value=1")`,
		`@GetMapping(params = "a=1, value=2")`,
		`@PostMapping(headers = "path=/x")`,
	} {
		got := runLines("java", []string{
			`@RequestMapping("/api")`,
			"public class U {",
			"  " + ann,
			"  public void u() {}",
			"}",
		})
		wantRoutes(t, got, "\t/api\t")
		wantNoRoute(t, got, "/api/1")
		wantNoRoute(t, got, "/api/x")
	}
}

func TestJavaJaxRsClassPath(t *testing.T) {
	got := runLines("java", []string{
		`@Path("/rest")`,
		"public class OrderResource {",
		`    @Path("/orders")`,
		"    @GET",
		"    public String list() { return null; }",
		"}",
	})
	wantRoutes(t, got, "GET\t/rest/orders\t", "jaxrs")
	wantNoRoute(t, got, "ANY\t/rest\t")
}

func TestLaravelPrefixGroup(t *testing.T) {
	got := runLines("php", []string{
		"<?php",
		`Route::prefix('admin')->group(function () {`,
		`    Route::get('/users', [UserController::class, 'index']);`,
		`    Route::post('/users/{id}', [UserController::class, 'update']);`,
		"});",
		`Route::get('/open', fn () => 'x');`,
	})
	wantRoutes(t, got,
		"GET\t/admin/users\t",
		// `{id}` must not be read as a block opener, or the group would never close.
		"POST\t/admin/users/{id}\t",
		// After the group closes the prefix is gone.
		"GET\t/open\t",
	)
	wantNoRoute(t, got, "GET\t/users\t")
	wantNoRoute(t, got, "GET\t/admin/open\t")
}

func TestLaravelGroupArrayAndNesting(t *testing.T) {
	got := runLines("php", []string{
		`Route::group(['prefix' => 'api'], function () {`,
		`    Route::group(['middleware' => 'auth'], function () {`,
		`        Route::prefix('v2')->group(function () {`,
		`            Route::get('/items', 'ItemController@index');`,
		"        });",
		"    });",
		`    Route::get('/ping', 'PingController@index');`,
		"});",
		`Route::get('/root', 'RootController@index');`,
	})
	wantRoutes(t, got,
		"GET\t/api/v2/items\t",
		"GET\t/api/ping\t",
		"GET\t/root\t",
	)
	wantNoRoute(t, got, "V2")
}

func TestWithPrefix(t *testing.T) {
	cases := []struct{ prefix, path, want string }{
		{"", "/a", "/a"},
		{"/api", "/x", "/api/x"},
		{"/api/", "x", "/api/x"},
		{"/api", "", "/api"},
		{"/", "/x", "/x"},
		{"admin", "users", "/admin/users"},
	}
	for _, c := range cases {
		if got := withPrefix(c.prefix, c.path); got != c.want {
			t.Errorf("withPrefix(%q,%q) = %q, want %q", c.prefix, c.path, got, c.want)
		}
	}
}

// TestIndexResolvesScopeEndToEnd covers the wiring the line-level tests cannot: indexFile
// must create one fileState per file (not per run), or the second file would inherit the
// first one's prefix.
func TestIndexResolvesScopeEndToEnd(t *testing.T) {
	src := t.TempDir()
	writeFile(t, src, "app/Http/routes.php", `<?php
Route::prefix('admin')->group(function () {
    Route::get('/users', 'UserController@index');
});
Route::get('/login', 'AuthController@login');
`)
	writeFile(t, src, "routes/web.php", `<?php
Route::get('/home', 'HomeController@index');
`)
	writeFile(t, src, "src/main/java/com/acme/Api.java", `package com.acme;
@RequestMapping("/api")
public class Api {
    @GetMapping("/v1/ping")
    public String ping() { return "ok"; }
}
`)
	writeFile(t, src, "src/main/java/com/acme/Plain.java", `package com.acme;
public class Plain {
    @GetMapping("/plain")
    public String plain() { return "ok"; }
}
`)
	out := t.TempDir()
	if _, err := Index(src, out, Options{}); err != nil {
		t.Fatalf("Index: %v", err)
	}
	routes := readOut(t, out, "index/routes.txt")
	for _, want := range []string{
		"GET\t/admin/users\tapp/Http/routes.php:3\tphp",
		"GET\t/login\tapp/Http/routes.php:5\tphp",
		// The group in routes.php must not leak into web.php.
		"GET\t/home\troutes/web.php:2\tphp",
		"GET\t/api/v1/ping\t",
		// A class without a mapping must not inherit Api's prefix.
		"GET\t/plain\t",
	} {
		if !strings.Contains(routes, want) {
			t.Fatalf("routes.txt missing %q\n--- got ---\n%s", want, routes)
		}
	}
	if strings.Contains(routes, "/admin/home") {
		t.Fatalf("prefix leaked across files:\n%s", routes)
	}
}

// TestJavaPrefixSurvivesBracedAnnotations covers the annotations that made the first
// version of isAnnotationOnly bail out: anything containing `{` or `=` was treated as a
// declaration, so `@Api(tags = {"user"})` between @RequestMapping and `class` flushed
// the class prefix as a route (`ANY /api`) AND lost it for every method below.
func TestJavaPrefixSurvivesBracedAnnotations(t *testing.T) {
	got := runLines("java", []string{
		`@RequestMapping("/api")`,
		`@Api(tags = {"user"}, description = "用户")`,
		"@SuppressWarnings({\"unchecked\", \"rawtypes\"})",
		"public class UserController {",
		`    @GetMapping("/list")`,
		"    public List<User> list() { return null; }",
		"}",
	})
	wantRoutes(t, got, "GET\t/api/list\t")
	wantNoRoute(t, got, "ANY\t/api\t")
}

// TestJavaAnnotationAloneDoesNotHoldPending checks the other side of the same judgement:
// a bare annotation (@Override, @ApiIgnore) carries no argument list, so the `)`-based
// rule has to fall through to the name-only form instead of treating it as a declaration.
//
// The line number in the assertion is the point. A held-back @RequestMapping is emitted
// with the coordinate of ITS OWN line; if @Override wrongly resolved the pending
// annotation, the row would move down a line — the path would still look right, so only
// the coordinate catches it.
func TestJavaAnnotationAloneDoesNotHoldPending(t *testing.T) {
	got := runLines("java", []string{
		`@RequestMapping("/api")`,                     // 1
		"public class A {",                            // 2
		`    @RequestMapping("/ping")`,                // 3
		"    @Override",                               // 4
		"    public String ping() { return \"ok\"; }", // 5
		"}",
	})
	wantRoutes(t, got, "ANY\t/api/ping\tf.java:3")
	wantNoRoute(t, got, "f.java:4")
}

// TestJavaSingleLineAnnotationWithBodyIsNotAnnotationOnly guards the discriminating rule
// itself: `@Override public void f() {` has content after its closing paren, so it must
// resolve the pending annotation (and land on the signature line, not the next one).
func TestJavaSingleLineAnnotationWithBodyIsNotAnnotationOnly(t *testing.T) {
	got := runLines("java", []string{
		`@RequestMapping("/api")`,
		"public class A {",
		`    @GetMapping("/x") public void x() {`,
		"    }",
		"}",
	})
	wantRoutes(t, got, "GET\t/api/x\t")
}

// TestJavaStringLiteralIsNotATypeDeclaration guards the structural test that decides
// "this line starts a type". Matching the raw line meant a log message quoting a class
// name cleared the controller prefix, so every method AFTER that line lost its prefix
// while the ones before it kept theirs — a partial, silent loss.
func TestJavaStringLiteralIsNotATypeDeclaration(t *testing.T) {
	got := runLines("java", []string{
		`@RequestMapping("/api")`,
		"public class A {",
		`    @GetMapping("/m1")`,
		`    public void m1() { log.info("class Foo loaded"); }`,
		`    @GetMapping("/m2")`,
		"    public void m2() {}",
		"}",
	})
	wantRoutes(t, got, "GET\t/api/m1\t", "GET\t/api/m2\t")
	wantNoRoute(t, got, "GET\t/m2\t")
}

// TestLaravelPrefixSplitAcrossLines covers the chain style PSR-12 encourages:
//
//	Route::prefix('admin')
//	    ->group(function () {
//	        Route::get('/users', ...);
//	    });
//
// The prefix used to be dropped entirely because it was only read on the line that also
// opened the group.
func TestLaravelPrefixSplitAcrossLines(t *testing.T) {
	got := runLines("php", []string{
		"<?php",
		`Route::prefix('admin')`,
		`    ->middleware('auth')`,
		`    ->group(function () {`,
		`        Route::get('/users', 'C@index');`,
		"    });",
		`Route::get('/open', 'C@open');`,
	})
	wantRoutes(t, got, "GET\t/admin/users\t", "GET\t/open\t")
}

// TestLaravelGroupBraceOnItsOwnLine is the other half: the group call and the body brace
// on separate lines. The old stack recorded "depth at open + 1", so a group whose `{`
// arrived later was popped on the very same line it was pushed.
func TestLaravelGroupBraceOnItsOwnLine(t *testing.T) {
	got := runLines("php", []string{
		"<?php",
		`Route::prefix('admin')->group(function ()`,
		"{",
		`    Route::get('/users', 'C@index');`,
		"});",
		`Route::get('/open', 'C@open');`,
	})
	wantRoutes(t, got, "GET\t/admin/users\t", "GET\t/open\t")
}

// TestLaravelOneLineGroupIsPoppedAtEndOfLine keeps the fix from over-reaching: a group
// that opens and closes on one line must still stop applying to the next statement.
func TestLaravelOneLineGroupIsPoppedAtEndOfLine(t *testing.T) {
	got := runLines("php", []string{
		"<?php",
		`Route::prefix('a')->group(function () { Route::get('/b', 'C@b'); });`,
		`Route::get('/c', 'C@c');`,
	})
	wantRoutes(t, got, "GET\t/a/b\t", "GET\t/c\t")
	wantNoRoute(t, got, "GET\t/a/c\t")
}

// TestJavaMultilineMethodAnnotation covers the wrapping that makes an annotation unreadable
// when scanned line by line. `@GetMapping(` on its own line reads as "no path given", which
// means "the mapping path IS the class prefix" — so the index emitted `GET /api`, an
// interface that does not exist, while the real `/api/x` was never recorded.
func TestJavaMultilineMethodAnnotation(t *testing.T) {
	got := runLines("java", []string{
		`@RequestMapping("/api")`,
		"public class U {",
		"  @GetMapping(",
		`      value = "/x"`,
		"  )",
		"  public String x() { return null; }",
		"}",
	})
	wantRoutes(t, got, "GET\t/api/x\t")
	wantNoRoute(t, got, "GET\t/api\t")
}

// TestJavaMultilineClassAnnotation: the same wrapping on the class mapping used to emit a
// placeholder route AND drop the prefix, so every method below came out as `/x`. Spring
// code wraps the multi-attribute form constantly (`value` + `produces`).
func TestJavaMultilineClassAnnotation(t *testing.T) {
	got := runLines("java", []string{
		"@RequestMapping(",
		`    value = "/api",`,
		`    produces = "application/json"`,
		")",
		"public class U {",
		`  @GetMapping("/x")`,
		"  public String x() { return null; }",
		"}",
	})
	wantRoutes(t, got, "GET\t/api/x\t")
	wantNoRoute(t, got, "GET\t/x\t")
	wantNoRoute(t, got, "(见注解/类级前缀)")
}

// TestJavaMultilineAnnotationClosingLineCarriesDeclaration: `) public class U {` must not
// lose the declaration, or the prefix becomes an interface and the class prefix is lost.
func TestJavaMultilineAnnotationClosingLineCarriesDeclaration(t *testing.T) {
	got := runLines("java", []string{
		"@RequestMapping(",
		`    value = "/api") public class U {`,
		`  @GetMapping("/x")`,
		"  public String x() { return null; }",
		"}",
	})
	wantRoutes(t, got, "GET\t/api/x\t")
	wantNoRoute(t, got, "ANY\t/api\t")
}

// TestJavaDeclarationStartingWithAnnotationIsNotBuffered: the paren in
// `@Bean public String f() {` belongs to the method. Treating it as an open annotation
// would swallow the next lines and lose every route in them.
func TestJavaDeclarationStartingWithAnnotationIsNotBuffered(t *testing.T) {
	got := runLines("java", []string{
		`@RequestMapping("/api")`,
		"public class U {",
		"  @Bean public String f() { return null; }",
		`  @GetMapping("/x")`,
		"  public String x() { return null; }",
		"}",
	})
	wantRoutes(t, got, "GET\t/api/x\t")
}

// TestJavaUnterminatedAnnotationDoesNotSwallowFile: a stray `(` (truncated file, typo) must
// not turn the rest of the file into one giant annotation.
func TestJavaUnterminatedAnnotationDoesNotSwallowFile(t *testing.T) {
	lines := []string{"public class U {"}
	for i := 0; i < 20; i++ {
		lines = append(lines, "  // filler line")
	}
	lines = append(lines, `  @GetMapping("/later")`, "  public void l() {}", "}")
	got := runLines("java", lines)
	wantRoutes(t, got, "GET\t/later\t")
}

// TestJavaAnnotationInLiteralIsNotARoute: a log line mentioning an annotation is not an
// interface. `log.info("@GetMapping(\"/fake\")")` used to add a row that no interface can
// ever satisfy, inflating routes_expected permanently.
func TestJavaAnnotationInLiteralIsNotARoute(t *testing.T) {
	got := runLines("java", []string{
		`@RequestMapping("/api")`,
		"public class U {",
		`  log.info("@GetMapping(\"/fake\")");`,
		`  int x; // @GetMapping("/commented")`,
		"}",
	})
	wantNoRoute(t, got, "/fake")
	wantNoRoute(t, got, "/commented")
}

// TestLiteralRouteTextIsNotARoute: the same row-poisoning as the Java annotation-in-a-log-line
// case, in every other language. Docs, help strings and fixtures mention route calls
// constantly, and such a row can never be satisfied by registering an endpoint — it inflates
// routes_expected for good and sends the agent to read a comment.
//
// Go and PHP already escaped it by accident (their patterns need more structure); the test
// pins all five so a later pattern tweak cannot quietly bring it back.
func TestLiteralRouteTextIsNotARoute(t *testing.T) {
	cases := []struct{ lang, line string }{
		{"js", `const help = "router.get('/fake-js', h)";`},
		{"ts", "const help = `app.post('/fake-ts', h)`;"},
		{"py", `DOC = """@app.route('/fake-py')"""`},
		{"go", `help := "r.HandleFunc(\"/fake-go\", h)"`},
		{"php", `$doc = "Route::get('/fake-php', 'C@c');";`},
	}
	for _, c := range cases {
		if got := runLines(c.lang, []string{c.line}); len(got) != 0 {
			t.Errorf("%s: literal text became a route: %v", c.lang, got)
		}
	}
}

// TestLaravelArrayPrefixIsStillRead guards the other side of that fix: in
// `Route::group(['prefix' => 'api'], ...)` the pattern legitimately STARTS with a quote, so a
// blanket "match begins at a quote => it is a string" rule silently drops every Laravel
// prefix — which is how this rule was first written.
func TestLaravelArrayPrefixIsStillRead(t *testing.T) {
	got := runLines("php", []string{
		`Route::group(['prefix' => 'api'], function () {`,
		`    Route::get('/items', 'ItemController@index');`,
		"});",
	})
	wantRoutes(t, got, "GET\t/api/items\t")
}

// TestJSClientCallsAndMounts: `api` is an axios instance in most frontends, and
// `app.use` is a mount, not an interface. Both used to inflate the reconciliation
// denominator with rows no endpoint can satisfy.
func TestJSClientCallsAndMounts(t *testing.T) {
	got := runLines("js", []string{
		`app.use('/admin', adminRouter);`,
		`api.get('/user/1', handler);`,
		`router.get('/a', h); router.post('/b', h2);`,
	})
	wantRoutes(t, got,
		"MOUNT\t/admin\tf.js:1\tnode",
		"GET\t/a\tf.js:3\tnode",
		"POST\t/b\tf.js:3\tnode",
	)
	wantNoRoute(t, got, "/user/1")
}

func TestJSMountPrefixIsAppliedWithinFile(t *testing.T) {
	got := runLines("js", []string{
		`app.use('/api', router);`,
		`router.get('/users', h);`,
	})
	wantRoutes(t, got,
		"MOUNT\t/api\tf.js:1\tnode",
		"GET\t/api/users\tf.js:2\tnode",
	)
}

func TestNestControllerObjectPath(t *testing.T) {
	got := runLines("ts", []string{
		`@Controller({ path: 'users', host: 'internal.example' })`,
		`export class UsersController {`,
		`  @Get(':id')`,
		`  find() {}`,
		`}`,
	})
	wantRoutes(t, got, "GET\t/users/:id\tf.ts:3\tnest")
	wantNoRoute(t, got, "internal.example")
}

func TestExpressRouteChain(t *testing.T) {
	got := runLines("js", []string{
		`router.route('/items').get(list).post(create);`,
	})
	wantRoutes(t, got,
		"GET\t/items\tf.js:1\tnode",
		"POST\t/items\tf.js:1\tnode",
	)
}

func TestNestControllerPrefix(t *testing.T) {
	got := runLines("ts", []string{
		`@Controller('users')`,
		`export class UsersController {`,
		`  @Get(':id')`,
		`  find() {}`,
		`  @Post()`,
		`  create() {}`,
		`}`,
	})
	wantRoutes(t, got,
		"GET\t/users/:id\tf.ts:3\tnest",
		"POST\t/users\tf.ts:5\tnest",
	)
}

func TestDjangoURLConf(t *testing.T) {
	got := runFile("py", "app/urls.py", []string{
		`urlpatterns = [`,
		`    path('api/', include('app.api_urls')),`,
		`    path('users/<int:id>/', views.user),`,
		`    re_path(r'^orders/(?P<id>\d+)/$', views.order),`,
		`]`,
	})
	wantRoutes(t, got,
		"MOUNT\t/api/\tapp/urls.py:2\tdjango",
		"ANY\t/users/<int:id>/\tapp/urls.py:3\tdjango",
		"ANY\t/orders/{id}/\tapp/urls.py:4\tdjango",
	)
}

func TestPythonRouterPrefixes(t *testing.T) {
	got := runLines("py", []string{
		`bp = Blueprint('api', __name__, url_prefix='/api')`,
		`@bp.route('/users', methods=['GET', 'POST'])`,
		`def users(): ...`,
		`router = APIRouter(prefix='/v1')`,
		`@router.get('/items')`,
		`async def items(): ...`,
	})
	wantRoutes(t, got,
		"GET\t/api/users\tf.py:2\tpython",
		"POST\t/api/users\tf.py:2\tpython",
		"GET\t/v1/items\tf.py:5\tpython",
	)
}

// TestGoChiMixedCaseOnlyForRouters: chi spells its verbs `r.Get`. Accepting mixed case
// unconditionally would turn `client.Get("https://...")` into a route.
func TestGoChiMixedCaseOnlyForRouters(t *testing.T) {
	got := runLines("go", []string{
		`r := chi.NewRouter()`,
		`r.Get("/users/{id}", handler)`,
		`client.Get("https://example.com/x")`,
		`mux.HandleFunc("/health", h)`,
	})
	wantRoutes(t, got,
		"GET\t/users/{id}\tf.go:2\tgo",
		"ANY\t/health\tf.go:4\tgo",
	)
	wantNoRoute(t, got, "example.com")
}

func TestSymfonyAttributeRoutes(t *testing.T) {
	got := runLines("php", []string{
		`<?php`,
		`#[Route('/api')]`,
		`class UserController extends AbstractController {`,
		`    #[Route('/users', methods: ['GET', 'POST'])]`,
		`    public function index() {}`,
		`    #[Route(path: '/me', methods: 'GET')]`,
		`    public function me() {}`,
		`}`,
	})
	wantRoutes(t, got,
		"GET\t/api/users\tf.php:4\tsymfony",
		"POST\t/api/users\tf.php:4\tsymfony",
		"GET\t/api/me\tf.php:6\tsymfony",
	)
}

func TestRailsResourcesAndNamespace(t *testing.T) {
	got := runFile("rb", "config/routes.rb", []string{
		`Rails.application.routes.draw do`,
		`  namespace :admin do`,
		`    resources :users, only: [:index, :show]`,
		`  end`,
		`  root 'home#index'`,
		`end`,
	})
	wantRoutes(t, got,
		"GET\t/admin/users\tconfig/routes.rb:3\trails",
		"GET\t/admin/users/:id\tconfig/routes.rb:3\trails",
		"GET\t/\tconfig/routes.rb:5\trails",
	)
	wantNoRoute(t, got, "POST\t/admin/users")
}

func TestRailsRequestSpecIsIgnored(t *testing.T) {
	got := runFile("rb", "spec/requests/users_spec.rb", []string{
		`get '/login'`,
	})
	if len(got) != 0 {
		t.Fatalf("request spec must not become routes: %v", got)
	}
}

func TestJavaWebFluxFunctionalRoutes(t *testing.T) {
	got := runLines("java", []string{
		`@Bean`,
		`public RouterFunction<ServerResponse> routes() {`,
		`    return route().GET("/ping", req -> ok()).POST("/echo", req -> ok()).build();`,
		`}`,
	})
	wantRoutes(t, got,
		"GET\t/ping\tf.java:3\tspring-webflux",
		"POST\t/echo\tf.java:3\tspring-webflux",
	)
}

func TestJaxRsVerbBeforePath(t *testing.T) {
	got := runLines("java", []string{
		`@Path("/rest")`,
		`public class R {`,
		`  @GET`,
		`  @Path("/x")`,
		`  public String x() { return null; }`,
		`}`,
	})
	wantRoutes(t, got, "GET\t/rest/x\tf.java:4")

	got = runLines("java", []string{
		`@Path("/rest")`,
		`public class R {`,
		`  @GET @Path("/y")`,
		`  public String y() { return null; }`,
		`}`,
	})
	wantRoutes(t, got, "GET\t/rest/y\t")
}

func TestExpectedRoutesExcludesMountsAndPlaceholders(t *testing.T) {
	recs := []string{
		"GET\t/api/users\tf:1\tnode",
		"GET\t/api/users\tf:2\tnode",
		"POST\t/api/users\tf:3\tnode",
		"MOUNT\t/api\tf:4\tnode",
		"ANY\t(见注解/类级前缀)\tf:5\tspring",
		"GET\t(未解析类前缀)/x\tf:6\tspring",
	}
	if got := ExpectedRoutes(recs); got != 2 {
		t.Fatalf("ExpectedRoutes = %d, want 2", got)
	}
}

func TestLaravelResourceMacros(t *testing.T) {
	got := runLines("php", []string{
		`Route::prefix('api')->group(function () {`,
		`    Route::apiResource('users', UserController::class);`,
		`    Route::resource('posts', PostController::class)->only(['index', 'show']);`,
		`});`,
	})
	wantRoutes(t, got,
		"GET\t/api/users\tf.php:2\tphp",
		"POST\t/api/users\tf.php:2\tphp",
		"GET\t/api/users/{user}\tf.php:2\tphp",
		"PUT\t/api/users/{user}\tf.php:2\tphp",
		"PATCH\t/api/users/{user}\tf.php:2\tphp",
		"DELETE\t/api/users/{user}\tf.php:2\tphp",
		"GET\t/api/posts\tf.php:3\tphp",
		"GET\t/api/posts/{post}\tf.php:3\tphp",
	)
	wantNoRoute(t, got, "POST\t/api/posts")
}

func TestGoMethodPatternsAndGroups(t *testing.T) {
	got := runLines("go", []string{
		`api := r.Group("/api")`,
		`api.GET("/users", h)`,
		`mux.HandleFunc("GET /users/{id}", h)`,
	})
	wantRoutes(t, got,
		"GET\t/api/users\tf.go:2\tgo",
		"GET\t/users/{id}\tf.go:3\tgo",
	)
}

func TestCsAttributeRoutes(t *testing.T) {
	got := runLines("cs", []string{
		`[ApiController]`,
		`[Route("api/[controller]")]`,
		`public class UsersController : ControllerBase`,
		`{`,
		`    [HttpGet]`,
		`    public IActionResult Get() {}`,
		`    [HttpGet("{id}")]`,
		`    public IActionResult Get(int id) {}`,
		`    [Route("search")]`,
		`    [HttpPost]`,
		`    public IActionResult Search() {}`,
		`    [HttpGet("/health")]`,
		`    public IActionResult Health() {}`,
		`}`,
	})
	wantRoutes(t, got,
		"GET\t/api/Users\tf.cs:5\tdotnet",
		"GET\t/api/Users/{id}\tf.cs:7\tdotnet",
		"POST\t/api/Users/search\tf.cs:9\tdotnet",
		"GET\t/health\tf.cs:12\tdotnet",
	)
}

func TestCsMinimalAPIs(t *testing.T) {
	got := runLines("cs", []string{
		`var api = app.MapGroup("/api");`,
		`api.MapGet("/users", () => "ok");`,
		`app.MapPost("/login", () => "ok");`,
		`api.MapMethods("/ping", new[] { "GET", "POST" }, h);`,
	})
	wantRoutes(t, got,
		"GET\t/api/users\tf.cs:2\tdotnet",
		"POST\t/login\tf.cs:3\tdotnet",
		"GET\t/api/ping\tf.cs:4\tdotnet",
		"POST\t/api/ping\tf.cs:4\tdotnet",
	)
}

func TestFeignClientIsNotServerSurface(t *testing.T) {
	got := runLines("java", []string{
		`@FeignClient(name = "user")`,
		`@RequestMapping("/internal")`,
		`public interface UserClient {`,
		`  @GetMapping("/users")`,
		`  String users();`,
		`}`,
		`@RestController`,
		`@RequestMapping("/api")`,
		`public class UserController {`,
		`  @GetMapping("/users")`,
		`  public String users() { return null; }`,
		`}`,
	})
	wantNoRoute(t, got, "/internal")
	wantRoutes(t, got, "GET\t/api/users\tf.java:10")
}

func TestPHPCommentBracesDoNotCloseGroup(t *testing.T) {
	got := runLines("php", []string{
		`Route::prefix('admin')->group(function () {`,
		`    Route::get('/users', 'C@index'); // }`,
		`    Route::get('/open', 'C@open');`,
		`});`,
	})
	wantRoutes(t, got,
		"GET\t/admin/users\tf.php:2\tphp",
		"GET\t/admin/open\tf.php:3\tphp",
	)
}

// TestDRFRouterRegistersListAndDetail: `router = DefaultRouter()` + `router.register(...)`
// is a whole REST surface, and a DRF-only API used to produce ZERO rows, which silently
// switched the coverage gate off (zero denominator = nothing to reconcile). The verbs depend
// on the ViewSet class, so both rows are ANY — a lower bound, not invented methods.
func TestDRFRouterRegistersListAndDetail(t *testing.T) {
	got := runFile("py", "app/urls.py", []string{
		"from rest_framework.routers import DefaultRouter",
		"from django.contrib import admin",
		"router = DefaultRouter()",
		"router.register(r'users', UserViewSet)",
		"router.register('orders', OrderViewSet, basename='order')",
		"admin.site.register(User, UserAdmin)",
		"urlpatterns = router.urls",
	})
	wantRoutes(t, got,
		"ANY\t/users\tapp/urls.py:4\tdrf",
		"ANY\t/users/{pk}\tapp/urls.py:4\tdrf",
		"ANY\t/orders\tapp/urls.py:5\tdrf",
		"ANY\t/orders/{pk}\tapp/urls.py:5\tdrf",
	)
	// admin.site.register is a model registration, not an HTTP interface.
	wantNoRoute(t, got, "/site")
}

// TestSymfonyDocblockAnnotations: PHP 7 projects declare routing in docblocks. Skipping
// comment lines wholesale made every annotated controller invisible, and a whole Symfony
// app could report an empty route surface.
func TestSymfonyDocblockAnnotations(t *testing.T) {
	got := runLines("php", []string{
		`/**`,
		` * @Route("/api")`,
		` */`,
		`class UserController extends Controller`,
		`{`,
		`    /**`,
		`     * @Route("/users", methods={"GET","POST"})`,
		`     */`,
		`    public function listAction()`,
		`    {`,
		`    }`,
		`    /**`,
		`     * @Route("/orders")`,
		`     * @Method({"POST"})`,
		`     */`,
		`    public function createOrder()`,
		`    {`,
		`    }`,
		`}`,
	})
	wantRoutes(t, got,
		"GET\t/api/users\tf.php:7\tsymfony",
		"POST\t/api/users\tf.php:7\tsymfony",
		"POST\t/api/orders\tf.php:13\tsymfony",
	)
	// The class-level annotation is a prefix, not an interface.
	wantNoRoute(t, got, "GET\t/api\t")
}

// TestSlimAndLumenRoutes: `$app->get()` / `$router->addRoute()` were invisible. The receiver
// allowlist and the leading "/" requirement are what keep outbound `$client->get('/url')` and
// `$r->get('cache-key')` out of the server map.
func TestSlimAndLumenRoutes(t *testing.T) {
	got := runLines("php", []string{
		`$app->get('/hello/{name}', function ($request, $response) {});`,
		`$app->group('/api', function (RouteCollectorProxy $group) {`,
		`    $group->get('/users', handler);`,
		`    $group->post('/users', handler);`,
		`});`,
		`$router->group(['prefix' => 'v2'], function () use ($router) {`,
		`    $router->get('/orders', handler);`,
		`    $r->addRoute('GET', '/ping', handler);`,
		`});`,
		`$client->get('/outbound/url');`,
		`$r->get('cache-key');`,
	})
	wantRoutes(t, got,
		"GET\t/hello/{name}\tf.php:1\tslim",
		"GET\t/api/users\tf.php:3\tslim",
		"POST\t/api/users\tf.php:4\tslim",
		"GET\t/v2/orders\tf.php:7\tslim",
		"GET\t/v2/ping\tf.php:8\tslim",
	)
	wantNoRoute(t, got, "/outbound/url")
	wantNoRoute(t, got, "cache-key")
}

// TestFastifyObjectRoutes: Hapi and Fastify put the verb and path in an object, usually on
// separate lines, so a single-line scanner saw neither. Both `url:` (Fastify) and `path:`
// (Hapi) are read, and an array of methods emits every interface.
func TestFastifyObjectRoutes(t *testing.T) {
	got := runLines("js", []string{
		`fastify.route({`,
		`  method: 'GET',`,
		`  url: '/api/users',`,
		`  handler: listUsers`,
		`})`,
		`server.route({ method: ['GET','POST'], path: '/api/orders' })`,
	})
	wantRoutes(t, got,
		"GET\t/api/users\tf.js:1\tnode",
		"GET\t/api/orders\tf.js:6\tnode",
		"POST\t/api/orders\tf.js:6\tnode",
	)
}

// TestGorillaMethodsChain: gorilla/mux declares the verb in a chained .Methods() call, often
// on the next line. Without buffering, every mux interface degraded to ANY and the verb was
// lost; the pending registration is also flushed at EOF so the last line is not dropped.
func TestGorillaMethodsChain(t *testing.T) {
	got := runLines("go", []string{
		`r := mux.NewRouter()`,
		`r.HandleFunc("/users", h).Methods("GET")`,
		`r.HandleFunc("/orders", h).`,
		`    Methods("POST", "PUT")`,
		`r.HandleFunc("/legacy", h)`,
	})
	wantRoutes(t, got,
		"GET\t/users\tf.go:2\tgo",
		"POST\t/orders\tf.go:3\tgo",
		"PUT\t/orders\tf.go:3\tgo",
		// The chain never arrives, so the row is kept as ANY rather than lost.
		"ANY\t/legacy\tf.go:5\tgo",
	)
}

// ---------------------------------------------------------------------------
// Nested type declarations must not reset the enclosing prefix.
//
// A controller declaring a DTO/enum/companion object inside its body is ordinary code. The
// old rule treated ANY `class|interface|enum|object` token as "a new top-level class" and
// cleared the class prefix, so every method after the nested type lost its namespace —
// `/api/list` silently became `/list`, and `/list` is a path that does not exist.
// ---------------------------------------------------------------------------

func TestJavaNestedTypesKeepEnclosingPrefix(t *testing.T) {
	got := runLines("java", []string{
		`@RestController`,
		`@RequestMapping("/api")`,
		"public class A {",
		"  public static class Dto { String x; }",
		"  enum Status { OK, FAIL }",
		"  interface Projection {}",
		`  @GetMapping("/list")`,
		"  public List<String> list() { if (true) { return null; } return null; }",
		"}",
	})
	wantRoutes(t, got, "GET\t/api/list\tf.java:7\tspring")
	wantNoRoute(t, got, "\t/list\t")
}

func TestKotlinCompanionObjectKeepsEnclosingPrefix(t *testing.T) {
	got := runLines("java", []string{
		`@RestController`,
		`@RequestMapping("/api")`,
		"class A {",
		"  companion object Factory {",
		`    const val V = "/x"`,
		"  }",
		`  @GetMapping("/list")`,
		"  fun list(): List<String> = emptyList()",
		"}",
	})
	wantRoutes(t, got, "GET\t/api/list\tf.java:7\tspring")
}

// A nested type whose mapping cannot be resolved must not become a route either: emitting it
// would invent a path for a type that serves nothing.
func TestJavaNestedTypeAnnotationIsNotARoute(t *testing.T) {
	got := runLines("java", []string{
		`@RequestMapping("/api")`,
		"public class A {",
		`  @RequestMapping("/dto")`,
		"  static class Dto {}",
		`  @GetMapping("/list")`,
		"  public void list() {}",
		"}",
	})
	wantRoutes(t, got, "GET\t/api/list\tf.java:5\tspring")
	wantNoRoute(t, got, "ANY\t/dto")
}

func TestCsNestedTypeKeepsControllerPrefix(t *testing.T) {
	got := runFile("cs", "Controllers/UsersController.cs", []string{
		"namespace Api.Controllers {",
		`[Route("api/[controller]")]`,
		"public class UsersController : ControllerBase {",
		"    public class Dto { public int Id { get; set; } }",
		`    [HttpGet("{id}")]`,
		"    public IActionResult Get(int id) { return Ok(); }",
		"}",
		"}",
	})
	wantRoutes(t, got, "GET\t/api/Users/{id}\tControllers/UsersController.cs:5\tdotnet")
	wantNoRoute(t, got, "\t/{id}\t")
}

// ---------------------------------------------------------------------------
// PHP: wrapped chains and commented-out routes.
// ---------------------------------------------------------------------------

// Laravel's PSR-12 style wraps long chains onto the next line. Reading only the call line
// ignored `->only()`, so a 2-interface resource was recorded as all 8 — six paths that do not
// exist and therefore can never be covered, which makes 100% reconciliation unreachable.
func TestPHPPWrappedResourceChainHonoursOnly(t *testing.T) {
	got := runLines("php", []string{
		`<?php`,
		`Route::resource('users', UserController::class)`,
		`    ->only(['index', 'show']);`,
	})
	wantRoutes(t, got,
		"GET\t/users\tf.php:2\tphp",
		"GET\t/users/{user}\tf.php:2\tphp",
	)
	if n := ExpectedRoutes(got); n != 2 {
		t.Fatalf("expected 2 distinct interfaces, got %d\n--- got ---\n%s", n, strings.Join(got, "\n"))
	}
}

func TestPHPWrappedResourceChainHonoursExcept(t *testing.T) {
	got := runLines("php", []string{
		`<?php`,
		`Route::prefix('admin')->group(function () {`,
		`    Route::resource('users', UserController::class)`,
		`        ->except(['create', 'edit']);`,
		`});`,
	})
	// The group prefix must survive the buffering: it belongs to the call line, not to the
	// chain line.
	wantRoutes(t, got,
		"GET\t/admin/users\tf.php:3\tphp",
		"GET\t/admin/users/{user}\tf.php:3\tphp",
		"DELETE\t/admin/users/{user}\tf.php:3\tphp",
	)
	if n := ExpectedRoutes(got); n != 6 {
		t.Fatalf("expected 6 distinct interfaces, got %d\n--- got ---\n%s", n, strings.Join(got, "\n"))
	}
}

// A resource inside a `/* ... */` block is not an interface. The `/*` line is not code, so the
// comment state machine was never advanced and every continuation line was scanned as live
// PHP.
func TestPHPBlockCommentRoutesIgnored(t *testing.T) {
	got := runLines("php", []string{
		`<?php`,
		`/*`,
		`Route::get('/dead', 'X@y');`,
		`*/`,
		`Route::get('/alive', 'X@y');`,
	})
	wantRoutes(t, got, "GET\t/alive\tf.php:5\tphp")
	wantNoRoute(t, got, "/dead")
}

// A nested resource name pluralises only its LAST segment.
func TestPHPNestedResourceMemberPlaceholder(t *testing.T) {
	got := runLines("php", []string{
		`<?php`,
		`Route::resource('admin/users', AdminUserController::class);`,
	})
	wantRoutes(t, got, "GET\t/admin/users/{user}\tf.php:2\tphp")
	wantNoRoute(t, got, "{admin/user}")
}

// ---------------------------------------------------------------------------
// Rails: `end` is not always alone on its line.
// ---------------------------------------------------------------------------

func TestRailsInlineBlockEnd(t *testing.T) {
	got := runFile("rb", "config/routes.rb", []string{
		`namespace :admin do resources :users end`,
		`get '/health', to: 'health#show'`,
	})
	wantRoutes(t, got, "GET\t/health\tconfig/routes.rb:2\trails")
	// The scope opened and closed on line 1: its prefix must not reach line 2.
	wantNoRoute(t, got, "/users/:user_id/health")
}

// The multi-line spelling must keep working: the fix widens the rule, it does not replace it.
func TestRailsBlockEndAcrossLines(t *testing.T) {
	got := runFile("rb", "config/routes.rb", []string{
		`namespace :admin do`,
		`  resources :users`,
		`end`,
		`get '/health', to: 'health#show'`,
	})
	wantRoutes(t, got, "GET\t/health\tconfig/routes.rb:4\trails")
}

// ---------------------------------------------------------------------------
// chi: a router passed in as a parameter.
// ---------------------------------------------------------------------------

// `func Routes(r chi.Router)` is chi's documented way to split a router across packages.
// Requiring a same-file `chi.NewRouter()` made the whole file contribute zero routes while
// INDEX.md still reported a complete map — the worst possible failure mode.
func TestChiRouterParameterReceiver(t *testing.T) {
	got := runLines("go", []string{
		`package routes`,
		`import "github.com/go-chi/chi/v5"`,
		`func Mount(r chi.Router) {`,
		`	r.Get("/users", h)`,
		`}`,
	})
	wantRoutes(t, got, "GET\t/users\tf.go:4\tgo")
}

// An outbound call on a non-router receiver must stay out of the map.
func TestChiNonRouterReceiverIgnored(t *testing.T) {
	got := runLines("go", []string{
		`func f(c *http.Client) {`,
		`	c.Get("https://example.com/x")`,
		`}`,
	})
	wantNoRoute(t, got, "/x")
}

// The line that ends a wrapped chain can also close the enclosing group (`});`), so the
// depth has to advance on the buffered path as well: skipping it would leave the group open
// and prefix every route after it.
func TestPHPWrappedChainClosingGroup(t *testing.T) {
	got := runLines("php", []string{
		`<?php`,
		`Route::prefix('admin')->group(function () {`,
		`    Route::resource('users', UserController::class)`,
		`        ->only(['index'])`,
		`});`,
		`Route::get('/health', 'H@show');`,
	})
	wantRoutes(t, got,
		"GET\t/admin/users\tf.php:3\tphp",
		"GET\t/health\tf.php:6\tphp",
	)
	wantNoRoute(t, got, "/admin/health")
}
