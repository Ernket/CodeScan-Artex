package srcindex

import (
	"fmt"
	"regexp"
	"strings"
)

// Rule families: a "candidate surface" for each language. These are deliberately
// generous — a false positive costs one Grep, a missing route costs a whole
// untested interface. Every match keeps its file:line so the agent can verify.

// ---------------------------------------------------------------- routes ----

var (
	// Java / Kotlin annotations. The verb comes from the annotation name; for
	// @RequestMapping the verb is read from method=RequestMethod.X when present.
	reJavaRoute = regexp.MustCompile(`@(RequestMapping|GetMapping|PostMapping|PutMapping|DeleteMapping|PatchMapping)\s*\(?([^)]*)`)
	reJavaPath  = regexp.MustCompile(`@Path\s*\(\s*"([^"]*)"`)
	reQuoted    = regexp.MustCompile(`"([^"]*)"`)
	reReqMethod = regexp.MustCompile(`RequestMethod\.([A-Z]+)`)
	// The path attribute, preferred over "first quoted string": in
	// @GetMapping(produces = "application/json", value = "/c") the first string is the
	// content type, and that wrong value would occupy a routes.txt row (inflating the
	// denominator while losing the real path).
	rePathAttr = regexp.MustCompile(`(?:value|path)\s*=\s*\{?\s*"([^"]*)"`)

	// Express/Koa/Fastify/Nest-style JS. Also covers `app.use('/x', ...)` routers.
	// NOTE: no single-letter aliases. `r.get('/key')` on a Map/Set looked like a route and
	// inflated the reconciliation denominator with things that are not interfaces.
	reJSRoute = regexp.MustCompile("(?:^|[^\\w.])(?:router|app|server|api|fastify)\\.(get|post|put|patch|delete|all|use|route)\\s*\\(\\s*[`'\"]([^`'\"]+)[`'\"]")

	// Flask/FastAPI/Django-ish Python decorators.
	rePyRoute = regexp.MustCompile(`@(?:app|router|bp|blueprint|api)\s*\.\s*(get|post|put|patch|delete|route|websocket)\s*\(\s*['"]([^'"]+)['"]`)

	// Go net/http + chi/gin/echo style registration.
	reGoRoute = regexp.MustCompile(`\.(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|HandleFunc|Handle)\s*\(\s*"([^"]+)"`)

	// PHP Laravel.
	rePHPRoute = regexp.MustCompile(`Route::(get|post|put|patch|delete|any|match)\s*\(\s*['"]([^'"]+)['"]`)

	// Ruby on Rails.
	reRBRoute = regexp.MustCompile(`^\s*(get|post|put|patch|delete)\s+['"]([^'"]+)['"]`)
)

// ------------------------------------------------------------------ auth ----

type authRule struct {
	kind string
	re   *regexp.Regexp
}

var authRules = []authRule{
	// Spring Security / JSR-250 / Shiro
	{"java-annotation", regexp.MustCompile(`@(PreAuthorize|PostAuthorize|Secured|RequiresPermissions|RequiresRoles|RequiresAuthentication|RolesAllowed|PermitAll|DenyAll|Anonymous)\b`)},
	{"spring-expr", regexp.MustCompile(`\b(hasRole|hasAnyRole|hasAuthority|hasAnyAuthority|permitAll|isAuthenticated|isAnonymous)\s*\(`)},
	// 自研鉴权工具类 / 拦截器（中文审计里最常见的一类）
	{"custom-guard", regexp.MustCompile(`\b(AuthUtil|AuthUtils|SecurityUtil|SecurityUtils|PermissionUtil|TokenUtil|JwtUtil|LoginHelper|SessionUtil|checkPermission|checkLogin|assertAdmin|requireAdmin|requireLogin|requireAuth)\b`)},
	// 中间件 / 过滤器 / 拦截器注册
	{"middleware", regexp.MustCompile(`\b(addInterceptor|addFilter|UseMiddleware|UseAuthentication|UseAuthorization|ExpressMiddleware|@UseGuards|canActivate)\b`)},
	// Node
	{"node-guard", regexp.MustCompile(`\b(requireAuth|isAuthenticated|ensureLoggedIn|passport\.authenticate|verifyToken|checkAuth|authorize|requireRole)\b`)},
	// Python
	{"py-guard", regexp.MustCompile(`@(login_required|permission_required|requires_auth|jwt_required|roles_required)\b|\b(Depends|current_user|is_authenticated)\b`)},
	// Go
	{"go-guard", regexp.MustCompile(`\b(RequireAuth|AuthMiddleware|JWTMiddleware|ValidateToken|MustLogin|RequireRole)\b`)},
}

// ----------------------------------------------------------------- sinks ----

type sinkRule struct {
	name string
	re   *regexp.Regexp
}

// sinkRules is ordered most-specific-first; the first matching rule names the hit.
//
// `command` MUST come before `expression`: expression used to include a loose
// `exec\s*\(`, so `Runtime.getRuntime().exec(cmd)` was classified as "expression" and the
// `command` bucket stayed almost empty — an agent scanning sinks.txt by category then
// misses every command-execution site.
var sinkRules = []sinkRule{
	{"deserialization", regexp.MustCompile(`\b(ObjectInputStream|readObject\s*\(|XMLDecoder|XStream|ObjectMapper\.enableDefaultTyping|yaml\.load\s*\(|pickle\.loads?\s*\(|unserialize\s*\()`)},
	{"command", regexp.MustCompile(`\b(Runtime\.getRuntime\s*\(\s*\)\s*\.\s*exec|ProcessBuilder|execSync|child_process|subprocess\.(run|call|Popen|check_output)|os\.system|os\.popen|exec\.Command)\b`)},
	{"expression", regexp.MustCompile(`\b(SpelExpressionParser|ExpressionParser|ScriptEngineManager|ScriptEngine|OGNL|MVEL|eval\s*\(|new\s+Function\s*\()`)},
	{"xxe", regexp.MustCompile(`\b(DocumentBuilderFactory|SAXParserFactory|XMLReader|XMLInputFactory|SAXReader|TransformerFactory)\b`)},
	{"sql", regexp.MustCompile(`\b(createNativeQuery|createQuery|executeQuery|executeUpdate|\w*Statement\b|\.raw\s*\(|\$queryRawUnsafe|queryRawUnsafe|cursor\.execute|db\.Query|db\.Exec|sequelize\.query)\b`)},
	{"file", regexp.MustCompile(`\b(Files\.(read|write|copy|move|newInputStream)|FileInputStream|FileOutputStream|FileReader|RandomAccessFile|os\.Open|os\.Create|fs\.readFile|fs\.writeFile|send_file|openFileOutput)\b`)},
	{"template", regexp.MustCompile(`\b(render_template_string|Template\.fromString|new\s+Template\s*\(|innerHTML|dangerouslySetInnerHTML|document\.write)\b`)},
	{"include", regexp.MustCompile(`\b(include\s*\(|include_once|require_once|importlib|Class\.forName)\b`)},
	{"ssrf", regexp.MustCompile(`\b(new\s+URL\s*\(|HttpClient|RestTemplate|OkHttpClient|requests\.(get|post)|httpx\.(get|post)|axios\.(get|post)|fetch\s*\()`)},
	{"ldap-path", regexp.MustCompile(`\b(LdapContext|InitialDirContext|Paths\.get|path\.join|filepath\.Join)\b`)},
}

const maxCodeSnippet = 160

// scanLine runs every rule family that applies to lang over one line.
func scanLine(lang, rel string, lineNo int, line string, w *collector) {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return
	}
	// Comments and imports are not code: an `import ...PermissionUtil;` or a
	// `# TODO checkPermission()` comment would otherwise be recorded as an
	// authorization point, systematically inflating the permission surface (an agent
	// that trusts auth.txt would think the endpoint is guarded).
	codeOnly := !isCommentOrImport(trimmed)
	loc := fmt.Sprintf("%s:%d", rel, lineNo)

	if codeOnly {
		switch lang {
		case "java", "jsp":
			scanJavaRoutes(rel, loc, line, w)
		}
		switch lang {
		case "js", "ts":
			scanJSRoutes(rel, loc, line, w)
		case "py":
			scanPyRoutes(rel, loc, line, w)
		case "go":
			scanGoRoutes(rel, loc, line, w)
		case "php":
			scanPHPRoutes(rel, loc, line, w)
		case "rb":
			scanRBRoutes(rel, loc, line, w)
		}
		scanAuth(rel, loc, line, w)
	}
	scanSinks(rel, loc, line, w)
}

// isCommentOrImport reports whether a trimmed line is a comment or an import. Sinks are
// still scanned on such lines (a commented-out SQL call is worth knowing about when the
// agent reads sinks.txt), but auth markers and routes are not.
func isCommentOrImport(line string) bool {
	switch {
	case strings.HasPrefix(line, "//"), strings.HasPrefix(line, "#"),
		strings.HasPrefix(line, "/*"), strings.HasPrefix(line, "*"),
		strings.HasPrefix(line, "--"), strings.HasPrefix(line, "<!--"):
		return true
	case strings.HasPrefix(line, "import "), strings.HasPrefix(line, "package "),
		strings.HasPrefix(line, "from "), strings.HasPrefix(line, "require("),
		strings.HasPrefix(line, "using "), strings.HasPrefix(line, "use "):
		return true
	}
	return false
}

func scanJavaRoutes(rel, loc, line string, w *collector) {
	if m := reJavaRoute.FindStringSubmatch(line); m != nil {
		verb := strings.ToUpper(strings.TrimSuffix(m[1], "Mapping"))
		args := m[2]
		if verb == "REQUEST" {
			verb = "ANY"
			if vm := reReqMethod.FindStringSubmatch(line); vm != nil {
				verb = vm[1]
			}
		}
		p := ""
		if pa := rePathAttr.FindStringSubmatch(args); pa != nil {
			p = pa[1] // value=/path= wins over any other string literal
		} else if q := reQuoted.FindStringSubmatch(args); q != nil {
			p = q[1]
		}
		if p == "" {
			p = "(见注解/类级前缀)"
		}
		w.add(&w.routes, "routes", fmt.Sprintf("%s\t%s\t%s\tspring", verb, p, loc))
	}
	if m := reJavaPath.FindStringSubmatch(line); m != nil {
		w.add(&w.routes, "routes", fmt.Sprintf("ANY\t%s\t%s\tjaxrs", m[1], loc))
	}
}

// verbFromRouteName normalizes framework spellings to an HTTP verb, mapping the
// ones that are not verb-specific (router.use mounts, @app.route, Route::any) to ANY.
func verbFromRouteName(s string) string {
	v := strings.ToUpper(s)
	switch v {
	case "USE", "ROUTE", "ALL", "ANY", "MATCH":
		return "ANY"
	}
	return v
}

func scanJSRoutes(rel, loc, line string, w *collector) {
	if m := reJSRoute.FindStringSubmatch(line); m != nil {
		w.add(&w.routes, "routes", fmt.Sprintf("%s\t%s\t%s\tnode", verbFromRouteName(m[1]), m[2], loc))
	}
}

func scanPyRoutes(rel, loc, line string, w *collector) {
	if m := rePyRoute.FindStringSubmatch(line); m != nil {
		w.add(&w.routes, "routes", fmt.Sprintf("%s\t%s\t%s\tpython", verbFromRouteName(m[1]), m[2], loc))
	}
}

func scanGoRoutes(rel, loc, line string, w *collector) {
	if m := reGoRoute.FindStringSubmatch(line); m != nil {
		verb := strings.ToUpper(m[1])
		if verb == "HANDLEFUNC" || verb == "HANDLE" {
			verb = "ANY"
		}
		w.add(&w.routes, "routes", fmt.Sprintf("%s\t%s\t%s\tgo", verb, m[2], loc))
	}
}

func scanPHPRoutes(rel, loc, line string, w *collector) {
	if m := rePHPRoute.FindStringSubmatch(line); m != nil {
		w.add(&w.routes, "routes", fmt.Sprintf("%s\t%s\t%s\tphp", verbFromRouteName(m[1]), m[2], loc))
	}
}

func scanRBRoutes(rel, loc, line string, w *collector) {
	if m := reRBRoute.FindStringSubmatch(line); m != nil {
		w.add(&w.routes, "routes", fmt.Sprintf("%s\t%s\t%s\trails", verbFromRouteName(m[1]), m[2], loc))
	}
}

func scanAuth(rel, loc, line string, w *collector) {
	for _, r := range authRules {
		if m := r.re.FindString(line); m != "" {
			w.add(&w.auths, "auth", fmt.Sprintf("%s\t%s\t%s", r.kind, m, loc))
			return // one auth record per line is enough
		}
	}
}

func scanSinks(rel, loc, line string, w *collector) {
	for _, r := range sinkRules {
		if m := r.re.FindString(line); m != "" {
			code := strings.TrimSpace(line)
			if len(code) > maxCodeSnippet {
				code = code[:maxCodeSnippet] + "…"
			}
			// Tabs would break the TSV record; the code column is the only free text.
			code = strings.ReplaceAll(code, "\t", " ")
			w.add(&w.sinks, "sinks", fmt.Sprintf("%s\t%s\t%s", r.name, loc, code))
			return // first (most specific) sink rule wins
		}
	}
}
