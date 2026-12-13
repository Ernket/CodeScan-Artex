package srcindex

import (
	"fmt"
	"path"
	"regexp"
	"slices"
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
	reReqMethod = regexp.MustCompile(`RequestMethod\.([A-Z]+)`)
	// A named-attribute argument list, e.g. `produces = "application/json"`,
	// `method = RequestMethod.POST`. None of these is a path, so the annotation's path
	// is legitimately "" (the class prefix is the whole path).
	reNamedAttr = regexp.MustCompile(`^\s*[A-Za-z_$][A-Za-z0-9_$]*\s*=[^=]`)

	// A type declaration. Reaching one means the path annotation we were holding back
	// was the class-level prefix, not an interface.
	reClassDecl = regexp.MustCompile(`\b(class|interface|enum|object)\s+[A-Za-z_$]`)

	// A bare annotation line with no argument list, e.g. `@Override` or
	// `@ApiIgnore @Deprecated`. Anything longer than this (a return type, a `{`) is a
	// declaration, not an annotation.
	reAnnotationBare = regexp.MustCompile(`^@[A-Za-z_$][A-Za-z0-9_$.]*(\s+@[A-Za-z_$][A-Za-z0-9_$.]*)*$`)

	// An annotation that opens its argument list immediately: `@GetMapping(`,
	// `@org.springframework...RequestMapping(`. Used to detect an annotation whose args
	// continue on the next line.
	reAnnotationOpener = regexp.MustCompile(`^@[A-Za-z_$][A-Za-z0-9_$.]*\s*\(`)

	// Laravel route groups. `Route::prefix('admin')->group(...)` and
	// `Route::group(['prefix' => 'admin'], ...)` are the two spellings that put a
	// segment in front of every route inside them.
	rePHPGroupOpen   = regexp.MustCompile(`(?:Route::group\s*\(|->group\s*\()`)
	rePHPPrefixChain = regexp.MustCompile(`(?:Route::|->)prefix\s*\(\s*['"]([^'"]*)['"]`)
	rePHPGroupArr    = regexp.MustCompile(`['"]prefix['"]\s*=>\s*['"]([^'"]*)['"]`)

	// Express/Koa/Fastify regisration. `api` is deliberately absent: axios instances are
	// routinely named `api`, and `api.get('/user/1')` is a client call, not an interface.
	// `use` is a mount, not an endpoint — the caller marks it MOUNT so it never enters the
	// reconciliation denominator.
	reJSRoute = regexp.MustCompile("(?:^|[^\\w.])(router|app|server|fastify)\\.(get|post|put|patch|delete|all|use|route)\\s*\\(\\s*[`'\"]([^`'\"]+)[`'\"]")
	// Same-file mounts: `app.use('/api', router)` prefixes every `router.get(...)` below it.
	// Cross-file mounts still cannot be resolved (the mount and the router live in different
	// files), which INDEX.md tells the agent about.
	reJSMount = regexp.MustCompile("(?:^|[^\\w.])(router|app|server)\\.use\\s*\\(\\s*[`'\"]([^`'\"]+)[`'\"]\\s*,\\s*([A-Za-z_$][\\w$]*)")

	// NestJS decorators. The class decorator is a path prefix; method decorators are the
	// interfaces. Both take an optional positional path (`@Get(':id')`) or `path:`.
	reNestController = regexp.MustCompile(`@Controller\s*\(([^)]*)\)`)
	reNestRoute      = regexp.MustCompile(`@(Get|Post|Put|Patch|Delete|Head|Options|All)\s*\(([^)]*)\)`)
	reNestPathKw     = regexp.MustCompile(`\bpath\s*:\s*['"]([^'"]+)['"]`)
	reJSChain        = regexp.MustCompile(`\.(get|post|put|patch|delete)\s*\(`)
	// Object-form registration used by Hapi and Fastify:
	//   server.route({ method: 'GET', path: '/x', handler })
	//   fastify.route({ method: ['GET','POST'], url: '/x' })
	// The verb and path are usually on separate lines, so a single-line scanner sees neither.
	reJSRouteObj  = regexp.MustCompile(`\b(router|app|server|fastify|hapi)\s*\.\s*route\s*\(\s*\{`)
	reJSMethodKey = regexp.MustCompile(`\bmethod\s*:\s*(\[[^\]]*\]|['"][^'"]*['"])`)
	reJSUrlKey    = regexp.MustCompile(`\b(?:url|path)\s*:\s*['"]([^'"]+)['"]`)

	// Flask/FastAPI decorators. The receiver is captured rather than matched against a
	// fixed alias list so `url_prefix=` / `prefix=` declared on that object can be applied.
	rePyRoute = regexp.MustCompile(`@([A-Za-z_]\w*)\s*\.\s*(get|post|put|patch|delete|route|websocket)\s*\(\s*['"]([^'"]+)['"]`)
	// Blueprint / APIRouter definitions carry the mount prefix that every decorator below
	// inherits. Without it `/x` is emitted where the real path is `/api/x`.
	rePyRouterDef = regexp.MustCompile(`([A-Za-z_]\w*)\s*=\s*(?:Blueprint|APIRouter)\s*\(([^)]*)\)`)
	rePyPrefixKw  = regexp.MustCompile(`(?:url_prefix|prefix)\s*=\s*['"]([^'"]+)['"]`)
	rePyMethods   = regexp.MustCompile(`methods\s*=\s*\[([^\]]*)\]`)
	rePyStrLit    = regexp.MustCompile(`['"]([A-Za-z]+)['"]`)

	// DRF routers. `router.register(r'users', ViewSet)` registers a list interface and a
	// detail interface; the verbs depend on the ViewSet class, so both are recorded as ANY
	// (a lower bound) rather than inventing GET/POST/PUT/PATCH/DELETE the view may not serve.
	// The receiver is proven by a DefaultRouter/SimpleRouter assignment, or by containing
	// "router" — that keeps `admin.site.register(Model, Admin)` out.
	rePyDRFRouterDef = regexp.MustCompile(`\b([A-Za-z_]\w*)\s*=\s*(?:DefaultRouter|SimpleRouter)\s*\(`)
	rePyDRFRegister  = regexp.MustCompile(`\b([A-Za-z_]\w*)\.register\s*\(\s*r?['"]([^'"]+)['"]`)

	// Django URLconf. `path()/re_path()/url()` only appear in urls.py-style modules, so the
	// scanner is gated by file name (see isDjangoURLFile); otherwise every helper named
	// `path(` in any Python file would become a route.
	reDjangoRoute = regexp.MustCompile(`\b(?:path|re_path|url)\s*\(\s*r?['"]([^'"]+)['"]\s*,`)
	reDjangoNamed = regexp.MustCompile(`\(\?P<([A-Za-z_]\w*)>[^)]+\)`)

	// Go net/http + gin/echo (all-caps verbs) and chi (`r.Get`, mixed case). The mixed-case
	// form is only accepted for receivers proven to be routers in this file: `client.Get`
	// is an outbound HTTP call and must not become a route.
	reGoRoute      = regexp.MustCompile(`\b([A-Za-z_]\w*)\.(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|HandleFunc|Handle)\s*\(\s*"([^"]+)"`)
	reGoRouteMixed = regexp.MustCompile(`\b([A-Za-z_]\w*)\.(Get|Post|Put|Patch|Delete|Head|Options)\s*\(\s*"([^"]+)"`)
	reGoRouterDef  = regexp.MustCompile(`\b([A-Za-z_]\w*)\s*:?=\s*(?:chi\.NewRouter|http\.NewServeMux|gin\.(?:New|Default)|echo\.New|fiber\.New|mux\.NewRouter)\s*\(`)
	reGoGroupDef   = regexp.MustCompile(`\b([A-Za-z_]\w*)\s*:?=\s*([A-Za-z_]\w*)\.Group\s*\(\s*"([^"]+)"`)
	// Router types as parameters and fields. `func Routes(r chi.Router)` is how chi splits a
	// router across packages; `mux.Router`/`echo.Echo`/`gin.Engine` fields appear the same
	// way. Any value of these types IS a router, so proving the receiver is safe here.
	reGoRouterParam = regexp.MustCompile(`\b([A-Za-z_]\w*)\s+(?:chi\.Router|\*?mux\.Router|echo\.Echo|\*?gin\.Engine|fiber\.Router)\b`)
	// gorilla/mux declares the verb in a chained call, often on the next line:
	//   r.HandleFunc("/users", h).
	//       Methods("GET", "POST")
	// Without the chain the registration degrades to ANY, which hides the verb from the map.
	reGoMethods = regexp.MustCompile(`\.Methods\s*\(([^)]*)\)`)
	// When the dot sits at the end of the previous line, the continuation starts with
	// `Methods(...)` and has no leading dot of its own.
	reGoMethodsBare = regexp.MustCompile(`^\s*Methods\s*\(([^)]*)\)`)
	reGoPath        = regexp.MustCompile(`\b([A-Za-z_]\w*)\.Path\s*\(\s*"([^"]+)"`)

	// PHP Laravel.
	rePHPRoute = regexp.MustCompile(`Route::(get|post|put|patch|delete|any)\s*\(\s*['"]([^'"]+)['"]`)
	rePHPMatch = regexp.MustCompile(`Route::match\s*\(\s*\[([^\]]*)\]\s*,\s*['"]([^'"]+)['"]`)
	// Laravel resource macros register a whole REST surface with one line. Without expansion
	// the entire CRUD block is invisible to the route denominator.
	rePHPResource = regexp.MustCompile(`Route::(resource|apiResource)\s*\(\s*['"]([^'"]+)['"]`)
	rePHPOnly     = regexp.MustCompile(`->only\s*\(([^)]*)\)`)
	rePHPExcept   = regexp.MustCompile(`->except\s*\(([^)]*)\)`)
	// Symfony (PHP 8) attribute routes: class-level is a prefix, method-level is an interface.
	rePHPSymfonyAttr = regexp.MustCompile(`#\[\s*\\?Route\s*\(([^)]*)\)\s*\]`)
	rePHPSymfonyPath = regexp.MustCompile(`\bpath\s*:\s*['"]([^'"]+)['"]`)
	// Both Symfony attributes (`methods:`) and annotation docblocks (`methods=`) declare verbs.
	rePHPMethodsKw = regexp.MustCompile(`\bmethods\s*[:=]`)
	rePHPClassDecl = regexp.MustCompile(`\b(?:class|interface|trait|enum)\s+[A-Za-z_]\w*`)

	// Symfony annotation routes (PHP 7 style) live in docblocks, so they are scanned on
	// comment lines: `* @Route("/api/users", methods={"GET","POST"})`. `@Method({"GET"})`
	// is a separate annotation that carries the verb for the `@Route` next to it.
	rePHPDocRoute  = regexp.MustCompile(`@Route\s*\(([^)]*)\)`)
	rePHPDocPath   = regexp.MustCompile(`\bpath\s*[:=]\s*['"]([^'"]+)['"]`)
	rePHPDocMethod = regexp.MustCompile(`@Method\s*\(([^)]*)\)`)

	// Slim / Lumen / FastRoute register routes on an object (`$app->get(...)`,
	// `$router->group([...], ...)`, `$r->addRoute('GET', '/x', ...)`). Only allowlisted
	// receiver names count, and the path must start with "/", so `$client->get('/url')`
	// and `$r->get('cache-key')` are not mistaken for server routes.
	rePHPSlimRoute = regexp.MustCompile(`\$([A-Za-z_]\w*)\s*->\s*(get|post|put|patch|delete|options|any)\s*\(\s*['"](/[^'"]*)['"]`)
	rePHPSlimMap   = regexp.MustCompile(`\$([A-Za-z_]\w*)\s*->\s*(?:map|addRoute)\s*\(\s*(\[[^\]]*\]|['"][^'"]*['"])\s*,\s*['"](/[^'"]*)['"]`)
	rePHPSlimGroup = regexp.MustCompile(`\$([A-Za-z_]\w*)\s*->\s*group\s*\(\s*['"]([^'"]+)['"]`)

	// Ruby on Rails. `resources` is a macro that registers a whole set of interfaces, and
	// namespace/scope put a prefix on everything inside a block.
	reRBRoute     = regexp.MustCompile(`^\s*(get|post|put|patch|delete)\s+['"]([^'"]+)['"]`)
	reRBResource  = regexp.MustCompile(`^\s*(resources?)\s+:([A-Za-z_]\w*)(.*)$`)
	reRBNamespace = regexp.MustCompile(`^\s*namespace\s+:([A-Za-z_]\w*)\s*(?:,.*)?\bdo\b`)
	reRBScope     = regexp.MustCompile(`^\s*scope\s+(?:path:\s*)?['"]([^'"]+)['"].*\bdo\b`)
	reRBRoot      = regexp.MustCompile(`^\s*root\s+['"][^'"]+['"]`)
	reRBPathOpt   = regexp.MustCompile(`\bpath\s*:\s*['"]([^'"]+)['"]`)
	reRBOnly      = regexp.MustCompile(`\bonly\s*:\s*(?:\[([^\]]*)\]|%i\[([^\]]*)\])`)
	reRBExcept    = regexp.MustCompile(`\bexcept\s*:\s*(?:\[([^\]]*)\]|%i\[([^\]]*)\])`)
	reRBSymbol    = regexp.MustCompile(`[A-Za-z_]\w*`)
	reRBDo        = regexp.MustCompile(`\bdo\b`)
	// `end` tokenizes as a word; a later `end` only closes when the line opened a block.
	reRBEndTok  = regexp.MustCompile(`\bend\b`)
	reRBEndLead = regexp.MustCompile(`^end\b`)

	// Spring WebFlux functional routes: RouterFunctions.route().GET("/x", handler) and
	// RequestPredicates.GET("/x"). Uppercase method names make this distinct from the
	// lowercase client calls (`restTemplate.getForObject`).
	reJavaFunctional = regexp.MustCompile(`\.(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s*\(\s*"([^"]+)"`)
	// Feign interfaces carry @GetMapping/@RequestMapping too, but they describe an outbound
	// client, not an exposed endpoint. Counting them invents server routes that do not exist.
	reJavaFeign = regexp.MustCompile(`@FeignClient\b`)

	// C# / ASP.NET Core attribute routing and minimal APIs.
	reCsClass = regexp.MustCompile(`\bclass\s+([A-Za-z_]\w*)`)
	// `namespace Foo.Bar {` (block) or `namespace Foo.Bar;` (file-scoped). Block namespaces
	// put controllers at depth 1, so "top-level" cannot mean "depth 0" there.
	reCsNamespace = regexp.MustCompile(`^\s*namespace\s+[A-Za-z_]`)
	// The argument list is delimited by parentheses, not by the first `]`: templates such
	// as "api/[controller]" legitimately contain brackets.
	reCsRoute      = regexp.MustCompile(`\[\s*Route\b\s*(?:\(([^)]*)\))?\s*\]`)
	reCsHttp       = regexp.MustCompile(`\[\s*Http(Get|Post|Put|Patch|Delete|Head|Options)\b\s*(?:\(([^)]*)\))?\s*\]`)
	reCsMap        = regexp.MustCompile(`\b([A-Za-z_]\w*)\.Map(Get|Post|Put|Patch|Delete|Head|Options)\s*\(\s*"([^"]+)"`)
	reCsMapMethods = regexp.MustCompile(`\b([A-Za-z_]\w*)\.MapMethods\s*\(\s*"([^"]+)"\s*,\s*new\s*(?:string\s*)?\[\s*\]\s*\{([^}]*)\}`)
	reCsMapGroup   = regexp.MustCompile(`\b([A-Za-z_]\w*)\s*:?=\s*([A-Za-z_]\w*)\.MapGroup\s*\(\s*"([^"]+)"`)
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
//
// The `command` rule is language-agnostic on purpose, so the PHP/Ruby/C# spellings live in
// the same regex as the Java/Node/Python ones. `exec|system|popen|passthru` are guarded by
// `(?:^|[^.\w])` so the extremely common `re.exec(str)` / `obj.system(...)` call shapes do
// not turn every regex use into a command-execution site.
var sinkRules = []sinkRule{
	{"deserialization", regexp.MustCompile(`\b(ObjectInputStream|readObject\s*\(|XMLDecoder|XStream|ObjectMapper\.enableDefaultTyping|yaml\.load\s*\(|yaml\.unsafe_load|pickle\.loads?\s*\(|unserialize\s*\(|Marshal\.load|BinaryFormatter)`)},
	{"command", regexp.MustCompile(`\b(?:Runtime\.getRuntime\s*\(\s*\)\s*\.\s*exec|ProcessBuilder|Process\.Start|execSync|child_process|subprocess\.(?:run|call|Popen|check_output)|os\.system|os\.popen|exec\.Command|shell_exec|proc_open|pcntl_exec)\b|(?:^|[^.\w])(?:exec|system|popen|passthru)\s*\(`)},
	{"expression", regexp.MustCompile(`\b(SpelExpressionParser|ExpressionParser|ScriptEngineManager|ScriptEngine|OGNL|MVEL|eval\s*\(|new\s+Function\s*\(|create_function\s*\()`)},
	{"xxe", regexp.MustCompile(`\b(DocumentBuilderFactory|SAXParserFactory|XMLReader|XMLInputFactory|SAXReader|TransformerFactory)\b`)},
	{"sql", regexp.MustCompile(`\b(createNativeQuery|createQuery|executeQuery|executeUpdate|\w*Statement\b|\.raw\s*\(|\$queryRawUnsafe|queryRawUnsafe|cursor\.execute|db\.Query|db\.Exec|sequelize\.query)\b`)},
	{"file", regexp.MustCompile(`\b(Files\.(read|write|copy|move|newInputStream)|FileInputStream|FileOutputStream|FileReader|RandomAccessFile|os\.Open|os\.Create|fs\.readFile|fs\.writeFile|send_file|openFileOutput|file_get_contents|readfile|fopen|File\.(?:read|open|ReadAllText|ReadAllBytes|ReadAllLines|OpenRead))\b`)},
	{"template", regexp.MustCompile(`\b(render_template_string|Template\.fromString|new\s+Template\s*\(|innerHTML|dangerouslySetInnerHTML|document\.write)\b`)},
	// `include $file` (PHP) has no parentheses and is the usual shape of a dynamic include,
	// i.e. the LFI site. A literal `include 'x.php'` is intentionally not matched: it is not
	// a dangerous sink and matching every `include(` fills the list with autoloaders.
	{"include", regexp.MustCompile(`\b(include\s*\(|include_once|require_once|importlib|Class\.forName)\b|\b(?:include|require)(?:_once)?\s+\$`)},
	{"ssrf", regexp.MustCompile(`\b(new\s+URL\s*\(|HttpClient|RestTemplate|OkHttpClient|requests\.(get|post)|httpx\.(get|post)|axios\.(get|post)|fetch\s*\(|curl_exec|curl_init)`)},
	{"ldap-path", regexp.MustCompile(`\b(LdapContext|InitialDirContext|Paths\.get|path\.join|filepath\.Join)\b`)},
}

const maxCodeSnippet = 160

// fileState is the per-file context the line matchers need to reproduce a framework's
// scoping rules.
//
// Regex matching is scope-blind: it cannot see that a method-level @GetMapping inherits
// the class-level @RequestMapping, or that a Laravel route sits inside
// Route::prefix('admin')->group(...). Emitting the unscoped path is not a smaller
// answer, it is a WRONG one: `GET /{id}` from two different controllers is not a path
// any endpoint has, and the agent copies that column into an endpoint asset where
// (url, method) is the unique key — so two interfaces collapse into one id and one of
// them never gets audited while the coverage graph still looks complete.
type fileState struct {
	// javaPrefixes is the path list declared on the enclosing class. It is a list because
	// `@RequestMapping({"/api","/v2"})` really does register every method below under both
	// prefixes.
	javaPrefixes []string
	// javaPrefixUnknown is true when that class-level mapping named a constant we cannot
	// read (`@RequestMapping(ApiConst.ROOT)`). Emitting the method path alone would silently
	// drop a segment, and emitting the empty prefix would make two different controllers
	// written the same way produce identical rows — while the real paths differ.
	javaPrefixUnknown bool
	// javaPending holds a path annotation that may still turn out to be class-level.
	// It is resolved by the next significant line: a type declaration makes it the class
	// prefix (and emits no route), anything else makes it a method mapping.
	javaPending *javaAnn

	// javaBuf accumulates an annotation whose argument list spans several lines.
	//
	// Spring annotations with more than one attribute are routinely wrapped:
	//   @RequestMapping(
	//       value = "/api",
	//       produces = "application/json"
	//   )
	//   public class U {
	// Scanned line by line this is a bare `@RequestMapping(` (which means "the mapping
	// path IS the class prefix", so the two attribute lines are invisible), and the
	// controller's whole namespace is lost — every method ends up at `/x` instead of
	// `/api/x`. It is the same class of bug as the content-type fallback: a plausible
	// path that is not the real one, which then becomes an endpoint asset.
	javaBuf *javaBuf

	// javaVerb carries a JAX-RS method annotation (@GET/@POST) until the @Path it belongs
	// to is emitted. The two are adjacent lines in either order, and neither line alone
	// says both the verb and the path.
	javaVerb string
	// javaDepth is the brace depth in effect at the START of the current line. A type
	// declaration is only a class-prefix boundary at depth 0: Spring controllers routinely
	// declare nested DTOs, enums and Kotlin companion objects inside the class body, and
	// treating those as "a new class" wiped the enclosing @RequestMapping prefix for every
	// method that followed (`/api/list` degenerated to `/list`).
	javaDepth int
	// javaSkipClass is set for @FeignClient interfaces: their mappings are outbound calls.
	javaSkipClass    bool
	javaFeignPending bool

	// nestPrefixes is the path declared on the enclosing @Controller. Like Spring, it is a
	// prefix, not an interface; a method decorator with no path is the prefix itself.
	nestPrefixes []string
	nestPending  []string

	// jsMounts maps a router variable to the prefix it is mounted under in this file
	// (`app.use('/api', router)` → router: "/api").
	jsMounts map[string]string

	// C# attribute routing: [Route] above a class is a prefix, above a method it is an
	// interface. [controller] is substituted when the class name is known.
	csPrefixes    []string
	csPending     *csAnn
	csMapPrefixes map[string]string
	// csDepth is the brace depth at the start of the current line, and csNsDepth the depth
	// at which the body of a `namespace X { ... }` block begins. A controller is a
	// top-level type only when csDepth <= csNsDepth, so a nested DTO does not clear the
	// controller's [Route("api/[controller]")] prefix. A file-scoped namespace
	// (`namespace X;`) leaves csNsDepth at 0.
	csDepth   int
	csNsDepth int
	// cInBlockComment keeps braces inside `/* ... */` from drifting the depth counters.
	// Shared by the C-family scanners: one file has one language.
	cInBlockComment bool

	// pyPrefixes maps a Flask/FastAPI router object (`bp`, `router`, `api`) to the
	// url_prefix/prefix declared for it in this file.
	pyPrefixes map[string]string

	// goRouters holds receivers proven to be routers by an assignment in this file
	// (`r := chi.NewRouter()`). Mixed-case verbs are accepted only for these.
	goRouters map[string]bool
	// goPrefixes maps a group/router variable to the prefix it inherits
	// (`api := r.Group("/api")` → api: "/api").
	goPrefixes map[string]string

	// phpGroups is the stack of active Laravel route groups. depth is the brace depth in
	// effect when the group was opened; armed records whether its body brace has been seen
	// yet, because `->group(function ()` and the `{` are routinely on different lines.
	phpGroups []phpGroup
	// phpPendingPrefix holds a `prefix(...)` declared on an earlier line than the
	// `->group(...)` that consumes it — Laravel chains are split across lines in practice.
	phpPendingPrefix string
	braceDepth       int
	// phpInBlockComment keeps /* ... */ comments from changing the brace depth.
	phpInBlockComment bool
	// phpResPending is a `Route::resource(...)` whose `->only()/->except()` chain continues
	// on a later line. PSR-12 wraps long chains, and reading only the call line turned a
	// 2-interface resource into the full 8 (an unreachable denominator: 6 paths that can
	// never be covered because they do not exist).
	phpResPending *phpResCall

	// phpAttrPending is a Symfony class-level #[Route(...)] awaiting its `class` line.
	phpAttrPending *phpAttr
	phpAttrPrefix  string

	// phpDocPending is a Symfony docblock `@Route(...)` awaiting the declaration that tells
	// us whether it is a class prefix or a method interface (annotations predate PHP 8
	// attributes and are still the dominant style in existing Symfony projects).
	phpDocPending *phpAttr
	// phpDocVerbs carries a `@Method({"GET"})` seen BEFORE the `@Route` in the same docblock.
	phpDocVerbs []string

	// pyRouters holds DRF router objects proven by `router = DefaultRouter()`/`SimpleRouter()`
	// in this file. `.register(prefix, viewset)` on one of them is two whole REST interfaces,
	// while `admin.site.register(...)` is not a route at all.
	pyRouters map[string]bool

	// jsObj is an in-progress `fastify.route({...})` / `server.route({...})` object. The verb
	// and path sit on separate lines, so a line scanner would see neither together.
	jsObj *jsObjBuf

	// goPending is a gorilla/mux `HandleFunc("/x", h)` whose verb is declared by a
	// `.Methods("GET")` call on a following line. Holding it back is what upgrades it from
	// ANY to a real interface; if the chain never arrives it is flushed as ANY at file end.
	goPending    *goPendingRoute
	goPendingAge int

	// rbScopes is the stack of Rails namespace/scope/resources blocks. Rails routing is
	// block-based, so the prefix is not visible on the route line itself.
	rbScopes []rbScope
	rbDepth  int
}

// jsObjBuf accumulates a multi-line route object until its braces close.
type jsObjBuf struct {
	text  string
	loc   string
	depth int
	lines int
}

// goPendingRoute is one gorilla/mux registration waiting for its `.Methods(...)` chain.
// path already carries any group prefix.
type goPendingRoute struct {
	path string
	loc  string
}

// csAnn is one C# [Route(...)] waiting to be classified as a class prefix or a method
// interface. loc is the attribute's own line.
type csAnn struct {
	paths []string
	loc   string
}

// phpAttr is one Symfony #[Route(...)] waiting to be classified as a class prefix or a
// method interface. loc is the attribute's own line, which is where the agent jumps to.
type phpAttr struct {
	paths []string
	verbs []string
	loc   string
}

// phpResCall is a Laravel `Route::resource(...)` held back until its chain ends, so
// `->only([...])` written on the next line still decides which interfaces exist.
// pre is the group prefix in effect on the call line (the chain line may sit inside a
// group that closed in between), and text accumulates the chain for only/except.
type phpResCall struct {
	pre   string
	kind  string
	name  string
	text  string
	loc   string
	lines int
}

// phpResChainMax bounds how far a wrapped resource chain is followed. Past this the call is
// emitted with whatever it has: losing the whole resource is worse than over-reporting an
// action the chain might have excluded.
const phpResChainMax = 6

// rbScope is one open Rails routing block.
type rbScope struct {
	prefix string
	depth  int
}

// phpGroup is one open Laravel route group.
type phpGroup struct {
	prefix string
	depth  int
	armed  bool
}

// javaBuf is one annotation spread over several lines. text is the fragments joined by a
// space; loc stays on the first line, which is where the annotation actually starts.
type javaBuf struct {
	text  string
	loc   string
	lines int
}

// javaAnn is one path annotation seen on the current line.
type javaAnn struct {
	// paths holds every path literal the annotation names: `{"/a","/b"}` and Kotlin's
	// `["/a","/b"]` are two interfaces each, and dropping all but the first is a silent
	// false negative (the alias never reaches the agent, so it is never audited).
	paths []string
	// pathKnown is false when the annotation names a path we cannot read (a constant or
	// a concatenation). The distinction matters: no path with pathKnown=true means the
	// interface IS the class prefix, while no path with pathKnown=false means the real
	// path is unknown — emitting the prefix there would invent an interface.
	pathKnown bool
	// verbs holds every HTTP verb the annotation names. Spring can name several in one
	// annotation (`method = {RequestMethod.GET, RequestMethod.POST}`), and each one is a
	// separate interface, so a single string silently dropped every verb but the first.
	// Empty means "no verb named" (@Path, bare @RequestMapping): the row becomes ANY.
	verbs []string
	loc   string
	fw    string // "spring" / "jaxrs"
}

// scanLine runs every rule family that applies to lang over one line. fs carries the
// scoping context that a single line cannot provide.
func scanLine(lang, rel string, lineNo int, line string, w *collector, fs *fileState) {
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
			scanJavaRoutes(rel, loc, line, w, fs)
			scanJavaFunctionalRoutes(loc, line, w)
		}
		switch lang {
		case "js", "ts":
			scanJSRoutes(rel, loc, line, w, fs)
		case "py":
			scanPyRoutes(rel, loc, line, w, fs)
		case "go":
			scanGoRoutes(rel, loc, line, w, fs)
		case "php":
			scanPHPRoutes(rel, loc, line, w, fs)
		case "rb":
			scanRBRoutes(rel, loc, line, w, fs)
		case "cs":
			scanCsRoutes(rel, loc, line, w, fs)
		}
		scanAuth(rel, loc, line, w)
	} else if lang == "php" {
		// Symfony annotation routes live in docblocks; every other comment/import line is
		// still ignored. This is the one deliberate exception to "comments are not code",
		// because PHP 7 projects declare their routing there.
		//
		// The block-comment state machine has to keep moving even here: only the line that
		// opens `/*` was ever fed to it, so every continuation line inside the comment was
		// scanned as live code and `Route::get('/dead', ...)` in a commented-out block
		// became a route row nobody can ever cover.
		stripPHPComments(line, fs)
		scanPHPDocRoute(loc, line, w, fs)
	}
	scanSinks(rel, loc, line, w)

	// The brace depth is advanced AFTER the rules have run, so every rule above sees the
	// depth at the start of the line. That start-of-line depth is what tells a top-level
	// type (depth 0, a real class-prefix boundary) from a nested one (depth > 0, a DTO or
	// companion object that must not reset the enclosing controller's prefix).
	switch lang {
	case "java", "jsp", "cs":
		code := stripCStyleComments(line, &fs.cInBlockComment)
		if lang == "cs" {
			fs.csDepth += braceDelta(code)
			if fs.csDepth < 0 {
				fs.csDepth = 0
			}
			// A namespace block that just closed must not keep classes below it looking
			// nested forever.
			if fs.csNsDepth > fs.csDepth {
				fs.csNsDepth = fs.csDepth
			}
		} else {
			fs.javaDepth += braceDelta(code)
			if fs.javaDepth < 0 {
				fs.javaDepth = 0
			}
		}
	}
}

// isCommentOrImport reports whether a trimmed line is a comment or an import. Sinks are
// still scanned on such lines (a commented-out SQL call is worth knowing about when the
// agent reads sinks.txt), but auth markers and routes are not.
func isCommentOrImport(line string) bool {
	switch {
	// `#[` is a PHP 8 attribute, not a comment: treating it as one would hide every
	// Symfony route from the scanner.
	case strings.HasPrefix(line, "//"), strings.HasPrefix(line, "#") && !strings.HasPrefix(line, "#["),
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

// stripCStyleComments removes // and /* */ comments from one line, carrying multi-line
// block state in inBlock. String and char literals are preserved verbatim because
// braceDelta already ignores braces inside them.
//
// This exists only so the Java/C# depth counters are not moved by a commented-out block:
// `/* old handler { */` would otherwise leave the counter one level too deep, and every
// top-level class after it would look nested — the exact failure the depth check fixes.
func stripCStyleComments(line string, inBlock *bool) string {
	if *inBlock {
		i := strings.Index(line, "*/")
		if i < 0 {
			return ""
		}
		*inBlock = false
		line = line[i+2:]
	}
	var b strings.Builder
	b.Grow(len(line))
	var quote byte
	for i := 0; i < len(line); i++ {
		c := line[i]
		if quote != 0 {
			b.WriteByte(c)
			if c == '\\' && i+1 < len(line) {
				i++
				b.WriteByte(line[i])
			} else if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '"', '\'':
			quote = c
			b.WriteByte(c)
		case '/':
			if i+1 < len(line) && line[i+1] == '/' {
				return b.String()
			}
			if i+1 < len(line) && line[i+1] == '*' {
				rest := line[i+2:]
				if j := strings.Index(rest, "*/"); j >= 0 {
					i += 2 + j + 1 // skip the closing marker
					continue
				}
				*inBlock = true
				return b.String()
			}
			b.WriteByte(c)
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

// stripQuoted removes string and char literals, keeping the byte positions of the rest
// irrelevant (only the shape matters). Used before structural tests, which must not be
// fooled by prose inside a literal.
func stripQuoted(line string) string {
	var b strings.Builder
	b.Grow(len(line))
	var quote byte
	for i := 0; i < len(line); i++ {
		c := line[i]
		if quote != 0 {
			if c == '\\' {
				i++
			} else if c == quote {
				quote = 0
			}
			continue
		}
		if c == '"' || c == '\'' {
			quote = c
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

// scanJavaRoutes resolves Spring / JAX-RS path scoping one line at a time.
//
// The state machine exists because a path annotation alone is ambiguous: `@RequestMapping
// ("/api")` on a type is a prefix that must NOT become a route row (it is not an
// interface, and emitting it inflates the reconciliation denominator), while the same
// annotation on a method IS an interface. The line that follows settles it, so the
// annotation is held back one line and then either consumed as a prefix or emitted.
func scanJavaRoutes(rel, loc, line string, w *collector, fs *fileState) {
	for {
		if fs.javaBuf != nil {
			fs.javaBuf.text += " " + strings.TrimSpace(line)
			fs.javaBuf.lines++
			end := parenEnd(fs.javaBuf.text)
			if end < 0 {
				// Still open. A runaway buffer (a truncated file, a `(` inside a comment)
				// must not swallow the rest of the file: give up after a dozen lines and
				// resolve what we have.
				if fs.javaBuf.lines > 12 {
					b := fs.javaBuf
					fs.javaBuf = nil
					resolveJavaLine(b.loc, b.text, w, fs)
				}
				return
			}
			b := fs.javaBuf
			fs.javaBuf = nil
			logical, rest := b.text[:end+1], strings.TrimSpace(b.text[end+1:])
			loc = b.loc
			// The closing paren can share its line with the declaration:
			//   ) public class U {
			resolveJavaLine(loc, logical, w, fs)
			if rest == "" {
				return
			}
			line = rest
			continue
		}
		// An annotation whose argument list opens a paren it does not close yet.
		if opensMultilineAnnotation(line) {
			fs.javaBuf = &javaBuf{text: strings.TrimSpace(line), loc: loc, lines: 1}
			return
		}
		resolveJavaLine(loc, line, w, fs)
		return
	}
}

// opensMultilineAnnotation reports whether this line starts an annotation whose
// argument list is not closed on the same line. Annotations without parentheses
// (`@Override`) and single-line ones (`@GetMapping("/x")`) are left alone, and so is a
// declaration that merely starts with an annotation (`@Bean public Foo foo() {`) — the
// paren there belongs to the method, not to the annotation.
func opensMultilineAnnotation(line string) bool {
	trimmed := strings.TrimSpace(line)
	if !reAnnotationOpener.MatchString(trimmed) {
		return false
	}
	return parenEnd(trimmed) < 0
}

// parenEnd returns the index of the `)` that closes the first `(` outside string, char
// and line-comment context, or -1 when the parens are still open at the end of s.
func parenEnd(s string) int {
	depth, opened := 0, false
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if c == '\\' {
				i++
			} else if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '"', '\'':
			quote = c
		case '/':
			if i+1 < len(s) && (s[i+1] == '/' || s[i+1] == '*') {
				// A comment swallows the rest: `// )` must not close the paren.
				return -1
			}
		case '(':
			depth++
			opened = true
		case ')':
			if opened {
				depth--
				if depth == 0 {
					return i
				}
			}
		}
	}
	return -1
}

// resolveJavaLine is the per-logical-line half of scanJavaRoutes: everything below works
// on a complete annotation, whether it took one line or five.
func resolveJavaLine(loc, line string, w *collector, fs *fileState) {
	trimmed := strings.TrimSpace(line)
	// 判断「这是不是一个类型声明」必须在去掉字符串字面量之后做：方法体里一句
	// log.info("class Foo loaded") 曾经被当成 class 声明，于是当前类前缀被清空，
	// 同一个类里后面所有方法的路由全部丢掉前缀。
	code := stripQuoted(trimmed)
	ann := javaAnnotation(trimmed, loc)
	// JAX-RS splits verb and path over two annotations (`@GET` then `@Path`, or the other
	// way round). Neither line is a complete interface, so the verb is carried in fs.
	jaxrsVerb := jaxrsVerbOnLine(trimmed)
	if ann != nil && ann.fw == "jaxrs" && len(ann.verbs) == 0 {
		if jaxrsVerb != "" {
			ann.verbs = []string{jaxrsVerb}
		} else if fs.javaVerb != "" {
			ann.verbs = []string{fs.javaVerb}
		}
	}

	if findCode(reJavaFeign, line) != nil {
		fs.javaFeignPending = true
	}

	if reClassDecl.MatchString(code) {
		// Only a TOP-LEVEL type starts a new prefix scope. A nested DTO, `enum Status` or
		// `companion object Factory` inside the controller is not a new class: clearing the
		// prefix there dropped `/api` from every method declared after it.
		if fs.javaDepth > 0 {
			// Nothing to hand down either: a mapping attached to a nested type is not an
			// interface, and emitting it would invent a path.
			fs.javaPending = nil
			fs.javaVerb = ""
			return
		}
		// Feign interfaces are HTTP clients. Their @RequestMapping/@GetMapping describe
		// outbound calls, so the whole type is excluded from the server-route surface.
		fs.javaSkipClass = fs.javaFeignPending || findCode(reJavaFeign, line) != nil
		fs.javaFeignPending = false
		// A type declaration consumes the pending annotation as the class prefix.
		switch {
		case ann != nil && len(ann.verbs) == 0:
			fs.javaPrefixes = ann.paths
			fs.javaPrefixUnknown = !ann.pathKnown
		case fs.javaPending != nil:
			fs.javaPrefixes = fs.javaPending.paths
			fs.javaPrefixUnknown = !fs.javaPending.pathKnown
		default:
			// New type with no mapping: the previous class's prefix must not leak into
			// its methods.
			fs.javaPrefixes = nil
			fs.javaPrefixUnknown = false
		}
		fs.javaPending = nil
		fs.javaVerb = ""
		return
	}

	// A bare @GET/@POST is not a route by itself: hold it for the @Path it belongs to.
	if ann == nil && jaxrsVerb != "" {
		if fs.javaPending != nil && fs.javaPending.fw == "jaxrs" {
			fs.javaPending.verbs = []string{jaxrsVerb}
			return
		}
		fs.javaVerb = jaxrsVerb
		return
	}

	if ann != nil && len(ann.verbs) == 0 {
		// Verb-less: either the class prefix (next line declares the type) or a method
		// mapping. Emit whatever was already pending — it cannot still be class-level
		// now that another path annotation followed it.
		flushJavaPending(w, fs)
		fs.javaPending = ann
		return
	}

	// Annotation-only lines sit between @RequestMapping and `class`; they must not be
	// what resolves the pending annotation, or a class-level prefix would be emitted as
	// a route (`ANY /api`) and then also be reused as the prefix.
	if ann == nil && fs.javaPending != nil && isAnnotationOnly(trimmed) {
		return
	}

	flushJavaPending(w, fs)
	if ann == nil {
		fs.javaVerb = ""
		return
	}
	emitJavaRoute(w, ann, fs)
	fs.javaVerb = ""
}

// reJaxrsVerb matches the JAX-RS method annotations. @GetMapping is not one of them: the
// word boundary after the verb rejects it (`@GETM...` does not end there).
var reJaxrsVerb = regexp.MustCompile(`@(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b`)

func jaxrsVerbOnLine(s string) string {
	for _, m := range reJaxrsVerb.FindAllStringSubmatchIndex(s, -1) {
		if isCodePosition(s, m[0]) {
			return s[m[2]:m[3]]
		}
	}
	return ""
}

// scanJavaFunctionalRoutes covers Spring WebFlux RouterFunction registrations
// (`route().GET("/x", handler)` / `RequestPredicates.GET("/x")`). They carry no
// annotation and no class prefix, so they are read straight off the line.
func scanJavaFunctionalRoutes(loc, line string, w *collector) {
	for _, m := range findAllCode(reJavaFunctional, line) {
		w.add(&w.routes, "routes", fmt.Sprintf("%s\t%s\t%s\tspring-webflux", m[1], m[2], loc))
	}
}

// javaAnnotation extracts the first path annotation on a line.
//
// The match must start in code, not inside a literal or a trailing comment:
// `log.info("@GetMapping(\"/fake\")")` is a log line, and recording a route for it puts
// a row in routes.txt that no interface can ever satisfy.
func javaAnnotation(trimmed, loc string) *javaAnn {
	if m := reJavaRoute.FindStringSubmatchIndex(trimmed); m != nil && isCodePosition(trimmed, m[0]) {
		// m is [full0 full1 g1_0 g1_1 g2_0 g2_1]: g1 is the annotation name, g2 its args.
		name := strings.ToUpper(strings.TrimSuffix(trimmed[m[2]:m[3]], "Mapping"))
		args := ""
		if m[5] >= 0 {
			args = trimmed[m[4]:m[5]]
		}
		var verbs []string
		if name == "REQUEST" {
			// @RequestMapping names its verbs only through method=RequestMethod.X, and it
			// can name SEVERAL. `method = {RequestMethod.GET, RequestMethod.POST}` is two
			// interfaces; recording just the first put one of them out of routes.txt
			// entirely, which the agent cannot notice and the denominator cannot reveal.
			for _, vm := range reReqMethod.FindAllStringSubmatch(trimmed, -1) {
				if !slices.Contains(verbs, vm[1]) {
					verbs = append(verbs, vm[1])
				}
			}
		} else {
			verbs = []string{name}
		}
		paths, known := pathFromArgs(args)
		return &javaAnn{paths: paths, pathKnown: known, verbs: verbs, loc: loc, fw: "spring"}
	}
	if m := reJavaPath.FindStringSubmatchIndex(trimmed); m != nil && isCodePosition(trimmed, m[0]) {
		return &javaAnn{paths: []string{trimmed[m[2]:m[3]]}, pathKnown: true, loc: loc, fw: "jaxrs"}
	}
	return nil
}

// isCodePosition reports whether pos sits in actual code: outside string/char/template
// literals and before any `//` comment on the line. A quote AT pos is not decided here —
// see codeMatch.
func isCodePosition(s string, pos int) bool {
	var quote byte
	for i := 0; i < pos && i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if c == '\\' {
				i++
			} else if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '"', '\'', '`':
			quote = c
		case '/':
			if i+1 < len(s) && s[i+1] == '/' {
				return false
			}
		}
	}
	return quote == 0
}

// pathFromArgs reads the path list out of a Spring mapping's argument list. The second
// return value says whether the path is KNOWN — an annotation that names a constant is
// not the same thing as one that names nothing.
//
// Only the path attribute or a positional first argument counts. "The first string
// literal anywhere in the parentheses" is not a path: `@GetMapping(produces =
// "application/json")` used to emit `GET /api/application/json`, a route that exists
// nowhere in the code and that the agent then registers as an endpoint asset.
func pathFromArgs(args string) ([]string, bool) {
	if i := attrValueLoc(args); i >= 0 {
		// value=/path= is present. Only its literals count, and ONE unreadable element
		// makes the whole annotation unknown: `value = {"/a", BASE}` is not "/a".
		return literalPaths(args[i:])
	}
	if strings.TrimSpace(args) == "" {
		// No argument list at all: the mapping path IS the class prefix.
		return nil, true
	}
	if reNamedAttr.MatchString(args) {
		// Only non-path attributes (produces/method/consumes/headers/params).
		return nil, true
	}
	if paths, ok := literalPaths(strings.TrimSpace(args)); ok {
		return paths, true
	}
	// Positional but not a literal: @GetMapping(PATH), @GetMapping(BASE + "/x").
	return nil, false
}

// attrValueLoc returns the offset just past `value =` / `path =` in an annotation's
// argument list, or -1 when neither attribute is named.
//
// This is a hand-written scan rather than a regex because the word can appear inside a
// string literal: `@GetMapping(params = "value=1")` has no path attribute, but a regex
// would read `1` as the path — the exact bug class this function exists to prevent.
func attrValueLoc(args string) int {
	inStr := false
	for i := 0; i < len(args); i++ {
		c := args[i]
		if inStr {
			if c == '\\' {
				i++
			} else if c == '"' {
				inStr = false
			}
			continue
		}
		if c == '"' {
			inStr = true
			continue
		}
		if !isIdentStart(c) {
			continue
		}
		j := i
		for j < len(args) && isIdentPart(args[j]) {
			j++
		}
		if w := args[i:j]; w == "value" || w == "path" {
			k := j
			for k < len(args) && (args[k] == ' ' || args[k] == '\t') {
				k++
			}
			if k < len(args) && args[k] == '=' {
				k++
				for k < len(args) && (args[k] == ' ' || args[k] == '\t') {
					k++
				}
				return k
			}
		}
		i = j - 1
	}
	return -1
}

func isIdentStart(c byte) bool {
	return c == '_' || c == '$' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

func isIdentPart(c byte) bool {
	return isIdentStart(c) || c >= '0' && c <= '9'
}

// literalPaths reads a literal path list from the start of s: `"/a"`, `{"/a","/b"}` and
// Kotlin's `["/a","/b"]`. ok=false means the value is not fully literal (a constant, a
// concatenation, or an array with one unreadable element).
func literalPaths(s string) ([]string, bool) {
	s = strings.TrimLeft(s, " \t")
	if s == "" {
		return nil, false
	}
	switch s[0] {
	case '{', '[':
		closeCh := byte('}')
		if s[0] == '[' {
			closeCh = ']'
		}
		end := matchingBracket(s, s[0], closeCh)
		if end < 0 {
			return nil, false
		}
		// After the array only a further argument may follow.
		if tail := strings.TrimSpace(s[end+1:]); tail != "" && !strings.HasPrefix(tail, ",") {
			return nil, false
		}
		var out []string
		for _, part := range splitTopCommas(s[1:end]) {
			part = strings.TrimSpace(part)
			if part == "" {
				continue // trailing comma
			}
			p, ok := singleLiteral(part)
			if !ok {
				return nil, false
			}
			out = append(out, p)
		}
		if len(out) == 0 {
			return nil, false
		}
		return out, true
	case '"':
		p, ok := singleLiteral(s)
		if !ok {
			return nil, false
		}
		return []string{p}, true
	}
	return nil, false
}

// singleLiteral reads one complete string literal and rejects anything appended to it,
// so `"/a" + BASE` is unknown rather than "/a".
func singleLiteral(s string) (string, bool) {
	if !strings.HasPrefix(s, `"`) {
		return "", false
	}
	for i := 1; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '"':
			rest := strings.TrimSpace(s[i+1:])
			// A comma means the attribute had more arguments; anything else is either a
			// concatenation or a second literal, and both make the value unknown.
			if rest != "" && !strings.HasPrefix(rest, ",") {
				return "", false
			}
			return s[1:i], true
		}
	}
	return "", false
}

// matchingBracket returns the index of the bracket closing the one at s[0], skipping
// brackets inside string literals, or -1.
func matchingBracket(s string, open, closeCh byte) int {
	depth := 0
	inStr := false
	for i := 0; i < len(s); i++ {
		switch {
		case inStr:
			if s[i] == '\\' {
				i++
			} else if s[i] == '"' {
				inStr = false
			}
		case s[i] == '"':
			inStr = true
		case s[i] == open:
			depth++
		case s[i] == closeCh:
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

// splitTopCommas splits on commas that are not inside a string or a nested bracket.
func splitTopCommas(s string) []string {
	var out []string
	depth, start := 0, 0
	inStr := false
	for i := 0; i < len(s); i++ {
		switch {
		case inStr:
			if s[i] == '\\' {
				i++
			} else if s[i] == '"' {
				inStr = false
			}
		case s[i] == '"':
			inStr = true
		case s[i] == '{' || s[i] == '[':
			depth++
		case s[i] == '}' || s[i] == ']':
			depth--
		case s[i] == ',' && depth == 0:
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	return append(out, s[start:])
}

// Markers for the two ways a path can be unreadable. They are deliberately not
// URL-shaped: a route row that looked like `/api/x` would be registered as an endpoint
// asset, and (url, method) is the unique key.
const (
	pathUnknownMarker   = "(见注解/类级前缀)"
	prefixUnknownMarker = "(未解析类前缀)"
)

// IsPlaceholderPath reports whether a routes.txt path is a marker rather than a real
// path. Callers use it to keep markers out of the reconciliation denominator and to
// reject them when an agent tries to register the marker itself as an endpoint.
func IsPlaceholderPath(p string) bool {
	return strings.Contains(p, pathUnknownMarker) || strings.Contains(p, prefixUnknownMarker)
}

// emitJavaRoute renders one resolved annotation: one row per (verb, class prefix, method
// path) combination, because every combination is a real interface.
func emitJavaRoute(w *collector, ann *javaAnn, fs *fileState) {
	if fs.javaSkipClass {
		return
	}
	paths := ann.paths
	if len(paths) == 0 {
		// pathKnown with no path: the mapping path is the class prefix itself.
		paths = []string{""}
	}
	prefixes := fs.javaPrefixes
	if len(prefixes) == 0 {
		prefixes = []string{""}
	}
	verbs := ann.verbs
	if len(verbs) == 0 {
		verbs = []string{""} // no verb named: ANY
	}
	emit := func(p string) {
		for _, v := range verbs {
			emitRoute(w, v, p, ann.loc, ann.fw)
		}
	}
	switch {
	case !ann.pathKnown:
		// The method's own path is a constant or a concatenation. The class prefix is
		// real but it is not THIS interface's path, so no row may carry it.
		emit("")
	case fs.javaPrefixUnknown:
		// The readable half is kept so two controllers written the same way do not collapse
		// into one (verb, path) row; the marker keeps it from looking like a real path.
		for _, p := range paths {
			if p == "" {
				emit("")
				continue
			}
			emit(prefixUnknownMarker + "/" + strings.Trim(p, "/"))
		}
	default:
		for _, pre := range prefixes {
			for _, p := range paths {
				emit(withPrefix(pre, p))
			}
		}
	}
}

// flushJavaPending emits a held-back annotation as a method mapping.
func flushJavaPending(w *collector, fs *fileState) {
	if fs.javaPending == nil {
		return
	}
	p := fs.javaPending
	fs.javaPending = nil
	emitJavaRoute(w, p, fs)
}

func emitRoute(w *collector, verb, path, loc, fw string) {
	if path == "" {
		// Honest placeholder: there IS a route here, we just could not see its path.
		path = pathUnknownMarker
	}
	if verb == "" {
		verb = "ANY"
	}
	w.add(&w.routes, "routes", fmt.Sprintf("%s\t%s\t%s\t%s", verb, path, loc, fw))
}

// finishFile flushes per-file state that is only complete at end of file. A gorilla/mux
// HandleFunc whose `.Methods()` was the last line, or a Hapi/Fastify route object closed by
// the last brace, is a real interface — dropping it silently shrinks the map.
func finishFile(w *collector, fs *fileState) {
	if fs.goPending != nil {
		emitRoute(w, "ANY", fs.goPending.path, fs.goPending.loc, "go")
		fs.goPending = nil
	}
	if fs.jsObj != nil {
		jsEmitObjectRoute(w, fs.jsObj)
		fs.jsObj = nil
	}
	// A resource whose chain never closed (truncated file) still registers the CRUD set;
	// dropping it would lose every one of its interfaces.
	if fs.phpResPending != nil {
		p := fs.phpResPending
		fs.phpResPending = nil
		phpEmitResource(w, p.pre, p.kind, p.name, p.text, p.loc)
	}
}

// ExpectedRoutes returns the reconciliation denominator: distinct (verb, path) pairs that
// are real interfaces.
//
// Why not len(records): routes.txt is evidence, one row per declaration site. It contains
// mount points (MOUNT), unresolved-path placeholders (which would become fake assets) and
// sometimes the same interface twice (a Rails request spec used to add a second row).
// Assets, on the other hand, are keyed by (url, method), so comparing row count against
// distinct assets can never balance. This is the number the agent must actually cover.
func ExpectedRoutes(records []string) int {
	seen := make(map[string]struct{}, len(records))
	for _, rec := range records {
		f := strings.Split(rec, "\t")
		if len(f) < 2 {
			continue
		}
		verb, p := f[0], f[1]
		if verb == "MOUNT" {
			continue
		}
		if IsPlaceholderPath(p) {
			continue
		}
		seen[verb+"\t"+p] = struct{}{}
	}
	return len(seen)
}

// withPrefix joins a class prefix and a method path the way every one of these
// frameworks does: slash-tolerant, and a method path of "" is the prefix itself.
func withPrefix(prefix, p string) string {
	if prefix == "" {
		return p
	}
	a := strings.Trim(prefix, "/")
	b := strings.Trim(p, "/")
	switch {
	case a == "" && b == "":
		return "/"
	case a == "":
		return "/" + b
	case b == "":
		return "/" + a
	}
	return "/" + a + "/" + b
}

// isAnnotationOnly reports whether a trimmed line carries annotations and nothing else.
//
// This decides whether a held-back @RequestMapping may stay pending one more line, so a
// false negative here is costly: `@RequestMapping("/api")` followed by
// `@Api(tags = {"user"})` and then `class UserController {` would be flushed as an
// interface (`ANY /api`) AND lose the prefix for every method below it.
//
// So braces and `=` must not disqualify a line — `@SuppressWarnings({"x"})`,
// `@Api(tags = {"user"})` and `@Select({...})` are all pure annotations. The real
// discriminator is whether anything follows the annotation's argument list:
// `@Override public void f() {` has `{` after its `)`, an annotation line never does.
func isAnnotationOnly(trimmed string) bool {
	if !strings.HasPrefix(trimmed, "@") {
		return false
	}
	code := stripQuoted(trimmed)
	// `;` ends a statement, and a type declaration is never an annotation.
	if strings.Contains(code, ";") || reClassDecl.MatchString(code) {
		return false
	}
	if i := strings.LastIndex(trimmed, ")"); i >= 0 {
		return strings.TrimSpace(trimmed[i+1:]) == ""
	}
	// No argument list at all: only `@Xxx` / `@a.B(...)`-less forms qualify.
	return reAnnotationBare.MatchString(trimmed)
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

// findCode returns the first match of re that starts in actual code — not inside a string
// or char literal, and not after a `//`. The return shape is the same as
// FindStringSubmatch, so the scanners read unchanged.
//
// Route strings live in literals all the time in this domain: docs, help text, test
// fixtures ("router.get('/x') is what you call"). Those rows can never be satisfied by
// registering an endpoint, so they inflate routes_expected permanently and send the agent
// to read a comment.
// codeMatch reports whether the match [start,end) is code rather than text inside a
// literal.
//
// A quote at the match start is ambiguous and needs the one extra test: several patterns
// begin with the character before the framework call
// (`(?:^|[^\w.])router\.get\(`, `['"]prefix['"]\s*=>`). In
//
//	const help = "router.get('/x')";     ← the match sits INSIDE a literal
//	Route::group(['prefix' => 'api'])    ← the match merely starts with a string key
//
// the discriminator is whether that opening quote is closed within the match. When it is
// not, everything the regex saw is literal content.
func codeMatch(s string, start, end int) bool {
	if start < len(s) {
		switch q := s[start]; q {
		case '"', '\'', '`':
			if end > len(s) {
				end = len(s)
			}
			if !strings.ContainsRune(s[start+1:end], rune(q)) {
				return false
			}
		}
	}
	return isCodePosition(s, start)
}

func findCode(re *regexp.Regexp, s string) []string {
	for _, m := range re.FindAllStringSubmatchIndex(s, -1) {
		if !codeMatch(s, m[0], m[1]) {
			continue
		}
		out := make([]string, len(m)/2)
		for i := range out {
			if m[2*i] >= 0 {
				out[i] = s[m[2*i]:m[2*i+1]]
			}
		}
		return out
	}
	return nil
}

// findAllCode is findCode for every match on the line. Two independent registrations can
// share a line (`router.get('/a', h); router.post('/b', h2)`), and dropping the second is
// a silent coverage hole.
func findAllCode(re *regexp.Regexp, s string) [][]string {
	var out [][]string
	for _, m := range re.FindAllStringSubmatchIndex(s, -1) {
		if !codeMatch(s, m[0], m[1]) {
			continue
		}
		rec := make([]string, len(m)/2)
		for i := range rec {
			if m[2*i] >= 0 {
				rec[i] = s[m[2*i]:m[2*i+1]]
			}
		}
		out = append(out, rec)
	}
	return out
}

func scanJSRoutes(rel, loc, line string, w *collector, fs *fileState) {
	// Hapi/Fastify object form: `server.route({ method: ..., path: ... })`. The object
	// usually spans several lines, so accumulate it until its braces close before parsing.
	if fs.jsObj != nil {
		fs.jsObj.text += " " + line
		fs.jsObj.lines++
		fs.jsObj.depth += braceDelta(line)
		if fs.jsObj.depth > 0 && fs.jsObj.lines <= 20 {
			return
		}
		buf := fs.jsObj
		fs.jsObj = nil
		jsEmitObjectRoute(w, buf)
		return
	}
	if findCode(reJSRouteObj, line) != nil {
		buf := &jsObjBuf{text: line, loc: loc, depth: braceDelta(line), lines: 1}
		if buf.depth <= 0 {
			jsEmitObjectRoute(w, buf)
		} else {
			fs.jsObj = buf
		}
		return
	}

	// NestJS: @Controller is the class prefix, @Get / @Post are the interfaces.
	if m := findCode(reNestController, line); m != nil {
		fs.nestPending = nestPaths(m[1])
	}
	if reClassDecl.MatchString(stripQuoted(strings.TrimSpace(line))) {
		fs.nestPrefixes = fs.nestPending
		fs.nestPending = nil
	}
	for _, m := range findAllCode(reNestRoute, line) {
		verb := verbFromRouteName(m[1])
		paths := nestPaths(m[2])
		if len(paths) == 0 {
			paths = []string{""}
		}
		prefixes := fs.nestPrefixes
		if len(prefixes) == 0 {
			prefixes = []string{""}
		}
		for _, pre := range prefixes {
			for _, p := range paths {
				emitRoute(w, verb, withPrefix(pre, p), loc, "nest")
			}
		}
	}

	// Express/Koa/Fastify.
	if fs.jsMounts == nil {
		fs.jsMounts = map[string]string{}
	}
	for _, m := range findAllCode(reJSMount, line) {
		target := m[3]
		if target == "express" || target == "require" {
			continue
		}
		fs.jsMounts[target] = withPrefix(fs.jsMounts[m[1]], m[2])
	}
	for _, m := range findAllCode(reJSRoute, line) {
		recv, verb, p := m[1], m[2], m[3]
		if pre := fs.jsMounts[recv]; pre != "" {
			p = withPrefix(pre, p)
		}
		switch {
		case strings.EqualFold(verb, "use"):
			// A mount point, not an interface: keep it visible but out of the denominator.
			w.add(&w.routes, "routes", fmt.Sprintf("MOUNT\t%s\t%s\tnode", p, loc))
		case strings.EqualFold(verb, "route"):
			// `router.route('/x').get(h).post(h2)` declares the verbs on the chain, not in
			// the route() call itself.
			chain := findAllCode(reJSChain, line)
			if len(chain) == 0 {
				emitRoute(w, "ANY", p, loc, "node")
			}
			for _, c := range chain {
				emitRoute(w, strings.ToUpper(c[1]), p, loc, "node")
			}
		default:
			emitRoute(w, verbFromRouteName(verb), p, loc, "node")
		}
	}
}

// jsEmitObjectRoute turns an accumulated `route({...})` object into interfaces. `method` may
// be a string or an array; `url` (Fastify) and `path` (Hapi) are both accepted. A method we
// cannot read becomes ANY rather than being dropped.
func jsEmitObjectRoute(w *collector, buf *jsObjBuf) {
	path := ""
	if m := reJSUrlKey.FindStringSubmatch(buf.text); m != nil {
		path = m[1]
	}
	verbs := []string{"ANY"}
	if m := reJSMethodKey.FindStringSubmatch(buf.text); m != nil {
		verbs = quotedVerbs(m[1])
	}
	for _, v := range verbs {
		emitRoute(w, v, path, buf.loc, "node")
	}
}

// nestPaths reads a Nest decorator argument. `@Controller({ path: 'users' })` must only
// contribute the path, not every quoted string in the object.
func nestPaths(s string) []string {
	if m := reNestPathKw.FindStringSubmatch(s); m != nil {
		return []string{m[1]}
	}
	return quotedValues(s)
}

func scanPyRoutes(rel, loc, line string, w *collector, fs *fileState) {
	if fs.pyPrefixes == nil {
		fs.pyPrefixes = map[string]string{}
	}
	if m := findCode(rePyRouterDef, line); m != nil {
		if pm := rePyPrefixKw.FindStringSubmatch(m[2]); pm != nil {
			fs.pyPrefixes[m[1]] = pm[1]
		}
	}
	for _, m := range findAllCode(rePyRoute, line) {
		obj, verb, p := m[1], m[2], m[3]
		pre := fs.pyPrefixes[obj]
		for _, v := range pyVerbs(verb, line) {
			emitRoute(w, v, withPrefix(pre, p), loc, "python")
		}
	}
	// DRF routers: one `.register(prefix, ViewSet)` line is a whole REST pair. The verbs
	// depend on the ViewSet class, so both rows are ANY (a lower bound) rather than invented
	// GET/POST/PUT/PATCH/DELETE the view may not serve. `admin.site.register` has a receiver
	// that does not contain "router" and was not declared as DefaultRouter/SimpleRouter.
	if fs.pyRouters == nil {
		fs.pyRouters = map[string]bool{}
	}
	for _, m := range findAllCode(rePyDRFRouterDef, line) {
		fs.pyRouters[m[1]] = true
	}
	for _, m := range findAllCode(rePyDRFRegister, line) {
		recv, prefix := m[1], m[2]
		if !fs.pyRouters[recv] && !strings.Contains(strings.ToLower(recv), "router") {
			continue
		}
		base := normalizeDjangoPath(prefix)
		emitRoute(w, "ANY", base, loc, "drf")
		member := strings.TrimSuffix(base, "/") + "/{pk}"
		if base == "/" {
			member = "/{pk}"
		}
		emitRoute(w, "ANY", member, loc, "drf")
	}
	// Django URLconf. `path('api/', include(...))` is a mount, not an interface.
	if isDjangoURLFile(rel) {
		for _, m := range findAllCode(reDjangoRoute, line) {
			p := normalizeDjangoPath(m[1])
			if strings.Contains(line, "include(") {
				w.add(&w.routes, "routes", fmt.Sprintf("MOUNT\t%s\t%s\tdjango", p, loc))
				continue
			}
			emitRoute(w, "ANY", p, loc, "django")
		}
	}
}

func scanGoRoutes(rel, loc, line string, w *collector, fs *fileState) {
	if fs.goRouters == nil {
		fs.goRouters = map[string]bool{}
	}
	if fs.goPrefixes == nil {
		fs.goPrefixes = map[string]string{}
	}
	// gorilla/mux splits the verb into a chained `.Methods(...)`, usually on the next line.
	// Resolve a held registration before scanning this line; if the chain never arrives, the
	// row still gets emitted (as ANY) instead of being lost.
	if fs.goPending != nil {
		if m := findCode(reGoMethods, line); m != nil {
			pending := fs.goPending
			fs.goPending = nil
			for _, v := range quotedVerbs(m[1]) {
				emitRoute(w, v, pending.path, pending.loc, "go")
			}
			return
		}
		if m := findCode(reGoMethodsBare, line); m != nil {
			pending := fs.goPending
			fs.goPending = nil
			for _, v := range quotedVerbs(m[1]) {
				emitRoute(w, v, pending.path, pending.loc, "go")
			}
			return
		}
		if strings.HasPrefix(strings.TrimSpace(line), ".") && fs.goPendingAge < 3 {
			fs.goPendingAge++
			return
		}
		pending := fs.goPending
		fs.goPending = nil
		emitRoute(w, "ANY", pending.path, pending.loc, "go")
	}
	for _, m := range findAllCode(reGoRouterDef, line) {
		fs.goRouters[m[1]] = true
	}
	// A router handed to a sub-router function is a router: `func Routes(r chi.Router)` is
	// chi's documented way to split routes across files. Without this the whole file
	// contributed zero routes while INDEX.md still claimed a complete map.
	for _, m := range findAllCode(reGoRouterParam, line) {
		fs.goRouters[m[1]] = true
	}
	for _, m := range findAllCode(reGoGroupDef, line) {
		fs.goPrefixes[m[1]] = withPrefix(fs.goPrefixes[m[2]], m[3])
	}
	for _, m := range findAllCode(reGoRoute, line) {
		recv, method, pattern := m[1], m[2], m[3]
		// Go 1.22 ServeMux accepts `"GET /users/{id}"` as the pattern. Without splitting,
		// the method becomes part of the URL (`/GET /users/{id}`).
		verb, p := splitGoPattern(pattern)
		if verb == "" {
			verb = strings.ToUpper(method)
			if verb == "HANDLEFUNC" || verb == "HANDLE" {
				verb = "ANY"
			}
		}
		if pre := fs.goPrefixes[recv]; pre != "" {
			p = withPrefix(pre, p)
		}
		if verb == "ANY" {
			if mm := findCode(reGoMethods, line); mm != nil {
				for _, v := range quotedVerbs(mm[1]) {
					emitRoute(w, v, p, loc, "go")
				}
			} else {
				// Hold it so a `.Methods("GET")` on the next line can upgrade ANY to a real
				// interface; two registrations on one line are rare, so flush the older one.
				if fs.goPending != nil {
					emitRoute(w, "ANY", fs.goPending.path, fs.goPending.loc, "go")
				}
				fs.goPending = &goPendingRoute{path: p, loc: loc}
				fs.goPendingAge = 0
			}
			continue
		}
		emitRoute(w, verb, p, loc, "go")
	}
	// chi/fiber use `r.Get`. Only receivers proven to be routers qualify: `client.Get(url)`
	// is an outbound call and must never become a route row.
	for _, m := range findAllCode(reGoRouteMixed, line) {
		if !fs.goRouters[m[1]] {
			continue
		}
		p := m[3]
		if pre := fs.goPrefixes[m[1]]; pre != "" {
			p = withPrefix(pre, p)
		}
		emitRoute(w, strings.ToUpper(m[2]), p, loc, "go")
	}
	// gorilla/mux `r.Path("/x").Methods("GET")` names the path without a Handle call. Only a
	// same-line `.Methods(...)` qualifies: on its own, `.Path(...)` may never be attached to
	// a handler, and inventing an interface there would be worse than missing it.
	for _, m := range findAllCode(reGoPath, line) {
		mm := findCode(reGoMethods, line)
		if mm == nil {
			continue
		}
		p := m[2]
		if pre := fs.goPrefixes[m[1]]; pre != "" {
			p = withPrefix(pre, p)
		}
		for _, v := range quotedVerbs(mm[1]) {
			emitRoute(w, v, p, loc, "go")
		}
	}
}

// splitGoPattern separates the optional method prefix in Go 1.22 ServeMux patterns
// (`"GET /users/{id}"`). A plain path is returned unchanged with an empty verb.
func splitGoPattern(s string) (string, string) {
	i := strings.IndexByte(s, ' ')
	if i <= 0 {
		return "", s
	}
	switch v := strings.ToUpper(s[:i]); v {
	case "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS":
		return v, s[i+1:]
	}
	return "", s
}

// isDjangoURLFile limits Django matching to URLconf modules. `path()` is a common helper
// name in Python; scanning every .py file would turn ordinary calls into routes.
func isDjangoURLFile(rel string) bool {
	base := strings.ToLower(path.Base(strings.ReplaceAll(rel, "\\", "/")))
	return strings.Contains(base, "urls")
}

func normalizeDjangoPath(p string) string {
	p = strings.TrimSpace(p)
	p = reDjangoNamed.ReplaceAllString(p, "{$1}")
	p = strings.TrimPrefix(p, "^")
	p = strings.TrimSuffix(p, "$")
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	if p == "" {
		p = "/"
	}
	return p
}

// pyVerbs returns the HTTP verbs a decorator registers. `@app.route(..., methods=[...])`
// names them in the argument list; a bare @app.route is method-agnostic.
func pyVerbs(verb, line string) []string {
	if verb != "route" {
		if verb == "websocket" {
			return []string{"ANY"}
		}
		return []string{verbFromRouteName(verb)}
	}
	m := rePyMethods.FindStringSubmatch(line)
	if m == nil {
		return []string{"ANY"}
	}
	var out []string
	for _, s := range rePyStrLit.FindAllStringSubmatch(m[1], -1) {
		v := strings.ToUpper(s[1])
		switch v {
		case "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS":
			out = append(out, v)
		}
	}
	if len(out) == 0 {
		return []string{"ANY"}
	}
	return out
}

// scanPHPRoutes prefixes Laravel routes with the groups they sit in.
//
// `Route::prefix('admin')->group(function () { Route::get('/users', ...); })` registers
// `/admin/users`, not `/users`. Laravel route files use groups almost universally, so
// without the stack the whole PHP surface is collected under the wrong path — and PHP is
// the main language in this platform's audits.
func scanPHPRoutes(rel, loc, line string, w *collector, fs *fileState) {
	// Comments must not move the brace depth: `Route::get('/x'); // }` used to close the
	// enclosing group on the spot.
	code := stripPHPComments(line, fs)
	trimmed := strings.TrimSpace(code)
	// Inside a `/* ... */` block nothing here is code. This is load-bearing: the comment
	// state now advances on comment lines too, and without the guard the rest of the
	// function would keep reading the RAW line (`findCode(rePHPSymfonyAttr, line)`), so a
	// commented-out attribute could still register an interface.
	if trimmed == "" {
		return
	}
	// A wrapped resource chain from a previous line: `Route::resource(...)` then
	// `->only(['index', 'show']);`. PSR-12 wraps these, and reading only the call line
	// produced 8 interfaces where 2 exist — a denominator that can never be covered.
	if p := fs.phpResPending; p != nil {
		p.text += " " + trimmed
		p.lines++
		// The chain line can also close the enclosing group (`->only([...])` followed by
		// `});` on the next line), so the depth has to advance here too — otherwise the
		// group's prefix leaks into every route after it.
		phpAdvanceDepth(fs, code)
		if phpStatementEnds(trimmed) || p.lines >= phpResChainMax {
			phpEmitResource(w, p.pre, p.kind, p.name, p.text, p.loc)
			fs.phpResPending = nil
		}
		return
	}
	isClass := rePHPClassDecl.MatchString(stripQuoted(trimmed))

	// Symfony #[Route(...)]: the attribute alone cannot tell a class prefix from a method
	// interface; the next significant line does (class declaration vs method signature).
	switch attr := findCode(rePHPSymfonyAttr, line); {
	case attr != nil:
		paths := quotedValues(attr[1])
		if len(paths) > 1 {
			// Only the first literal is the path; the rest are name/requirements values.
			paths = paths[:1]
		}
		p := &phpAttr{paths: paths, verbs: symfonyVerbs(attr[1]), loc: loc}
		if pm := rePHPSymfonyPath.FindStringSubmatch(attr[1]); pm != nil {
			p.paths = []string{pm[1]}
		}
		if len(p.paths) == 0 {
			p.paths = []string{""}
		}
		if isClass {
			fs.phpAttrPrefix = p.paths[0]
			fs.phpAttrPending = nil
		} else {
			fs.phpAttrPending = p
		}
	case fs.phpAttrPending != nil:
		switch {
		case isClass:
			fs.phpAttrPrefix = fs.phpAttrPending.paths[0]
			fs.phpAttrPending = nil
		case strings.HasPrefix(trimmed, "#["):
			// Another attribute between #[Route] and the declaration: keep waiting.
		default:
			p := fs.phpAttrPending
			fs.phpAttrPending = nil
			for _, path := range p.paths {
				full := withPrefix(fs.phpAttrPrefix, path)
				for _, v := range p.verbs {
					emitRoute(w, v, full, p.loc, "symfony")
				}
			}
		}
	case isClass:
		// A new class without a Route attribute must not inherit the previous prefix.
		fs.phpAttrPrefix = ""
	}

	// Symfony annotation @Route caught on a docblock line resolves the same way: a class
	// declaration consumes it as prefix, a method signature emits it. Runs after the
	// attribute switch so a class line that just cleared the prefix is not left cleared.
	// When both styles are present the attribute wins, because it is the newer declaration.
	if fs.phpDocPending != nil {
		switch {
		case isClass:
			if fs.phpAttrPrefix == "" {
				fs.phpAttrPrefix = fs.phpDocPending.paths[0]
			}
			fs.phpDocPending = nil
		case strings.HasPrefix(trimmed, "#["):
			// Attributes sit between the docblock and the declaration: keep waiting.
		default:
			flushPHPDocPending(w, fs)
		}
	}

	opens := findCode(rePHPGroupOpen, line) != nil
	ownPrefix := ""
	if m := findCode(rePHPPrefixChain, line); m != nil {
		ownPrefix = m[1]
	} else if m := findCode(rePHPGroupArr, line); m != nil {
		ownPrefix = m[1]
	} else if m := findCode(rePHPSlimGroup, line); m != nil && phpSlimReceiver(m[1]) {
		// Slim 4: $app->group('/api', function (RouteCollectorProxy $group) {...})
		ownPrefix = m[2]
	}

	switch {
	case opens:
		p := ownPrefix
		if p == "" {
			// `Route::prefix('admin')` 换行接 `->group(...)`：前缀记在上一行。
			p = fs.phpPendingPrefix
		}
		fs.phpPendingPrefix = ""
		fs.phpGroups = append(fs.phpGroups, phpGroup{
			prefix: p,
			depth:  fs.braceDepth,
			// `{` 常常在下一行；armed 让这种写法不会被立刻弹出。
			armed: opensBlock(code),
		})
	case ownPrefix != "":
		fs.phpPendingPrefix = ownPrefix
	}

	pre := phpJoinedPrefix(fs)
	if m := findCode(rePHPRoute, line); m != nil {
		emitRoute(w, verbFromRouteName(m[1]), withPrefix(pre, m[2]), loc, "php")
		// 路由已经出现，挂着的 prefix 不可能是它的组前缀（组还没打开）。
		fs.phpPendingPrefix = ""
	}
	for _, m := range findAllCode(rePHPMatch, line) {
		for _, v := range quotedVerbs(m[1]) {
			emitRoute(w, v, withPrefix(pre, m[2]), loc, "php")
		}
		fs.phpPendingPrefix = ""
	}
	for _, mi := range rePHPResource.FindAllStringSubmatchIndex(code, -1) {
		kind, name := code[mi[2]:mi[3]], code[mi[4]:mi[5]]
		fs.phpPendingPrefix = ""
		if !phpStatementEnds(code[mi[1]:]) {
			// The chain continues on the next line (`->only(...)`, `->names(...)`). Hold the
			// call so those lines can still decide which actions exist.
			fs.phpResPending = &phpResCall{pre: pre, kind: kind, name: name, text: trimmed, loc: loc, lines: 1}
			continue
		}
		phpEmitResource(w, pre, kind, name, code, loc)
	}
	// Slim / Lumen / FastRoute object registrations. The receiver allowlist is what keeps
	// outbound `$client->get('/url')` calls out of the server-side map.
	for _, m := range findAllCode(rePHPSlimRoute, line) {
		if !phpSlimReceiver(m[1]) {
			continue
		}
		emitRoute(w, verbFromRouteName(m[2]), withPrefix(pre, m[3]), loc, "slim")
		fs.phpPendingPrefix = ""
	}
	for _, m := range findAllCode(rePHPSlimMap, line) {
		if !phpSlimReceiver(m[1]) {
			continue
		}
		for _, v := range quotedVerbs(m[2]) {
			emitRoute(w, v, withPrefix(pre, m[3]), loc, "slim")
		}
		fs.phpPendingPrefix = ""
	}

	phpAdvanceDepth(fs, code)
}

// phpAdvanceDepth applies one line's braces to the held depth and closes every group whose
// body has ended. Split out because the resource-chain branch returns early and still has to
// keep the stack in step with the code.
func phpAdvanceDepth(fs *fileState, code string) {
	fs.braceDepth += braceDelta(code)
	for len(fs.phpGroups) > 0 {
		g := &fs.phpGroups[len(fs.phpGroups)-1]
		if !g.armed {
			if fs.braceDepth <= g.depth {
				// Body 还没开始（`{` 在后面的行），组继续有效。
				break
			}
			g.armed = true
		}
		if fs.braceDepth > g.depth {
			break
		}
		fs.phpGroups = fs.phpGroups[:len(fs.phpGroups)-1]
	}
}

// scanPHPDocRoute reads Symfony annotation routes out of a docblock line. This is the one
// place where a comment is treated as code: PHP 7 projects declare routing in `/** ... */`,
// and skipping those lines wholesale made whole Symfony APIs invisible.
func scanPHPDocRoute(loc, line string, w *collector, fs *fileState) {
	trimmed := strings.TrimSpace(line)
	if !strings.HasPrefix(trimmed, "*") {
		// Only docblock continuations count; `// @Route(...)` is not the annotation style
		// Symfony reads, and treating it as one would resurrect commented-out routes.
		return
	}
	// `@Method({"GET"})` carries the verb for the `@Route` in the same docblock, and may be
	// written before or after it.
	if m := findCode(rePHPDocMethod, line); m != nil {
		if fs.phpDocPending != nil {
			fs.phpDocPending.verbs = quotedVerbs(m[1])
		} else {
			fs.phpDocVerbs = quotedVerbs(m[1])
		}
		return
	}
	m := findCode(rePHPDocRoute, line)
	if m == nil {
		return
	}
	args := m[1]
	verbs := symfonyVerbs(args)
	if len(fs.phpDocVerbs) > 0 {
		verbs = fs.phpDocVerbs
		fs.phpDocVerbs = nil
	}
	paths := []string{""}
	if pm := rePHPDocPath.FindStringSubmatch(args); pm != nil {
		paths = []string{pm[1]}
	} else if vals := quotedValues(args); len(vals) > 0 && strings.HasPrefix(vals[0], "/") {
		// Positional path. Requiring the leading "/" keeps `@Route(name="x")` from being
		// read as the path.
		paths = []string{vals[0]}
	}
	// Two @Route annotations in one docblock are two interfaces for the same method; emit
	// the earlier one now rather than silently dropping it.
	if fs.phpDocPending != nil {
		flushPHPDocPending(w, fs)
	}
	fs.phpDocPending = &phpAttr{paths: paths, verbs: verbs, loc: loc}
}

// flushPHPDocPending emits a docblock @Route as a method interface under the current class
// prefix. A class-level annotation never reaches here: the class line consumes it as prefix.
func flushPHPDocPending(w *collector, fs *fileState) {
	p := fs.phpDocPending
	fs.phpDocPending = nil
	for _, path := range p.paths {
		full := withPrefix(fs.phpAttrPrefix, path)
		for _, v := range p.verbs {
			emitRoute(w, v, full, p.loc, "symfony")
		}
	}
}

// phpSlimReceiver reports whether a receiver is conventionally a Slim/Lumen/FastRoute
// collector. Without this, `$client->get('/url')` would be recorded as a server interface.
func phpSlimReceiver(name string) bool {
	switch name {
	case "app", "router", "route", "routes", "group", "r", "api", "slim":
		return true
	}
	return false
}

// stripPHPComments removes line and block comments while preserving string literals.
// Braces inside comments are the only reason braceDepth used to drift.
func stripPHPComments(line string, fs *fileState) string {
	var b strings.Builder
	var quote byte
	for i := 0; i < len(line); i++ {
		c := line[i]
		if fs.phpInBlockComment {
			if c == '*' && i+1 < len(line) && line[i+1] == '/' {
				fs.phpInBlockComment = false
				i++
			}
			continue
		}
		if quote != 0 {
			b.WriteByte(c)
			if c == '\\' && i+1 < len(line) {
				i++
				b.WriteByte(line[i])
			} else if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '\'', '"':
			quote = c
			b.WriteByte(c)
		case '/':
			if i+1 < len(line) && line[i+1] == '/' {
				return b.String()
			}
			if i+1 < len(line) && line[i+1] == '*' {
				fs.phpInBlockComment = true
				i++
				continue
			}
			b.WriteByte(c)
		case '#':
			// `#[` is a PHP attribute, not a comment.
			if i+1 < len(line) && line[i+1] == '[' {
				b.WriteByte(c)
				continue
			}
			return b.String()
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

// quotedValues extracts every single/double-quoted literal from s.
func quotedValues(s string) []string {
	var out []string
	for i := 0; i < len(s); i++ {
		q := s[i]
		if q != '"' && q != '\'' {
			continue
		}
		for j := i + 1; j < len(s); j++ {
			if s[j] == '\\' {
				j++
				continue
			}
			if s[j] == q {
				out = append(out, s[i+1:j])
				i = j
				break
			}
		}
	}
	return out
}

func quotedVerbs(s string) []string {
	var out []string
	for _, v := range quotedValues(s) {
		v = strings.ToUpper(v)
		switch v {
		case "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS":
			out = append(out, v)
		}
	}
	if len(out) == 0 {
		return []string{"ANY"}
	}
	return out
}

// symfonyVerbs reads methods: ['GET','POST'] / methods: 'GET'. No methods means the
// attribute does not constrain the verb.
func symfonyVerbs(args string) []string {
	loc := rePHPMethodsKw.FindStringIndex(args)
	if loc == nil {
		return []string{"ANY"}
	}
	return quotedVerbs(args[loc[1]:])
}

// phpEmitResource expands Route::resource / Route::apiResource. PHP is the platform's main
// language, and these macros are how most CRUD surfaces are declared.
func phpEmitResource(w *collector, pre, kind, name, line, loc string) {
	actions := map[string]bool{"index": true, "store": true, "show": true, "update": true, "destroy": true}
	if kind == "resource" {
		actions["create"] = true
		actions["edit"] = true
	}
	if m := rePHPOnly.FindStringSubmatch(line); m != nil {
		for a := range actions {
			actions[a] = false
		}
		for _, a := range quotedValues(m[1]) {
			actions[strings.ToLower(a)] = true
		}
	}
	if m := rePHPExcept.FindStringSubmatch(line); m != nil {
		for _, a := range quotedValues(m[1]) {
			actions[strings.ToLower(a)] = false
		}
	}

	base := slashPath(withPrefix(pre, name))
	// Only the last segment names the member: `Route::resource('admin/users', ...)` is
	// `/admin/users/{user}`, not `{admin/user}`.
	member := base + "/{" + rbSingular(lastPathSegment(name)) + "}"
	rows := []struct{ action, verb, path string }{
		{"index", "GET", base},
		{"create", "GET", base + "/create"},
		{"store", "POST", base},
		{"show", "GET", member},
		{"edit", "GET", member + "/edit"},
		{"update", "PUT", member},
		{"update", "PATCH", member},
		{"destroy", "DELETE", member},
	}
	for _, r := range rows {
		if actions[r.action] {
			emitRoute(w, r.verb, r.path, loc, "php")
		}
	}
}

// slashPath makes a path absolute. A resource macro names its path without a leading slash
// (`Route::resource('users')`, `resources :users`) while every other row in routes.txt is
// absolute; leaving it relative puts one row in a different coordinate system than the rest.
func slashPath(p string) string {
	if p == "" {
		return "/"
	}
	if strings.HasPrefix(p, "/") {
		return p
	}
	return "/" + p
}

// lastPathSegment returns the final path segment of a route name, so a nested resource
// (`admin/users`) singularises to `user` rather than `admin/user`.
func lastPathSegment(name string) string {
	trimmed := strings.Trim(name, "/")
	if i := strings.LastIndex(trimmed, "/"); i >= 0 {
		return trimmed[i+1:]
	}
	return trimmed
}

// phpJoinedPrefix joins the prefixes of every open group, outermost first.
func phpJoinedPrefix(fs *fileState) string {
	parts := make([]string, 0, len(fs.phpGroups))
	for _, g := range fs.phpGroups {
		if g.prefix != "" {
			parts = append(parts, g.prefix)
		}
	}
	return strings.Join(parts, "/")
}

// opensBlock reports whether the line contains an opening brace outside string literals.
// Net braceDelta is not enough: `group(function () { Route::get(...); });` opens AND
// closes on one line (delta 0) while its body really did start here.
func opensBlock(line string) bool {
	var quote rune
	for _, r := range line {
		switch {
		case quote != 0:
			if r == quote {
				quote = 0
			}
		case r == '\'' || r == '"':
			quote = r
		case r == '{':
			return true
		}
	}
	return false
}

// phpStatementEnds reports whether s closes a PHP statement, i.e. carries a `;` outside
// string literals. A wrapped `Route::resource(...)` line has none, which is exactly how a
// continued chain is recognised.
func phpStatementEnds(s string) bool {
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if c == '\\' {
				i++
			} else if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '"', '\'':
			quote = c
		case ';':
			return true
		}
	}
	return false
}

// braceDelta counts net brace depth change, skipping braces inside string literals so a
// route like `Route::get('/{id}')` does not look like an opened block.
//
// Escaped quotes (`'\”`) are not modelled: getting one wrong shifts a group's lifetime,
// and a missed pop only affects files that already use the rarely-seen escaped form.
func braceDelta(line string) int {
	d := 0
	var quote rune
	for _, r := range line {
		switch {
		case quote != 0:
			if r == quote {
				quote = 0
			}
		case r == '\'' || r == '"':
			quote = r
		case r == '{':
			d++
		case r == '}':
			d--
		}
	}
	return d
}

// isRailsRouteFile limits Rails matching to routes files. `get '/login'` is also the
// request-spec spelling; scanning spec/ doubles every path in routes.txt and makes 100%
// reconciliation unreachable (two rows, one asset).
func isRailsRouteFile(rel string) bool {
	lower := strings.ToLower(strings.ReplaceAll(rel, "\\", "/"))
	if strings.Contains(lower, "/spec/") || strings.Contains(lower, "/test/") || strings.HasPrefix(lower, "spec/") || strings.HasPrefix(lower, "test/") {
		return false
	}
	base := path.Base(lower)
	return strings.HasPrefix(base, "routes") || strings.HasSuffix(base, "_routes.rb") || strings.Contains(lower, "/routes/")
}

func scanRBRoutes(rel, loc, line string, w *collector, fs *fileState) {
	if !isRailsRouteFile(rel) {
		return
	}
	code := stripRubyComment(line)
	trimmed := strings.TrimSpace(code)
	if trimmed == "" {
		return
	}
	pre := rbJoinedPrefix(fs)

	for _, m := range findAllCode(reRBRoute, code) {
		emitRoute(w, verbFromRouteName(m[1]), withPrefix(pre, m[2]), loc, "rails")
	}
	if reRBRoot.MatchString(trimmed) {
		emitRoute(w, "GET", withPrefix(pre, "/"), loc, "rails")
	}

	ns := ""
	if m := reRBNamespace.FindStringSubmatch(trimmed); m != nil {
		ns = m[1]
	}
	if m := reRBScope.FindStringSubmatch(trimmed); m != nil {
		ns = m[1]
	}
	resPrefix := ""
	if m := reRBResource.FindStringSubmatch(trimmed); m != nil {
		plural := m[1] == "resources"
		name, opts := m[2], m[3]
		resPath := name
		if pm := reRBPathOpt.FindStringSubmatch(opts); pm != nil {
			resPath = pm[1]
		}
		rbEmitResource(w, pre, resPath, plural, opts, loc)
		if plural && reRBDo.MatchString(code) {
			resPrefix = withPrefix(pre, resPath) + "/:" + rbSingular(name) + "_id"
		}
	}

	opens := reRBDo.MatchString(code)
	if opens {
		fs.rbDepth++
		p := ns
		if p == "" {
			p = resPrefix
		} else if resPrefix != "" {
			p = withPrefix(ns, resPrefix)
		}
		if p != "" {
			fs.rbScopes = append(fs.rbScopes, rbScope{prefix: p, depth: fs.rbDepth})
		}
	}
	// Rails blocks close with `end`, which need not stand alone on its line:
	// `namespace :admin do resources :users end` opens AND closes in one statement. Only
	// recognising a bare `end` line left that scope open, and its prefix leaked into every
	// route after it (`/health` became `/users/:user_id/health`).
	//
	// The closer is counted on the same line only when that line also carries `do`, so a
	// one-line `if x then y end` (never a scope here) cannot pop a scope it did not open.
	for n := rbEndCount(trimmed, opens); n > 0; n-- {
		fs.rbDepth--
		for len(fs.rbScopes) > 0 && fs.rbScopes[len(fs.rbScopes)-1].depth > fs.rbDepth {
			fs.rbScopes = fs.rbScopes[:len(fs.rbScopes)-1]
		}
	}
}

// rbEndCount counts the block closers on a line. With `do` present the line can carry its
// own `end`; otherwise only a leading `end` closes, because `end` appearing later on a
// route line is part of an argument or a string.
func rbEndCount(trimmed string, hasDo bool) int {
	if hasDo {
		// Strings are stripped first: `get '/end'` must not close a block.
		return len(reRBEndTok.FindAllString(stripQuoted(trimmed), -1))
	}
	if reRBEndLead.MatchString(trimmed) {
		return 1
	}
	return 0
}

// rbJoinedPrefix joins the prefixes of every open Rails block, outermost first.
func rbJoinedPrefix(fs *fileState) string {
	acc := ""
	for _, s := range fs.rbScopes {
		acc = withPrefix(acc, s.prefix)
	}
	return acc
}

// rbEmitResource expands a Rails `resources`/`resource` macro into the interfaces it
// actually registers. Emitting only the macro name is a false negative that hides the
// whole REST surface; the 6 (or 4) rows are the ones an API audit has to look at.
func rbEmitResource(w *collector, pre, resPath string, plural bool, opts, loc string) {
	actions := map[string]bool{}
	if plural {
		for _, a := range []string{"index", "create", "show", "update", "destroy"} {
			actions[a] = true
		}
	} else {
		for _, a := range []string{"create", "show", "update", "destroy"} {
			actions[a] = true
		}
	}
	rbFilterActions(actions, opts)

	member := "/:id"
	if !plural {
		member = ""
	}
	base := slashPath(withPrefix(pre, resPath))
	type emit struct{ action, verb, suffix string }
	var rows []emit
	if plural {
		rows = []emit{
			{"index", "GET", ""},
			{"create", "POST", ""},
			{"show", "GET", member},
			{"update", "PATCH", member},
			{"update", "PUT", member},
			{"destroy", "DELETE", member},
		}
	} else {
		rows = []emit{
			{"create", "POST", ""},
			{"show", "GET", ""},
			{"update", "PATCH", ""},
			{"update", "PUT", ""},
			{"destroy", "DELETE", ""},
		}
	}
	for _, r := range rows {
		if !actions[r.action] {
			continue
		}
		emitRoute(w, r.verb, base+r.suffix, loc, "rails")
	}
}

func rbFilterActions(actions map[string]bool, opts string) {
	pick := func(re *regexp.Regexp) []string {
		m := re.FindStringSubmatch(opts)
		if m == nil {
			return nil
		}
		v := m[1]
		if v == "" {
			v = m[2]
		}
		return reRBSymbol.FindAllString(v, -1)
	}
	if only := pick(reRBOnly); len(only) > 0 {
		for a := range actions {
			actions[a] = false
		}
		for _, a := range only {
			actions[a] = true
		}
	}
	for _, a := range pick(reRBExcept) {
		actions[a] = false
	}
}

func rbSingular(name string) string {
	switch {
	case strings.HasSuffix(name, "ies") && len(name) > 3:
		return name[:len(name)-3] + "y"
	case strings.HasSuffix(name, "sses"), strings.HasSuffix(name, "shes"),
		strings.HasSuffix(name, "ches"), strings.HasSuffix(name, "xes"), strings.HasSuffix(name, "zes"):
		return name[:len(name)-2]
	case strings.HasSuffix(name, "s") && len(name) > 1:
		return name[:len(name)-1]
	}
	return name
}

// stripRubyComment removes a trailing # comment while preserving string literals.
func stripRubyComment(line string) string {
	var quote byte
	for i := 0; i < len(line); i++ {
		c := line[i]
		if quote != 0 {
			if c == '\\' {
				i++
			} else if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '\'', '"':
			quote = c
		case '#':
			return line[:i]
		}
	}
	return line
}

// scanCsRoutes covers ASP.NET Core: attribute routing (`[Route]` + `[HttpGet]`) and
// minimal APIs (`app.MapGet`). `.cs` was already a recognised language with no scanner,
// so every .NET project contributed zero routes to the denominator.
func scanCsRoutes(rel, loc, line string, w *collector, fs *fileState) {
	trimmed := strings.TrimSpace(line)
	if fs.csMapPrefixes == nil {
		fs.csMapPrefixes = map[string]string{}
	}
	for _, m := range findAllCode(reCsMapGroup, line) {
		fs.csMapPrefixes[m[1]] = withPrefix(fs.csMapPrefixes[m[2]], m[3])
	}
	for _, m := range findAllCode(reCsMap, line) {
		p := m[3]
		if pre := fs.csMapPrefixes[m[1]]; pre != "" {
			p = withPrefix(pre, p)
		}
		emitRoute(w, strings.ToUpper(m[2]), p, loc, "dotnet")
	}
	for _, m := range findAllCode(reCsMapMethods, line) {
		p := m[2]
		if pre := fs.csMapPrefixes[m[1]]; pre != "" {
			p = withPrefix(pre, p)
		}
		for _, v := range quotedVerbs(m[3]) {
			emitRoute(w, v, p, loc, "dotnet")
		}
	}

	isClass := reCsClass.MatchString(stripQuoted(trimmed))
	// A class nested inside the controller (a DTO declared next to the actions) is not a
	// new controller: its [Route]/absence of one must not clear the controller prefix. The
	// depth test also accepts a class sitting directly in a `namespace X { ... }` body.
	topLevel := isClass && fs.csDepth <= fs.csNsDepth
	if reCsNamespace.MatchString(stripQuoted(trimmed)) {
		// `namespace X {` puts its body one level deeper; `namespace X;` is file-scoped and
		// leaves classes at depth 0.
		if strings.Contains(stripQuoted(trimmed), "{") {
			fs.csNsDepth = fs.csDepth + 1
		} else {
			fs.csNsDepth = fs.csDepth
		}
	}
	if rm := findCode(reCsRoute, line); rm != nil {
		paths := csPaths(rm[1])
		switch {
		case topLevel:
			fs.csPrefixes = csSubstitute(paths, csClassName(trimmed))
			fs.csPending = nil
		case isClass:
			// Nested type carrying [Route]: not a controller boundary, and not an interface
			// either — drop the attribute instead of emitting a method route for it.
			fs.csPending = nil
		default:
			if fs.csPending != nil {
				csFlush(w, fs)
			}
			fs.csPending = &csAnn{paths: paths, loc: loc}
		}
	} else if isClass {
		switch {
		case !topLevel:
			fs.csPending = nil
		case fs.csPending != nil:
			fs.csPrefixes = csSubstitute(fs.csPending.paths, csClassName(trimmed))
			fs.csPending = nil
		default:
			// A new controller without [Route] must not inherit the previous prefix.
			fs.csPrefixes = nil
		}
	}

	if hm := findCode(reCsHttp, line); hm != nil {
		verb := strings.ToUpper(hm[1])
		paths := csPaths(hm[2])
		if fs.csPending != nil {
			csEmit(w, fs.csPrefixes, fs.csPending.paths, paths, verb, fs.csPending.loc)
			fs.csPending = nil
		} else {
			csEmit(w, fs.csPrefixes, nil, paths, verb, loc)
		}
	}

	// A method signature with a bare [Route] and no verb attribute is still an interface.
	if fs.csPending != nil && !isClass && !strings.HasPrefix(trimmed, "[") {
		csFlush(w, fs)
	}
}

func csFlush(w *collector, fs *fileState) {
	if fs.csPending == nil {
		return
	}
	p := fs.csPending
	fs.csPending = nil
	csEmit(w, fs.csPrefixes, p.paths, nil, "ANY", p.loc)
}

func csEmit(w *collector, prefixes, classPaths, methodPaths []string, verb, loc string) {
	if len(prefixes) == 0 {
		prefixes = []string{""}
	}
	if len(classPaths) == 0 {
		classPaths = []string{""}
	}
	if len(methodPaths) == 0 {
		methodPaths = []string{""}
	}
	for _, pre := range prefixes {
		for _, base := range classPaths {
			for _, p := range methodPaths {
				full := withPrefix(pre, base)
				// A leading slash on a method template is an ASP.NET absolute route: it
				// overrides the controller prefix instead of appending to it.
				if strings.HasPrefix(p, "/") || strings.HasPrefix(p, "~/") {
					full = "/" + strings.Trim(strings.TrimPrefix(p, "~/"), "/")
				} else if p != "" {
					full = withPrefix(full, p)
				}
				if full == "/" && pre == "" && base == "" && p == "" {
					// No class route and no method route: conventional routing decides the
					// URL, so emit an honest placeholder instead of claiming "/".
					full = ""
				}
				// ASP.NET method templates are often written as "{id}" without a leading
				// slash; withPrefix only adds one when there is a prefix.
				if full != "" && !strings.HasPrefix(full, "/") {
					full = "/" + full
				}
				emitRoute(w, verb, full, loc, "dotnet")
			}
		}
	}
}

// csPaths extracts the positional template from an attribute argument list. `Name = "x"`
// is metadata, not a path.
func csPaths(args string) []string {
	vals := quotedValues(args)
	if len(vals) == 0 {
		return []string{""}
	}
	if i := strings.Index(args, vals[0]); i > 0 && strings.Contains(args[:i], "=") {
		return []string{""}
	}
	return vals[:1]
}

func csClassName(line string) string {
	m := reCsClass.FindStringSubmatch(stripQuoted(line))
	if m == nil {
		return ""
	}
	return strings.TrimSuffix(m[1], "Controller")
}

func csSubstitute(paths []string, controller string) []string {
	if controller == "" {
		return paths
	}
	out := make([]string, 0, len(paths))
	for _, p := range paths {
		p = strings.ReplaceAll(p, "[controller]", controller)
		p = strings.ReplaceAll(p, "[Controller]", controller)
		out = append(out, p)
	}
	return out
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
