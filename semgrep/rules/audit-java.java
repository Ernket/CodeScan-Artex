import java.io.File;
import java.io.InputStream;
import java.io.ObjectInputStream;
import java.io.StringReader;
import java.net.URL;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.List;
import java.util.Map;

import javax.naming.Context;
import javax.naming.directory.DirContext;
import javax.naming.directory.SearchControls;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.xml.parsers.DocumentBuilder;
import org.apache.ibatis.annotations.Select;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

class Demo {
    void sqliReachable(HttpServletRequest req, Statement st) throws Exception {
        String id = req.getParameter("id");
        // ruleid: audit.java.sql-concat-taint
        st.executeQuery("SELECT * FROM t WHERE id=" + id);
    }

    void sqliSanitized(HttpServletRequest req, Statement st) throws Exception {
        int id = Integer.parseInt(req.getParameter("id"));
        // ok: audit.java.sql-concat-taint
        st.executeQuery("SELECT * FROM t WHERE id=" + id);
    }

    void authz(HttpSecurity http) throws Exception {
        // ruleid: audit.java.spring-permit-all
        http.authorizeHttpRequests().requestMatchers("/api/public/**").permitAll();
    }

    void cors(CorsConfiguration cfg) {
        // ruleid: audit.java.cors-wildcard
        cfg.addAllowedOrigin("*");
    }

    void commandReachable(HttpServletRequest req) throws Exception {
        String host = req.getParameter("host");
        // ruleid: audit.java.command-taint
        Runtime.getRuntime().exec("ping -c 1 " + host);

        // ruleid: audit.java.command-taint
        new ProcessBuilder("sh", "-c", "ping -c 1 " + req.getParameter("h"));
    }

    void commandSanitized(HttpServletRequest req) throws Exception {
        int n = Integer.parseInt(req.getParameter("n"));
        // ok: audit.java.command-taint
        Runtime.getRuntime().exec("ping -c 1 " + n);
    }

    void deserializationReachable(HttpServletRequest req) throws Exception {
        // ruleid: audit.java.deserialization-taint
        new ObjectInputStream(req.getInputStream()).readObject();
    }

    void xxeReachable(HttpServletRequest req, DocumentBuilder db) throws Exception {
        // ruleid: audit.java.xxe-taint
        db.parse(req.getInputStream());
    }

    void spelReachable(HttpServletRequest req, SpelExpressionParser parser) {
        // ruleid: audit.java.expression-injection-taint
        parser.parseExpression(req.getParameter("expr"));
    }

    void ssrfReachable(HttpServletRequest req) throws Exception {
        // ruleid: audit.java.ssrf-taint
        new URL(req.getParameter("u")).openConnection();

        // ok: audit.java.ssrf-taint
        new URL("https://api.internal/health").openConnection();
    }

    void pathReachable(HttpServletRequest req) throws Exception {
        // ruleid: audit.java.path-traversal-taint
        new File(req.getParameter("p"));

        // ok: audit.java.path-traversal-taint
        new File("/etc/fixed.conf");
    }

    void jndiReachable(Context ctx, String name) throws Exception {
        // ruleid: audit.java.jndi-lookup
        ctx.lookup(name);

        // ok: audit.java.jndi-lookup
        ctx.lookup("java:comp/env/jdbc/app");
    }

    void jacksonReachable(ObjectMapper mapper, PolymorphicTypeValidator whitelistValidator) {
        // ruleid: audit.java.jackson-default-typing
        mapper.enableDefaultTyping(ObjectMapper.DefaultTyping.NON_FINAL);

        // ok: audit.java.jackson-default-typing
        mapper.activateDefaultTyping(whitelistValidator, ObjectMapper.DefaultTyping.NON_FINAL);

        // ok: audit.java.jackson-default-typing
        mapper.enable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES);
    }

    void xmlDecoderReachable(HttpServletRequest req) {
        // ruleid: audit.java.xmldecoder
        new XMLDecoder(req.getInputStream());

        // ok: audit.java.xmldecoder
        DocumentBuilderFactory.newInstance();
    }

    void yamlReachable(InputStream in) {
        // ruleid: audit.java.unsafe-yaml
        new Yaml().load(in);

        // ok: audit.java.unsafe-yaml
        new Yaml(new SafeConstructor()).load(in);
    }

    void templateReachable(HttpServletRequest req, TemplateEngine engine, IContext ctx) {
        // ruleid: audit.java.template-injection-taint
        engine.process(req.getParameter("t"), ctx);

        // ok: audit.java.template-injection-taint
        engine.process("index", ctx);
    }

    void ldapReachable(HttpServletRequest req, DirContext ctx) throws Exception {
        // ruleid: audit.java.ldap-injection-taint
        ctx.search("ou=users", "(uid=" + req.getParameter("u") + ")", new SearchControls());

        // ok: audit.java.ldap-injection-taint
        ctx.search("ou=users", "(uid=fixed)", new SearchControls());
    }

    void redirectReachable(HttpServletRequest req, HttpServletResponse resp) throws Exception {
        // ruleid: audit.java.open-redirect-taint
        resp.sendRedirect(req.getParameter("next"));

        // ok: audit.java.open-redirect-taint
        resp.sendRedirect("/dashboard");
    }

    void annotatedParam(@RequestParam("name") String q, Statement st) throws Exception {
        // ruleid: audit.java.sql-concat-taint
        st.executeQuery("select * from t where name='" + q + "'");
    }

    void annotatedParamSanitized(@RequestParam String q, Statement st) throws Exception {
        int n = Integer.parseInt(q);
        // ok: audit.java.sql-concat-taint
        st.executeQuery("select * from t where n=" + n);
    }

    void requestBodyGetter(@RequestBody Map<String, Object> body, Statement st) throws SQLException {
        // ruleid: audit.java.sql-concat-taint
        st.executeQuery("select * from t where name='" + body.get("name") + "'");
    }

    void jdbcTemplateList(HttpServletRequest req, JdbcTemplate jdbc) {
        // ruleid: audit.java.sql-concat-taint
        jdbc.queryForList("select * from t where name='" + req.getParameter("name") + "'");
    }

    void annotatedCommand(@RequestParam("c") String c) throws Exception {
        // ruleid: audit.java.command-taint
        Runtime.getRuntime().exec("ping -c 1 " + c);
    }

    void yamlDefaultConstructor(InputStream in) {
        // ruleid: audit.java.unsafe-yaml
        new Yaml(new Constructor()).load(in);
    }

    void commandVariableReachable(HttpServletRequest req) throws Exception {
        Runtime rt = Runtime.getRuntime();
        // ruleid: audit.java.command-taint
        rt.exec(req.getParameter("c"));
    }

    void sqlPrepareStatementReachable(HttpServletRequest req, Connection conn) throws Exception {
        String id = req.getParameter("id");
        // ruleid: audit.java.sql-concat-taint
        conn.prepareStatement("select * from t where id=" + id);
    }

    void sqlCreateQueryReachable(HttpServletRequest req, Session session) throws Exception {
        String name = req.getParameter("name");
        // ruleid: audit.java.sql-concat-taint
        session.createQuery("from User where name='" + name + "'");
    }

    void templateSourceReachable(HttpServletRequest req) {
        // ruleid: audit.java.template-injection-taint
        new Template("user.ftl", new StringReader(req.getParameter("t")));
    }

    void filesCopyMoveReachable(HttpServletRequest req) throws Exception {
        Path fixed = Paths.get("/tmp/fixed");
        // ruleid: audit.java.path-traversal-taint
        Files.copy(fixed, Paths.get(req.getParameter("d")));
        // ruleid: audit.java.path-traversal-taint
        Files.move(fixed, Paths.get(req.getParameter("d")));
    }
}

interface Mapper {
    // ruleid: audit.java.mybatis-dollar-annotation
    @Select("select * from t where name = '${name}'")
    List<User> byName(String name);

    // ok: audit.java.mybatis-dollar-annotation
    @Select("select * from t where id = #{id}")
    List<User> byId(String id);
}

class P1Demo {
    void sqlExecuteReachable(HttpServletRequest req, Statement st) throws Exception {
        // ruleid: audit.java.sql-concat-taint
        st.execute("delete from t where id=" + req.getParameter("id"));
    }

    void sqlExecuteNonStatement(HttpServletRequest req, Executor exec) throws Exception {
        // ok: audit.java.sql-concat-taint
        exec.execute("echo " + req.getParameter("x"));
    }

    void xxeDateParseNotXml(HttpServletRequest req) {
        // ok: audit.java.xxe-taint
        LocalDate.parse(req.getParameter("d"));
    }

    void xxeDateFormatNotXml(HttpServletRequest req, SimpleDateFormat sdf) throws Exception {
        // ok: audit.java.xxe-taint
        sdf.parse(req.getParameter("d"));
    }

    void jndiCacheLookupNotJndi(HttpServletRequest req, Cache cache) {
        // ok: audit.java.jndi-lookup
        cache.lookup(req.getParameter("x"));
    }

    void ldapCacheSearchNotLdap(HttpServletRequest req, Cache cache) {
        // ok: audit.java.ldap-injection-taint
        cache.search("x", req.getParameter("q"));
    }

    void pathVariableReachable(@PathVariable String id, Statement st) throws Exception {
        // ruleid: audit.java.sql-concat-taint
        st.executeQuery("select * from t where id='" + id + "'");
    }

    void requestHeaderReachable(@RequestHeader("X-User") String user, Statement st) throws Exception {
        // ruleid: audit.java.sql-concat-taint
        st.executeQuery("select * from t where u='" + user + "'");
    }

    void cookieValueReachable(@CookieValue("sid") String sid, Statement st) throws Exception {
        // ruleid: audit.java.sql-concat-taint
        st.executeQuery("select * from t where s='" + sid + "'");
    }

    void requestParamNoArgReachable(@RequestParam String q, Statement st) throws Exception {
        // ruleid: audit.java.sql-concat-taint
        st.executeQuery("select * from t where name='" + q + "'");
    }

    void modelAttributeReachable(@ModelAttribute("q") String q, Statement st) throws Exception {
        // ruleid: audit.java.sql-concat-taint
        st.executeQuery("select * from t where name='" + q + "'");
    }

    void requestPartReachable(@RequestPart("q") String q, Statement st) throws Exception {
        // ruleid: audit.java.sql-concat-taint
        st.executeQuery("select * from t where name='" + q + "'");
    }

    void pathInfoReachable(HttpServletRequest req, Statement st) throws Exception {
        // ruleid: audit.java.sql-concat-taint
        st.executeQuery("select * from t where p='" + req.getPathInfo() + "'");
    }

    void parameterValuesReachable(HttpServletRequest req, Statement st) throws Exception {
        // ruleid: audit.java.sql-concat-taint
        st.executeQuery("select * from t where p='" + req.getParameterValues("id") + "'");
    }

    void partsReachable(HttpServletRequest req, Statement st) throws Exception {
        // ruleid: audit.java.sql-concat-taint
        st.executeQuery("select * from t where p='" + req.getParts() + "'");
    }

    void ssrfRestTemplateEntity(HttpServletRequest req, RestTemplate rt) {
        // ruleid: audit.java.ssrf-taint
        rt.getForEntity(req.getParameter("u"), String.class);
    }

    void ssrfRestTemplateDelete(HttpServletRequest req, RestTemplate rt) {
        // ruleid: audit.java.ssrf-taint
        rt.delete(req.getParameter("u"));
    }

    void ssrfWebClientGet(HttpServletRequest req, WebClient wc) {
        // ruleid: audit.java.ssrf-taint
        wc.get().uri(req.getParameter("u"));
    }

    void ssrfOkHttp(HttpServletRequest req) {
        // ruleid: audit.java.ssrf-taint
        new Request.Builder().url(req.getParameter("u"));
    }

    void pathOfReachable(HttpServletRequest req) throws Exception {
        // ruleid: audit.java.path-traversal-taint
        Path.of(req.getParameter("p"));
    }

    void randomAccessFileReachable(HttpServletRequest req) throws Exception {
        // ruleid: audit.java.path-traversal-taint
        new RandomAccessFile(req.getParameter("p"), "r");
    }

    void filesDeleteReachable(HttpServletRequest req) throws Exception {
        // ruleid: audit.java.path-traversal-taint
        Files.delete(Path.of(req.getParameter("p")));
    }

    void filesReadAllLinesReachable(HttpServletRequest req) throws Exception {
        // ruleid: audit.java.path-traversal-taint
        Files.readAllLines(Path.of(req.getParameter("p")));
    }

    void filesNewOutputStreamReachable(HttpServletRequest req) throws Exception {
        // ruleid: audit.java.path-traversal-taint
        Files.newOutputStream(Path.of(req.getParameter("p")));
    }

    void redirectViewReachable(HttpServletRequest req) {
        // ruleid: audit.java.open-redirect-taint
        new RedirectView(req.getParameter("next"));
    }

    String redirectStringReachable(HttpServletRequest req) {
        // ruleid: audit.java.open-redirect-taint
        return "redirect:" + req.getParameter("next");
    }

    // ruleid: audit.java.spring-permit-all
    @PermitAll
    void permitAllEndpoint() {
    }

    void anyRequestPermitAll(HttpSecurity http) throws Exception {
        // ruleid: audit.java.spring-permit-all
        http.authorizeHttpRequests().anyRequest().permitAll();
    }

    void corsPatterns(CorsConfiguration cfg) {
        // ruleid: audit.java.cors-wildcard
        cfg.allowedOriginPatterns("*");
    }

    // ruleid: audit.java.cors-wildcard
    @CrossOrigin(origins = "*")
    void crossOriginEndpoint() {
    }

    void fastjsonObject(HttpServletRequest req) {
        // ruleid: audit.java.deserialization-taint
        JSONObject.parseObject(req.getParameter("j"));
    }

    // ruleid: audit.java.jackson-default-typing
    @JsonTypeInfo(use = JsonTypeInfo.Id.MINIMAL_CLASS)
    static class MiniClassBean {
    }
}

@RestController
@RequestMapping("/api")
public class ApiController {
    @GetMapping("/search")
    public String search(@RequestParam String q,
                         MultipartFile file,
                         jakarta.servlet.http.HttpServletRequest req,
                         jakarta.servlet.http.HttpServletResponse resp,
                         Statement st) throws Exception {
        // ruleid: audit.java.sql-concat-taint
        st.executeQuery("select * from t where name='" + q + "'");

        // ruleid: audit.java.path-traversal-taint
        new File(file.getOriginalFilename());

        // ruleid: audit.java.open-redirect-taint
        resp.sendRedirect(req.getParameter("next"));
    }
}

class NewSinksDemo {
    void ssrfNewSinks(HttpServletRequest req, RestTemplate restTemplate,
                      Map<String, String> map, UserRepository repository) {
        // ok: audit.java.ssrf-taint
        new URL(req.getParameter("u"));
        // ok: audit.java.ssrf-taint
        URI.create(req.getParameter("u"));
        // ruleid: audit.java.ssrf-taint
        new URL(req.getParameter("u")).openConnection();
        // ruleid: audit.java.ssrf-taint
        restTemplate.put(req.getParameter("u"), null);
        // ok: audit.java.ssrf-taint
        map.put(req.getParameter("k"), "v");
        // ok: audit.java.ssrf-taint
        repository.delete(req.getParameter("id"));
        // ruleid: audit.java.ssrf-taint
        restTemplate.execute(req.getParameter("u"), HttpMethod.GET, null, null);
        // ruleid: audit.java.ssrf-taint
        restTemplate.patchForObject(req.getParameter("u"), null, String.class);
        // ruleid: audit.java.ssrf-taint
        restTemplate.headForHeaders(req.getParameter("u"));
        // ruleid: audit.java.ssrf-taint
        WebClient.create(req.getParameter("u"));
        // ruleid: audit.java.ssrf-taint
        HttpUrl.parse(req.getParameter("u"));
        // ruleid: audit.java.ssrf-taint
        new HttpGet(req.getParameter("u"));
        // ruleid: audit.java.ssrf-taint
        HttpRequest.newBuilder().uri(req.getParameter("u"));
    }

    void xxeChained(HttpServletRequest req, SAXParserFactory factory, JAXBContext jaxbContext,
                    JsonParser parser, org.xml.sax.helpers.DefaultHandler handler) throws Exception {
        // ruleid: audit.java.xxe-taint
        DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(req.getInputStream());
        // ruleid: audit.java.xxe-taint
        factory.newSAXParser().parse(req.getInputStream(), handler);
        // ruleid: audit.java.xxe-taint
        new SAXReader().read(req.getInputStream());
        // ruleid: audit.java.xxe-taint
        jaxbContext.createUnmarshaller().unmarshal(req.getInputStream());
        String tainted = req.getParameter("j");
        // ok: audit.java.xxe-taint
        parser.parse(tainted);
    }

    void xxeTypedDocumentBuilder(HttpServletRequest req, DocumentBuilder parser) throws Exception {
        // ruleid: audit.java.xxe-taint
        parser.parse(req.getInputStream());
    }

    void xxeTypedSaxParser(HttpServletRequest req, SAXParser parser,
                           org.xml.sax.helpers.DefaultHandler handler) throws Exception {
        // ruleid: audit.java.xxe-taint
        parser.parse(req.getInputStream(), handler);
    }

    void xxeStaxJdom(HttpServletRequest req, XMLInputFactory factory, SAXBuilder saxBuilder) throws Exception {
        // ruleid: audit.java.xxe-taint
        factory.createXMLStreamReader(req.getInputStream());
        // ruleid: audit.java.xxe-taint
        factory.createXMLEventReader(req.getInputStream());
        // ruleid: audit.java.xxe-taint
        saxBuilder.build(req.getInputStream());
    }

    void commandProcessBuilder(HttpServletRequest req, ProcessBuilder pb) throws Exception {
        // ok: audit.java.command-taint
        new ProcessBuilder("ls", req.getParameter("dir"));
        // ruleid: audit.java.command-taint
        new ProcessBuilder("sh", "-c", req.getParameter("c"));
        // ruleid: audit.java.command-taint
        new ProcessBuilder("cmd", "/c", req.getParameter("c"));
        // ruleid: audit.java.command-taint
        new ProcessBuilder("powershell", "-Command", req.getParameter("c"));
        // ruleid: audit.java.command-taint
        pb.command("bash", "-c", req.getParameter("c"));
        // ruleid: audit.java.command-taint
        pb.command(req.getParameter("prog"));
    }

    void expressionEngines(HttpServletRequest req, ScriptEngine scriptEngine, Object imageProcessor,
                           GroovyShell shell, SpelExpressionParser parser) {
        // ruleid: audit.java.expression-injection-taint
        scriptEngine.eval(req.getParameter("expr"));
        // ok: audit.java.expression-injection-taint
        imageProcessor.eval(req.getParameter("expr"));
        // ok: audit.java.expression-injection-taint
        parser.parseExpression("1 + 1");
        // ruleid: audit.java.expression-injection-taint
        new GroovyShell().evaluate(req.getParameter("expr"));
        // ruleid: audit.java.expression-injection-taint
        shell.evaluate(req.getParameter("expr"));
    }

    void templateEngines(HttpServletRequest req, TemplateEngine templateEngine, Object imageProcessor,
                         VelocityContext ctx, java.io.Writer writer) {
        // ruleid: audit.java.template-injection-taint
        templateEngine.process(req.getParameter("t"), ctx);
        // ok: audit.java.template-injection-taint
        imageProcessor.process(req.getParameter("t"), ctx);
        // ok: audit.java.template-injection-taint
        markdownRenderer.render(req.getParameter("md"));
        // ruleid: audit.java.template-injection-taint
        Velocity.evaluate(ctx, writer, "log", req.getParameter("tpl"));
    }

    void jacksonValidators(ObjectMapper mapper, UnsafeValidator unsafeValidator,
                           AllowAllValidator allowAllValidator, SafeValidator safeValidator,
                           WhitelistValidator whitelistValidator2) {
        // ruleid: audit.java.jackson-default-typing
        mapper.activateDefaultTyping(unsafeValidator, ObjectMapper.DefaultTyping.NON_FINAL);
        // ruleid: audit.java.jackson-default-typing
        mapper.activateDefaultTyping(allowAllValidator, ObjectMapper.DefaultTyping.NON_FINAL);
        // ok: audit.java.jackson-default-typing
        mapper.activateDefaultTyping(safeValidator, ObjectMapper.DefaultTyping.NON_FINAL);
        // ok: audit.java.jackson-default-typing
        mapper.activateDefaultTyping(whitelistValidator2, ObjectMapper.DefaultTyping.NON_FINAL);
    }

    void yamlSafeVariable(InputStream in) {
        SafeConstructor sc = new SafeConstructor();
        // ok: audit.java.unsafe-yaml
        new Yaml(sc).load(in);
    }

    void pathNewSinks(HttpServletRequest req, ResourceLoader resourceLoader) throws Exception {
        String p = req.getParameter("p");
        // ruleid: audit.java.path-traversal-taint
        Files.readString(p);
        // ruleid: audit.java.path-traversal-taint
        Files.writeString(p, "x");
        // ruleid: audit.java.path-traversal-taint
        Files.lines(p);
        // ruleid: audit.java.path-traversal-taint
        Files.list(p);
        // ruleid: audit.java.path-traversal-taint
        Files.walk(p);
        // ruleid: audit.java.path-traversal-taint
        Thread.currentThread().getContextClassLoader().getResourceAsStream(req.getParameter("r"));
        // ruleid: audit.java.path-traversal-taint
        resourceLoader.getResource(req.getParameter("r"));
        // ruleid: audit.java.path-traversal-taint
        new ZipInputStream(req.getInputStream());
    }

    void jndiTemplateLookup(JndiTemplate jndiTemplate, HttpServletRequest req) {
        // ruleid: audit.java.jndi-lookup
        jndiTemplate.lookup(req.getParameter("name"));
        // ok: audit.java.jndi-lookup
        jndiTemplate.lookup("java:comp/env/jdbc/app");
    }

    void ldapTemplateSearch(HttpServletRequest req, LdapTemplate ldapTemplate) throws Exception {
        // ruleid: audit.java.ldap-injection-taint
        ldapTemplate.search(req.getParameter("filter"), new SearchControls());
        // ruleid: audit.java.ldap-injection-taint
        ldapTemplate.search("ou=users", "(uid=" + req.getParameter("u") + ")", new SearchControls());
    }

    void authzAndCorsOk(HttpSecurity http, CorsConfiguration cfg) throws Exception {
        // ok: audit.java.spring-permit-all
        http.authorizeHttpRequests().requestMatchers("/api/private/**").authenticated();
        // ruleid: audit.java.spring-permit-all
        http.authorizeHttpRequests().requestMatchers("/a", "/b").permitAll();
        // ok: audit.java.cors-wildcard
        cfg.addAllowedOrigin("https://app.example.com");
        // ruleid: audit.java.cors-wildcard
        cfg.addAllowedOriginPattern("*");
    }

    // ruleid: audit.java.spring-permit-all
    @PreAuthorize(value = "permitAll()")
    void preAuthorizeValue() {
    }

    // ruleid: audit.java.cors-wildcard
    @CrossOrigin(origins = {"*"}, maxAge = 3600)
    void crossOriginArray() {
    }

    void deserializationReadUnshared(HttpServletRequest req) throws Exception {
        // ruleid: audit.java.deserialization-taint
        new ObjectInputStream(req.getInputStream()).readUnshared();
        // ok: audit.java.deserialization-taint
        JSON.parseObject("{\"a\":1}");
    }
}


class FixFixtures {
    void deserializationMore(HttpServletRequest req, XStream xs) {
        // ruleid: audit.java.deserialization-taint
        xs.fromXML(req.getParameter("x"));
        // ruleid: audit.java.deserialization-taint
        JSON.parseArray(req.getParameter("x"));
        // ruleid: audit.java.deserialization-taint
        JSONArray.parseArray(req.getParameter("x"));
    }

    void sqlMore(HttpServletRequest req, Connection conn, EntityManager em) throws Exception {
        // ruleid: audit.java.sql-concat-taint
        conn.createStatement().execute("delete from t where id=" + req.getParameter("id"));
        // ruleid: audit.java.sql-concat-taint
        em.createQuery("from User where name='" + req.getParameter("name") + "'");
        // ruleid: audit.java.sql-concat-taint
        em.createNativeQuery("select * from t where name='" + req.getParameter("name") + "'");
    }

    void pathMore(HttpServletRequest req, Path base) throws Exception {
        // ruleid: audit.java.path-traversal-taint
        base.resolve(req.getParameter("p"));
        // ruleid: audit.java.path-traversal-taint
        base.resolveSibling(req.getParameter("p"));
        // ruleid: audit.java.path-traversal-taint
        new FileOutputStream(req.getParameter("p"), true);
        // ruleid: audit.java.path-traversal-taint
        new FileReader(req.getParameter("p"));
        // ruleid: audit.java.path-traversal-taint
        new FileWriter(req.getParameter("p"), true);
        // ruleid: audit.java.path-traversal-taint
        new PrintWriter(req.getParameter("p"));
        // ruleid: audit.java.path-traversal-taint
        new PrintStream(req.getParameter("p"));
        // ruleid: audit.java.path-traversal-taint
        new ZipFile(req.getParameter("p"));
        // ruleid: audit.java.path-traversal-taint
        new JarFile(req.getParameter("p"));
        // ruleid: audit.java.path-traversal-taint
        Files.createFile(Path.of(req.getParameter("p")));
        // ruleid: audit.java.path-traversal-taint
        Files.createDirectory(Path.of(req.getParameter("p")));
        // ruleid: audit.java.path-traversal-taint
        Files.createDirectories(Path.of(req.getParameter("p")));
        // ruleid: audit.java.path-traversal-taint
        Files.newBufferedReader(Path.of(req.getParameter("p")));
        // ruleid: audit.java.path-traversal-taint
        Files.newBufferedWriter(Path.of(req.getParameter("p")));
        // ruleid: audit.java.path-traversal-taint
        Files.createSymbolicLink(Path.of("/tmp/link"), Path.of(req.getParameter("p")));
    }

    void ssrfNotClients(HttpServletRequest req, RedisTemplate redisClient, ApiRepository apiRepo) {
        // ok: audit.java.ssrf-taint
        redisClient.delete(req.getParameter("key"));
        // ok: audit.java.ssrf-taint
        apiRepo.getForObject(req.getParameter("u"), String.class);
    }

    void redirectMore(HttpServletRequest req, HttpHeaders headers,
                      RedirectView rv, ResponseEntity.BodyBuilder builder) {
        // ruleid: audit.java.open-redirect-taint
        ResponseEntity.location(req.getParameter("next"));
        // ruleid: audit.java.open-redirect-taint
        ResponseEntity.created(req.getParameter("next"));
        // ruleid: audit.java.open-redirect-taint
        ResponseEntity.seeOther(req.getParameter("next"));
        // ruleid: audit.java.open-redirect-taint
        ResponseEntity.temporaryRedirect(req.getParameter("next"));
        // ruleid: audit.java.open-redirect-taint
        ResponseEntity.permanentRedirect(req.getParameter("next"));
        // ruleid: audit.java.open-redirect-taint
        headers.setLocation(req.getParameter("next"));
        // ruleid: audit.java.open-redirect-taint
        headers.set(HttpHeaders.LOCATION, req.getParameter("next"));
        // ruleid: audit.java.open-redirect-taint
        builder.addHeader("Location", req.getParameter("next"));
        // ruleid: audit.java.open-redirect-taint
        rv.setUrl(req.getParameter("next"));
    }

    // ruleid: audit.java.cors-wildcard
    @CrossOrigin
    void crossOriginBare() {
    }

    // ruleid: audit.java.cors-wildcard
    @CrossOrigin(origins = {"https://app.example.com", "*"})
    void crossOriginMixed() {
    }

    void authzIgnoring(WebSecurity web) throws Exception {
        // ruleid: audit.java.spring-permit-all
        web.ignoring().antMatchers("/static/**");
    }

    void jacksonBadValidators(ObjectMapper mapper, NotSafeValidator notSafeValidator,
                              DistrustedValidator distrustedValidator, RestrictedValidator restrictedValidator,
                              NonWhitelistValidator nonWhitelistValidator) {
        // ruleid: audit.java.jackson-default-typing
        mapper.activateDefaultTyping(notSafeValidator, ObjectMapper.DefaultTyping.NON_FINAL);
        // ruleid: audit.java.jackson-default-typing
        mapper.activateDefaultTyping(distrustedValidator, ObjectMapper.DefaultTyping.NON_FINAL);
        // ruleid: audit.java.jackson-default-typing
        mapper.activateDefaultTyping(restrictedValidator, ObjectMapper.DefaultTyping.NON_FINAL);
        // ruleid: audit.java.jackson-default-typing
        mapper.activateDefaultTyping(nonWhitelistValidator, ObjectMapper.DefaultTyping.NON_FINAL);
    }

    void expressionMore(HttpServletRequest req, GroovyClassLoader loader, JsonParser jsonParser) {
        // ruleid: audit.java.expression-injection-taint
        Ognl.getValue(req.getParameter("expr"), new Object());
        // ruleid: audit.java.expression-injection-taint
        Ognl.parseExpression(req.getParameter("expr"));
        // ruleid: audit.java.expression-injection-taint
        loader.parseClass(req.getParameter("code"));
        // ruleid: audit.java.expression-injection-taint
        Eval.me(req.getParameter("code"));
        // ok: audit.java.expression-injection-taint
        jsonParser.parseExpression(req.getParameter("x"));
    }

    void templateNotMongo(HttpServletRequest req, MongoTemplate mongoTemplate) {
        // ok: audit.java.template-injection-taint
        mongoTemplate.process(req.getParameter("t"), null);
    }

    void ldapNotMongo(HttpServletRequest req, ElasticsearchTemplate elasticsearchTemplate) {
        // ok: audit.java.ldap-injection-taint
        elasticsearchTemplate.search(req.getParameter("q"));
    }
}

interface FqnMapper {
    // ruleid: audit.java.mybatis-dollar-annotation
    @org.apache.ibatis.annotations.Select("select * from t where name = '${name}'")
    List<User> byNameFqn(String name);
}
