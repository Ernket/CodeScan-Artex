import java.io.File;
import java.io.InputStream;
import java.io.ObjectInputStream;
import java.net.URL;
import java.sql.Statement;

import javax.naming.Context;
import javax.naming.directory.DirContext;
import javax.naming.directory.SearchControls;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.xml.parsers.DocumentBuilder;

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

    void jacksonReachable(ObjectMapper mapper, PolymorphicTypeValidator ptv) {
        // ruleid: audit.java.jackson-default-typing
        mapper.activateDefaultTyping(ptv, ObjectMapper.DefaultTyping.NON_FINAL);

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
}
