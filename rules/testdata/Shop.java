package shop;

import java.io.*;
import java.nio.file.*;
import java.net.URL;
import java.sql.*;
import javax.naming.directory.DirContext;
import javax.script.ScriptEngine;
import javax.servlet.http.*;
import javax.xml.parsers.*;
import javax.xml.xpath.XPath;
import org.apache.commons.codec.digest.DigestUtils;
import org.apache.commons.io.FilenameUtils;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.util.HtmlUtils;

public class Shop extends HttpServlet {
    void find(HttpServletRequest request, Connection connection) throws Exception {
        String name = request.getParameter("name");
        Statement statement = connection.createStatement();
        // ruleid: java-sql-injection
        statement.executeQuery("SELECT * FROM products WHERE name = '" + name + "'");
        // ok: java-sql-injection
        connection.prepareStatement("SELECT * FROM products WHERE name = ?").setString(1, name);
        int id = Integer.parseInt(request.getParameter("id"));
        // ok: java-sql-injection
        statement.executeQuery("SELECT * FROM products WHERE id = " + id);
    }

    @GetMapping("/products")
    String products(@RequestParam("name") String name, @RequestParam int page, JdbcTemplate jdbcTemplate) {
        // ruleid: java-sql-injection
        jdbcTemplate.queryForList("SELECT * FROM products WHERE name = '" + name + "'");
        // ok: java-sql-injection
        jdbcTemplate.queryForList("SELECT * FROM products LIMIT " + page);
        return "products";
    }

    void run(HttpServletRequest request, ScriptEngine engine) throws Exception {
        // ruleid: java-command-injection
        Runtime.getRuntime().exec("ping " + request.getParameter("host"));
        // ruleid: java-command-injection
        new ProcessBuilder("sh", "-c", request.getParameter("host"));
        // ok: java-command-injection
        new ProcessBuilder("ping", request.getParameter("host"));
        // ruleid: java-code-injection
        engine.eval(request.getParameter("code"));
        // ok: java-code-injection
        engine.eval("1 + 1");
    }

    void files(HttpServletRequest request) throws Exception {
        // ruleid: java-path-traversal
        new FileInputStream("/data/" + request.getParameter("file"));
        // ok: java-path-traversal
        new FileInputStream("/data/" + FilenameUtils.getName(request.getParameter("file")));
        // ruleid: java-unsafe-deserialization
        new ObjectInputStream(request.getInputStream()).readObject();
        // ok: java-unsafe-deserialization
        new ObjectInputStream(new FileInputStream("cart")).readObject();
    }

    void fetch(HttpServletRequest request) throws Exception {
        // ruleid: java-server-side-request
        new URL(request.getParameter("address")).openStream();
        // ok: java-server-side-request
        new URL("https://api.example.com/products/" + request.getParameter("id")).openStream();
    }

    void page(HttpServletRequest request, HttpServletResponse response) throws Exception {
        // ruleid: java-cross-site-scripting
        response.getWriter().println("<h1>" + request.getParameter("name") + "</h1>");
        // ok: java-cross-site-scripting
        response.getWriter().println("<h1>" + HtmlUtils.htmlEscape(request.getParameter("name")) + "</h1>");
        // ruleid: java-open-redirect
        response.sendRedirect(request.getParameter("next"));
        // ok: java-open-redirect
        response.sendRedirect("/products?id=" + request.getParameter("id"));
    }

    void search(HttpServletRequest request, DirContext people, XPath xpath, Object document) throws Exception {
        // ruleid: java-ldap-injection
        people.search("ou=people", "(uid=" + request.getParameter("name") + ")", null);
        // ok: java-ldap-injection
        people.search("ou=people", "(uid={0})", new Object[] {request.getParameter("name")}, null);
        // ruleid: java-xpath-injection
        xpath.evaluate("/people/person[@id='" + request.getParameter("id") + "']", document);
        // ok: java-xpath-injection
        xpath.evaluate("/people/person", document);
    }

    void read(HttpServletRequest request) throws Exception {
        DocumentBuilder builder = DocumentBuilderFactory.newInstance().newDocumentBuilder();
        // ruleid: java-xml-external-entities
        builder.parse(request.getInputStream());
    }

    void readClosed(HttpServletRequest request) throws Exception {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        DocumentBuilder builder = factory.newDocumentBuilder();
        // ok: java-xml-external-entities
        builder.parse(request.getInputStream());
    }

    void settings(String password, String token) {
        // ruleid: java-tls-not-checked
        connect(NoopHostnameVerifier.INSTANCE);
        // ok: java-tls-not-checked
        connect(new DefaultHostnameVerifier());
        // ruleid: java-weak-password-hash
        DigestUtils.md5Hex(password);
        // ok: java-weak-password-hash
        DigestUtils.md5Hex(token);
    }

    @GetMapping("/checked")
    String checked(@RequestParam String order, @RequestParam String name) throws Exception {
        if (!ALLOWED.contains(order)) {
            return "no";
        }
        if (!name.matches("[a-z]+")) {
            return "no";
        }
        // ok: java-sql-injection
        database.createStatement().executeQuery("SELECT * FROM products ORDER BY " + order);
        // ok: java-path-traversal
        return new String(new FileInputStream("pictures/" + name).readAllBytes());
    }
}
