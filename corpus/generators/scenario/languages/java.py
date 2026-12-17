from corpus.generators.scenario.model import Channel, Dialect, Framework, Sink


class Java(Dialect):
    language = "java"
    version = "17"
    extension = ".java"
    reserved = frozenset({"new", "case", "class", "record", "default", "switch", "char"})

    for_ = "for (var {i} : {c}) {"
    catch = "} catch (Exception error) {"
    eq = "{a}.equals({b})"
    int_eq = "{a} == {b}"
    ne = "!{a}.equals({b})"
    length = "{v}.length()"
    list_of = "java.util.List.of({a}, {b})"
    one = "java.util.List.of({a})"
    index = "{c}.get({i})"
    func = "static String {name}({params}) throws Exception {"
    proc = "static void {name}({params}) throws Exception {"
    param = "String {n}"
    int_param = "int {n}"
    log = "System.out.println({v});"
    closure = "java.util.function.Supplier<String> {f} = () -> {e};"
    call_closure = "{f}.get()"
    callback = "java.util.stream.Stream.of({v}).map(entry -> entry).findFirst().get()"
    asynchronous = (
        "var {n} = java.util.concurrent.CompletableFuture.supplyAsync(() -> {v}).join();",
    )
    record_decl = "record Box(String data) {}"
    record = "var {n} = new Box({v});"
    field_of = "{o}.data()"
    record_pair_decl = "record Slot(String data, String label) {}"
    record_pair = "var {n} = new Slot({a}, {b});"
    field_pair = "{o}.label()"
    map_of = "java.util.Map.of({k}, {v})"
    map_get = "{m}.get({k})"
    holder = (
        "static class {cls} {",
        "    final String data;",
        "    {cls}(String data) {",
        "        this.data = data;",
        "    }",
        "}",
    )
    injected = (
        "static class {cls} {",
        "    final java.util.function.Supplier<String> source;",
        "    {cls}(java.util.function.Supplier<String> source) {",
        "        this.source = source;",
        "    }",
        "    String read() {",
        "        return source.get();",
        "    }",
        "}",
    )
    injected_new = "new {cls}(() -> {v})"
    module = "{imports}\n\nfinal class {module} {\n    {decls}\n}\n"
    module_call = "{m}.{f}({args})"
    carrier = "new String[] {{e}}[0]"
    manifest = (
        "pom.xml",
        "<project>\n  <modelVersion>4.0.0</modelVersion>\n  <groupId>invalid.example</groupId>\n"
        "  <artifactId>items</artifactId>\n  <version>1</version>\n  <dependencies>\n"
        "    <dependency><artifactId>{dependency}</artifactId></dependency>\n"
        "  </dependencies>\n</project>\n",
    )
    settings = 'final class Settings {\n    static final String SERVICE_NAME = "reports";\n}\n'

    def module_name(self, module):
        return self.type_name(module)


def _class(annotations: str, head: str, method: str) -> str:
    return (
        "{imports}\n\n"
        + annotations
        + "class "
        + head
        + " {\n    {decls}\n\n    "
        + method
        + " throws Exception {\n        {body}\n    }\n}\n"
    )


def _annotated(
    annotation: str, route: str = "", package: str = "org.springframework.web.bind.annotation"
) -> Channel:
    name = annotation.split("(")[0].lstrip("@")
    return Channel(
        param=annotation + " String {raw}", imports=(f"import {package}.{name};",), route=route
    )


_SPRING = Framework(
    _class(
        "@RestController\n",
        "Handler",
        '@RequestMapping("{route}")\n    Object handle({params})',
    ),
    {
        "query": _annotated('@RequestParam("term")'),
        "path": _annotated('@PathVariable("term")', "/items/{term}"),
        "header": _annotated('@RequestHeader("X-Term")'),
        "cookie": _annotated('@CookieValue("term")'),
        "form": _annotated('@ModelAttribute("field")'),
        "json": Channel(
            'decoded.get("term")',
            "@RequestBody java.util.Map<String, String> decoded",
            ("import org.springframework.web.bind.annotation.RequestBody;",),
        ),
        "upload": Channel(
            "upload.getOriginalFilename()",
            '@RequestParam("upload") org.springframework.web.multipart.MultipartFile upload',
            ("import org.springframework.web.bind.annotation.RequestParam;",),
        ),
    },
    imports=(
        "import org.springframework.web.bind.annotation.RequestMapping;",
        "import org.springframework.web.bind.annotation.RestController;",
    ),
    reject='return "missing";',
    done='return "ok";',
    html=(
        "return org.springframework.http.ResponseEntity.ok()"
        ".contentType(org.springframework.http.MediaType.TEXT_HTML).body({v});",
        "body",
    ),
    redirect=(
        "return org.springframework.http.ResponseEntity.status(302)"
        ".location(java.net.URI.create({v})).build();",
        "location",
    ),
    dependency="spring-boot-starter-web",
)
_SERVLET = Framework(
    _class(
        "",
        "Handler extends HttpServlet",
        "protected void doPost(HttpServletRequest request, HttpServletResponse response)",
    ),
    {
        "query": Channel('request.getParameter("term")'),
        "path": Channel("request.getPathInfo()"),
        "form": Channel('request.getParameter("field")'),
        "json": Channel("request.getReader().readLine()"),
        "header": Channel('request.getHeader("X-Term")'),
        "cookie": Channel("request.getCookies()[0].getValue()"),
        "upload": Channel('request.getPart("upload").getSubmittedFileName()'),
    },
    imports=(
        "import jakarta.servlet.http.HttpServlet;",
        "import jakarta.servlet.http.HttpServletRequest;",
        "import jakarta.servlet.http.HttpServletResponse;",
    ),
    reject="return;",
    done='response.getWriter().write("ok");',
    entry="doPost",
    html=('response.setContentType("text/html");\nresponse.getWriter().write({v});', "write"),
    redirect=("response.sendRedirect({v});", "sendRedirect"),
    dependency="jakarta.servlet-api",
)
_COMMAND = Framework(
    _class("", "Handler", "public static void main(String[] args)"),
    {
        "argv": Channel("args[0]", before=("if (args.length == 0) { return; }",)),
        "env": Channel('java.util.Objects.toString(System.getenv("ITEM_TERM"), "")'),
        "stdin": Channel("new java.util.Scanner(System.in).nextLine()"),
    },
    reject="return;",
    entry="main",
    kind="command-line",
    dependency="junit",
)


def _replace(token: str) -> str:
    return '{v}.replace("' + token + '", "")'


_CONNECT = 'var connection = java.sql.DriverManager.getConnection("jdbc:sqlite:app.db");\n'
_ENCODE = 'java.net.URLEncoder.encode({v}, "UTF-8")'


class _Dialect(Java):
    frameworks = {"spring": _SPRING, "servlet": _SERVLET, "none": _COMMAND}
    sinks = {
        "CWE-22": Sink(
            "readString",
            'java.nio.file.Files.readString(java.nio.file.Path.of("reports/" + {v} + ".txt"));',
            "java.nio.file.Files.readString("
            'java.nio.file.Path.of("reports", java.nio.file.Path.of({v}).getFileName() + ".txt"));',
            "base-name",
            weak=_replace("../"),
        ),
        "CWE-78": Sink(
            "ProcessBuilder",
            'new ProcessBuilder("sh", "-c", "echo " + {v}).start();',
            'new ProcessBuilder("/bin/echo", {v}).start();',
            "argument-vector",
            weak=_replace(";"),
        ),
        "CWE-79": Sink(
            "escapeHtml4",
            "{v}",
            "org.apache.commons.text.StringEscapeUtils.escapeHtml4({v})",
            "html-escape",
            weak=_replace("<script>"),
        ),
        "CWE-89": Sink(
            "executeQuery",
            _CONNECT + "connection.createStatement()"
            '.executeQuery("SELECT id FROM items WHERE name = \'" + {v} + "\'");',
            _CONNECT + 'var statement = connection.prepareStatement("SELECT id FROM items '
            'WHERE name = ?");\n'
            "statement.setString(1, {v}); statement.executeQuery();",
            "bind",
            weak=_replace(";"),
        ),
        "CWE-502": Sink(
            "readObject",
            "new java.io.ObjectInputStream(new java.io.ByteArrayInputStream("
            "java.util.Base64.getDecoder().decode({v}))).readObject();",
            "new com.fasterxml.jackson.databind.ObjectMapper().readTree({v});",
            "data-parser",
            good_api="readTree",
        ),
        "CWE-601": Sink(
            "encode",
            "{v}",
            '"/items?q=" + ' + _ENCODE,
            "fixed-origin",
            weak=_replace("http:"),
        ),
        "CWE-918": Sink(
            "openStream",
            "new java.net.URL({v}).openStream();",
            'new java.net.URL("https://example.invalid/?q=" + ' + _ENCODE + ").openStream();",
            "fixed-origin",
            weak=_replace("localhost"),
        ),
    }


DIALECT = _Dialect()
