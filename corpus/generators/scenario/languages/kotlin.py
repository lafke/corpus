from corpus.generators.scenario.model import (
    Channel,
    Dialect,
    Framework,
    Line,
    Sink,
    indent,
    line,
)


class Kotlin(Dialect):
    language = "kotlin"
    version = "2.0"
    extension = ".kt"
    reserved = frozenset({"object", "when", "fun", "val", "var", "in", "is"})

    decl = "var {n} = {e}"
    assign = "{n} = {e}"
    ret = "return {e}"
    stop = "return"
    for_ = "for ({i} in {c}) {"
    catch = "} catch (error: Exception) {"
    eq = "{a} == {b}"
    ne = "{a} != {b}"
    length = "{v}.length"
    list_of = "listOf({a}, {b})"
    one = "listOf({a})"
    func = "fun {name}({params}): String {"
    proc = "fun {name}({params}) {"
    param = "{n}: String"
    int_param = "{n}: Int"
    log = "println({v})"
    closure = "val {f} = { {e} }"
    callback = "listOf({v}).map { it }.first()"
    asynchronous = ("val {n} = kotlinx.coroutines.runBlocking { {v} }",)
    record = "val {n} = Pair({v}, {v}.length)"
    field_of = "{o}.first"
    record_pair = "val {n} = Pair({a}, {b})"
    field_pair = "{o}.second"
    map_of = "mapOf({k} to {v})"
    map_get = "{m}.getValue({k})"
    holder = ("class {cls}(val data: String)",)
    holder_new = "{cls}({v})"
    injected = (
        "class {cls}(private val source: () -> String) {",
        "    fun read(): String = source()",
        "}",
    )
    injected_new = "{cls} { {v} }"
    module_call = "{f}({args})"
    carrier = "arrayOf({e})[0]"
    manifest = ("build.gradle.kts", 'dependencies {\n    implementation("{dependency}")\n}\n')
    settings = 'const val SERVICE_NAME = "reports"\n'

    def module_name(self, module):
        return self.type_name(module)

    def choose(self, subject, key, hit, miss) -> list[Line]:
        return [
            line(f"when ({subject}) {{"),
            line(f"    {self.q(key)} -> {{"),
            *indent(indent(hit)),
            line("    }"),
            line("    else -> {"),
            *indent(indent(miss)),
            line("    }"),
            line("}"),
        ]


def _value(expression: str, imports: tuple[str, ...] = (), before=()) -> Channel:
    return Channel(f'{expression} ?: ""', imports=imports, before=before)


_KTOR = Framework(
    "{imports}\n\n{decls}\n\nsuspend fun handle(call: ApplicationCall) {\n    {body}\n}\n",
    {
        "query": _value('call.request.queryParameters["term"]'),
        "path": _value('call.parameters["term"]'),
        "header": _value('call.request.headers["X-Term"]'),
        "cookie": _value('call.request.cookies["term"]'),
        "form": _value('call.receiveParameters()["field"]', ("import io.ktor.server.request.*",)),
        "json": _value(
            'call.receive<Map<String, String>>()["term"]', ("import io.ktor.server.request.*",)
        ),
        "upload": _value(
            "part.originalFileName",
            ("import io.ktor.http.content.*", "import io.ktor.server.request.*"),
            ("val part = call.receiveMultipart().readPart() as PartData.FileItem",),
        ),
    },
    imports=("import io.ktor.server.application.*", "import io.ktor.server.response.*"),
    reject="return",
    done='call.respondText("ok")',
    html=("call.respondText({v}, io.ktor.http.ContentType.Text.Html)", "respondText"),
    redirect=("call.respondRedirect({v})", "respondRedirect"),
    dependency="io.ktor:ktor-server-core",
)


def _annotated(annotation: str, route: str = "") -> Channel:
    return Channel(param=annotation + " {raw}: String", route=route)


_SPRING = Framework(
    "{imports}\n\n@RestController\nclass Handler {\n    {decls}\n\n"
    '    @RequestMapping("{route}")\n    fun handle({params}): Any {\n        {body}\n    }\n}\n',
    {
        "query": _annotated('@RequestParam("term")'),
        "path": _annotated('@PathVariable("term")', "/items/{term}"),
        "header": _annotated('@RequestHeader("X-Term")'),
        "cookie": _annotated('@CookieValue("term")'),
        "form": _annotated('@ModelAttribute("field")'),
        "json": Channel('decoded.getValue("term")', "@RequestBody decoded: Map<String, String>"),
        "upload": Channel(
            'upload.originalFilename ?: ""',
            '@RequestParam("upload") upload: org.springframework.web.multipart.MultipartFile',
        ),
    },
    imports=("import org.springframework.web.bind.annotation.*",),
    reject='return "missing"',
    done='return "ok"',
    html=(
        "return org.springframework.http.ResponseEntity.ok()"
        ".contentType(org.springframework.http.MediaType.TEXT_HTML).body({v})",
        "body",
    ),
    redirect=(
        "return org.springframework.http.ResponseEntity.status(302)"
        ".location(java.net.URI.create({v})).build<Any>()",
        "location",
    ),
    dependency="org.springframework.boot:spring-boot-starter-web",
)
_COMMAND = Framework(
    "{imports}\n\n{decls}\n\nfun main(args: Array<String>) {\n    {body}\n}\n",
    {
        "argv": _value("args.firstOrNull()"),
        "env": _value('System.getenv("ITEM_TERM")'),
        "stdin": _value("readlnOrNull()"),
    },
    reject="return",
    entry="main",
    kind="command-line",
    dependency="org.jetbrains.kotlin:kotlin-stdlib",
)


def _replace(token: str) -> str:
    return '{v}.replace("' + token + '", "")'


_CONNECT = 'val connection = java.sql.DriverManager.getConnection("jdbc:sqlite:app.db")\n'
_ENCODE = 'java.net.URLEncoder.encode({v}, "UTF-8")'


class _Dialect(Kotlin):
    frameworks = {"ktor": _KTOR, "spring": _SPRING, "none": _COMMAND}
    sinks = {
        "CWE-22": Sink(
            "readText",
            'java.io.File("reports/" + {v} + ".txt").readText()',
            'java.io.File("reports", java.io.File({v}).name + ".txt").readText()',
            "base-name",
            weak=_replace("../"),
        ),
        "CWE-78": Sink(
            "ProcessBuilder",
            'ProcessBuilder("sh", "-c", "echo " + {v}).start()',
            'ProcessBuilder("/bin/echo", {v}).start()',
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
            '.executeQuery("SELECT id FROM items WHERE name = \'" + {v} + "\'")',
            _CONNECT
            + 'val statement = connection.prepareStatement("SELECT id FROM items WHERE name = ?")\n'
            "statement.setString(1, {v}); statement.executeQuery()",
            "bind",
            weak=_replace(";"),
        ),
        "CWE-502": Sink(
            "readObject",
            "java.io.ObjectInputStream(java.util.Base64.getDecoder().decode({v}).inputStream())"
            ".readObject()",
            "com.fasterxml.jackson.databind.ObjectMapper().readTree({v})",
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
            "readText",
            "java.net.URL({v}).readText()",
            'java.net.URL("https://example.invalid/?q=" + ' + _ENCODE + ").readText()",
            "fixed-origin",
            weak=_replace("localhost"),
        ),
    }


DIALECT = _Dialect()
