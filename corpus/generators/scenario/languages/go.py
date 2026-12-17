from corpus.generators.scenario.model import (
    Channel,
    Dialect,
    Framework,
    Line,
    Sink,
    indent,
    line,
)


def _use(*packages: str) -> tuple[str, ...]:
    return tuple(f'import "{package}"' for package in packages)


class Go(Dialect):
    language = "go"
    version = "1.22"
    extension = ".go"
    reserved = frozenset({"map", "range", "type", "func", "select", "go", "chan", "var"})

    decl = "{n} := {e}"
    assign = "{n} = {e}"
    ret = "return {e}"
    stop = "return"
    discard = "_ = {n}"
    if_ = "if {c} {"
    for_ = "for _, {i} := range {c} {"
    eq = "{a} == {b}"
    ne = "{a} != {b}"
    length = "len({v})"
    list_of = "[]string{{a}, {b}}"
    one = "[]string{{a}}"
    func = "func {name}({params}) string {"
    proc = "func {name}({params}) {"
    param = "{n} string"
    int_param = "{n} int"
    log = "log.Println({v})"
    log_imports = _use("log")
    closure = "{f} := func() string { return {e} }"
    callback = (
        "func(apply func(string) string) string { return apply({v}) }"
        "(func(entry string) string { return entry })"
    )
    asynchronous = (
        "results := make(chan string, 1)",
        "go func() { results <- {v} }()",
        "{n} := <-results",
    )
    reference = ("{p}Ref := &{v}", "{n} := *{p}Ref")
    record = "{n} := struct{ Data string }{Data: {v}}"
    field_of = "{o}.Data"
    record_pair = "{n} := struct{ Data string; Label string }{Data: {a}, Label: {b}}"
    field_pair = "{o}.Label"
    map_of = "map[string]string{{k}: {v}}"
    map_get = "{m}[{k}]"
    holder = ("type {cls} struct {", "    data string", "}")
    holder_new = "{cls}{data: {v}}"
    holder_get = "{o}.data"
    injected = (
        "type {cls} struct {",
        "    source func() string",
        "}",
        "",
        "func (c {cls}) read() string {",
        "    return c.source()",
        "}",
    )
    injected_new = "{cls}{source: func() string { return {v} }}"
    module = "package {package}\n\n{imports}\n\n{decls}\n"
    opaque = "provider.Read()"
    opaque_imports = _use("example.invalid/provider")
    opaque_apply = "provider.Resolve({e})"
    opaque_apply_imports = _use("example.invalid/provider")
    carrier = "[]string{{e}}[0]"
    manifest = ("go.mod", "module example.invalid/items\n\ngo 1.22\n\nrequire {dependency}\n")
    settings = 'package routes\n\nconst serviceName = "reports"\n'
    guard_is_function = True

    def choose(self, subject, key, hit, miss) -> list[Line]:
        return [
            line(f"switch {subject} {{"),
            line(f"case {self.q(key)}:"),
            *indent(hit),
            line("default:"),
            *indent(miss),
            line("}"),
        ]

    def guarded(self, body) -> list[Line]:
        return [
            line("func() {"),
            line("    defer func() { _ = recover() }()"),
            *indent(body),
            line("}()"),
        ]


def _template(args: str, returns: str = "", package: str = "routes", name: str = "handle") -> str:
    head = "package " + package + "\n\n{imports}\n\n{decls}\n\n"
    return head + f"func {name}({args}) {returns}{{\n    {{body}}\n}}\n"


def _net_http() -> Framework:
    request = "r."
    channels = {
        "query": Channel('r.URL.Query().Get("term")'),
        "path": Channel('r.PathValue("term")'),
        "form": Channel('r.PostFormValue("field")'),
        "header": Channel('r.Header.Get("X-Term")'),
        "json": Channel(
            "decoded.Term",
            imports=_use("encoding/json"),
            before=(
                "var decoded struct{ Term string }",
                f"_ = json.NewDecoder({request}Body).Decode(&decoded)",
            ),
        ),
        "cookie": Channel(
            "cookie.Value",
            before=('cookie, err := r.Cookie("term")', "if err != nil { return }"),
        ),
        "upload": Channel(
            "upload.Filename",
            before=('_, upload, err := r.FormFile("upload")', "if err != nil { return }"),
        ),
    }
    return Framework(
        _template("w http.ResponseWriter, r *http.Request"),
        channels,
        imports=_use("net/http"),
        reject="return",
        html=(
            'w.Header().Set("Content-Type", "text/html")\n_, _ = io.WriteString(w, {v})',
            "WriteString",
        ),
        redirect=("http.Redirect(w, r, {v}, 302)", "Redirect"),
        package="routes",
        dependency="golang.org/x/net v0.0.0",
    )


def _gin() -> Framework:
    channels = {
        "query": Channel('c.Query("term")'),
        "path": Channel('c.Param("term")'),
        "form": Channel('c.PostForm("field")'),
        "header": Channel('c.GetHeader("X-Term")'),
        "json": Channel(
            "decoded.Term",
            before=("var decoded struct{ Term string }", "_ = c.ShouldBindJSON(&decoded)"),
        ),
        "cookie": Channel("cookie", before=('cookie, _ := c.Cookie("term")',)),
        "upload": Channel(
            "upload.Filename",
            before=('upload, err := c.FormFile("upload")', "if err != nil { return }"),
        ),
    }
    return Framework(
        _template("c *gin.Context"),
        channels,
        imports=_use("github.com/gin-gonic/gin"),
        reject="return",
        html=('c.Data(200, "text/html", []byte({v}))', "Data"),
        redirect=("c.Redirect(302, {v})", "Redirect"),
        package="routes",
        dependency="github.com/gin-gonic/gin v1.10.0",
    )


def _echo() -> Framework:
    channels = {
        "query": Channel('c.QueryParam("term")'),
        "path": Channel('c.Param("term")'),
        "form": Channel('c.FormValue("field")'),
        "header": Channel('c.Request().Header.Get("X-Term")'),
        "json": Channel(
            "decoded.Term",
            before=("var decoded struct{ Term string }", "_ = c.Bind(&decoded)"),
        ),
        "cookie": Channel(
            "cookie.Value",
            before=('cookie, err := c.Cookie("term")', "if err != nil { return err }"),
        ),
        "upload": Channel(
            "upload.Filename",
            before=('upload, err := c.FormFile("upload")', "if err != nil { return err }"),
        ),
    }
    return Framework(
        _template("c echo.Context", "error "),
        channels,
        imports=_use("github.com/labstack/echo/v4"),
        reject="return nil",
        done="return nil",
        html=("_ = c.HTML(200, {v})", "HTML"),
        redirect=("_ = c.Redirect(302, {v})", "Redirect"),
        package="routes",
        dependency="github.com/labstack/echo/v4 v4.12.0",
    )


def _gorilla() -> Framework:
    return Framework(
        _template("conn *websocket.Conn"),
        {
            "websocket": Channel(
                "string(message)",
                before=("_, message, err := conn.ReadMessage()", "if err != nil { return }"),
            )
        },
        imports=_use("github.com/gorilla/websocket"),
        reject="return",
        package="routes",
        dependency="github.com/gorilla/websocket v1.5.3",
    )


def _command_line() -> Framework:
    return Framework(
        _template("", package="main", name="main"),
        {
            "argv": Channel(
                "os.Args[1]", imports=_use("os"), before=("if len(os.Args) < 2 { return }",)
            ),
            "env": Channel('os.Getenv("ITEM_TERM")', imports=_use("os")),
            "stdin": Channel(
                "scanner.Text()",
                imports=_use("bufio", "os"),
                before=("scanner := bufio.NewScanner(os.Stdin)", "scanner.Scan()"),
            ),
        },
        reject="return",
        entry="main",
        kind="command-line",
        package="main",
        dependency="golang.org/x/sys v0.0.0",
    )


class _Dialect(Go):
    frameworks = {
        "net-http": _net_http(),
        "gin": _gin(),
        "echo": _echo(),
        "gorilla": _gorilla(),
        "none": _command_line(),
    }
    sinks = {
        "CWE-22": Sink(
            "ReadFile",
            '_, _ = os.ReadFile("reports/" + {v} + ".txt")',
            '_, _ = os.ReadFile("reports/" + filepath.Base({v}) + ".txt")',
            "base-name",
            imports=_use("os"),
            good_imports=_use("os", "path/filepath"),
            weak='strings.Replace({v}, "../", "", 1)',
            weak_imports=_use("strings"),
        ),
        "CWE-78": Sink(
            "Command",
            '_ = exec.Command("/bin/sh", "-c", "echo " + {v}).Run()',
            '_ = exec.Command("/bin/echo", {v}).Run()',
            "argument-vector",
            imports=_use("os/exec"),
            weak='strings.Replace({v}, ";", "", 1)',
            weak_imports=_use("strings"),
        ),
        "CWE-79": Sink(
            "EscapeString",
            "{v}",
            "html.EscapeString({v})",
            "html-escape",
            imports=_use("io"),
            good_imports=_use("html", "io"),
            weak='strings.Replace({v}, "<script>", "", 1)',
            weak_imports=_use("strings"),
        ),
        "CWE-89": Sink(
            "Query",
            'db, _ := sql.Open("sqlite3", "app.db")\n'
            '_, _ = db.Query("SELECT id FROM items WHERE name = \'" + {v} + "\'")',
            'db, _ := sql.Open("sqlite3", "app.db")\n'
            '_, _ = db.Query("SELECT id FROM items WHERE name = ?", {v})',
            "bind",
            imports=_use("database/sql"),
            weak='strings.Replace({v}, ";", "", 1)',
            weak_imports=_use("strings"),
        ),
        "CWE-601": Sink(
            "QueryEscape",
            "{v}",
            '"/items?q=" + url.QueryEscape({v})',
            "fixed-origin",
            imports=(),
            good_imports=_use("net/url"),
            weak='strings.Replace({v}, "http:", "", 1)',
            weak_imports=_use("strings"),
        ),
        "CWE-918": Sink(
            "Get",
            "_, _ = http.Get({v})",
            '_, _ = http.Get("https://example.invalid/?q=" + url.QueryEscape({v}))',
            "fixed-origin",
            imports=_use("net/http"),
            good_imports=_use("net/http", "net/url"),
            weak='strings.Replace({v}, "localhost", "", 1)',
            weak_imports=_use("strings"),
        ),
    }


DIALECT = _Dialect()
