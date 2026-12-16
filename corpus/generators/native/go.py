"""Go handlers for net/http, Gin, Echo and os.Args."""

from corpus.generators.native.profile import Frame, Profile, Sink
from corpus.generators.spec import Spec

FRAMES = {
    "net-http": Frame(
        "func Handle(w http.ResponseWriter, r *http.Request) {", 'r.URL.Query().Get("q")', "Handle"
    ),
    "gin": Frame("func Handle(c *gin.Context) {", 'c.Query("q")', "Handle"),
    "echo": Frame(
        "func Handle(c echo.Context) (err error) {",
        'c.QueryParam("q")',
        "Handle",
        "    return nil\n}",
    ),
    "none": Frame("func main() {\n    if len(os.Args) < 2 { return }", "os.Args[1]", "main"),
}
PACKAGES = {
    "net-http": "net/http",
    "gin": "github.com/gin-gonic/gin",
    "echo": "github.com/labstack/echo/v4",
    "none": "os",
}

SINKS = {
    "CWE-89": Sink(
        "Query",
        """_, _ = db.Query("SELECT id FROM items WHERE name = '" + value + "'")""",
        """_, _ = db.Query("SELECT id FROM items WHERE name = $1", value)""",
        "bind",
        "database/sql",
    ),
    "CWE-78": Sink(
        "Command",
        '_ = exec.Command("/bin/sh", "-c", "echo " + value).Run()',
        '_ = exec.Command("/bin/echo", value).Run()',
        "argument-vector",
        "os/exec",
    ),
    "CWE-22": Sink(
        "ReadFile",
        '_, _ = os.ReadFile("reports/" + value + ".txt")',
        '_, _ = os.ReadFile("reports/" + hex.EncodeToString([]byte(value)) + ".txt")',
        "hex-segment",
        "os",
    ),
    "CWE-918": Sink(
        "Get",
        "_, _ = http.Get(value)",
        '_, _ = http.Get("https://example.invalid/?q=" + url.QueryEscape(value))',
        "fixed-origin",
        "net/http",
    ),
    "CWE-79": Sink("WriteString", "value", "html.EscapeString(value)", "html-escape", "io"),
    "CWE-601": Sink("Redirect", "value", '"/items?q=" + url.QueryEscape(value)', "fixed-origin"),
}


def render(spec: Spec, frame: Frame, sink: Sink, source: str, statement: str):
    fw = spec.framework
    packages = {PACKAGES[fw]}
    if sink.imports:
        packages.add(sink.imports)
    if not source:
        source = "provider.Read()"
        packages.add("example.invalid/provider")
    if spec.prelude == "trim":
        packages.add("strings")
    if statement == sink.safe:
        extra = {
            "CWE-918": "net/url",
            "CWE-601": "net/url",
            "CWE-22": "encoding/hex",
            "CWE-79": "html",
        }
        if spec.cwe in extra:
            packages.add(extra[spec.cwe])
    package = "main" if fw == "none" else "routes"
    header = [f"package {package}", *(f'import "{p}"' for p in sorted(packages))]
    if spec.cwe == "CWE-89":
        header.append("var db *sql.DB")
    header.append(frame.header)
    if spec.cwe == "CWE-79":
        writer = {"net-http": "w", "gin": "c.Writer", "echo": "c.Response()"}[fw]
        header.append(f'    {writer}.Header().Set("Content-Type", "text/html")')
        statement = f"_, _ = io.WriteString({writer}, {statement})"
    if spec.cwe == "CWE-601":
        statement = {
            "net-http": f"http.Redirect(w, r, {statement}, 302)",
            "gin": f"c.Redirect(302, {statement})",
            "echo": f"_ = c.Redirect(302, {statement})",
        }[fw]
    return "\n".join(header), f"    input := {source}", "    " + statement, frame.footer, sink.api


PROFILE = Profile(
    "go",
    "1.22",
    FRAMES,
    SINKS,
    {
        "direct": "    value := input",
        "struct": "    record := struct{ Text string }{input}\n    value := record.Text",
        "pointer": "    ref := &input\n    value := *ref",
        "closure": "    read := func() string { return input }\n    value := read()",
    },
    {
        "straight": "",
        "nonempty": '    if input == "" { return }',
        "bounded": "    if len(input) > 256 { return }",
    },
    {"none": "", "trim": "    input = strings.TrimSpace(input)"},
    {"slice-slot": "[]string{@}[0]", "map-entry": 'map[string]string{"q": @}["q"]'},
    render,
)
