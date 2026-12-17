from corpus.generators.scenario.model import Channel, Dialect, Framework, Sink


class Php(Dialect):
    language = "php"
    version = "8.2"
    extension = ".php"

    decl = "{n} = {e};"
    for_ = "foreach ({c} as {i}) {"
    catch = "} catch (\\Exception $error) {"
    length = "strlen({v})"
    map_of = "[{k} => {v}]"
    map_get = "{m}[{k}]"
    func = "function {name}({params}) {"
    log = "error_log({v});"
    closure = "{f} = fn() => {e};"
    call_closure = "{f}()"
    callback = "array_map(fn($entry) => $entry, [{v}])[0]"
    reference = ("{p}Ref =& {v};", "{n} = {p}Ref;")
    record = "{n} = (object) ['data' => {v}];"
    field_of = "{o}->data"
    record_pair = "{n} = (object) ['data' => {a}, 'label' => {b}];"
    field_pair = "{o}->label"
    holder = (
        "class {cls} {",
        "    public $data;",
        "    public function __construct($data) {",
        "        $this->data = $data;",
        "    }",
        "}",
    )
    holder_get = "{o}->data"
    injected = (
        "class {cls} {",
        "    private $source;",
        "    public function __construct($source) {",
        "        $this->source = $source;",
        "    }",
        "    public function read() {",
        "        return ($this->source)();",
        "    }",
        "}",
    )
    injected_new = "new {cls}(fn() => {v})"
    injected_get = "{o}->read()"
    module = "<?php\n\n{imports}\n\n{decls}\n"
    module_import = "require_once __DIR__ . '/{m}.php';"
    opaque = "\\Provider::read()"
    opaque_apply = "\\Provider::resolve({e})"
    manifest = ("composer.json", '{"require": {"{dependency}": "*"}}\n')
    settings = "<?php\n\nconst SERVICE_NAME = 'reports';\n"

    def var(self, name):
        return "$" + self.ident(name)

    def as_var(self, name):
        return "$" + name

    def q(self, text):
        return f"'{text}'"


def _template(signature: str, tail: str = "") -> str:
    return "<?php\n\n{imports}\n\n{decls}\n\nfunction " + signature + " {\n    {body}\n}\n" + tail


def _web(request_type: str, channels: dict[str, str], namespace: str, dependency: str):
    return Framework(
        _template(f"handle({request_type} $request)"),
        {name: Channel(f"(string) {read}") for name, read in channels.items()},
        reject="return;",
        done="return 'ok';",
        html=(f"return new {namespace}\\Response({{v}});", "Response"),
        redirect=(f"return new {namespace}\\RedirectResponse({{v}}, 302);", "RedirectResponse"),
        dependency=dependency,
    )


_LARAVEL = _web(
    "\\Illuminate\\Http\\Request",
    {
        "query": "$request->query('term', '')",
        "path": "$request->route('term')",
        "json": "$request->json('term', '')",
        "form": "$request->input('field', '')",
        "header": "$request->header('X-Term', '')",
        "cookie": "$request->cookie('term', '')",
        "upload": "$request->file('upload')->getClientOriginalName()",
    },
    "\\Illuminate\\Http",
    "laravel/framework",
)
_SYMFONY = _web(
    "\\Symfony\\Component\\HttpFoundation\\Request",
    {
        "query": "$request->query->get('term', '')",
        "path": "$request->attributes->get('term', '')",
        "json": "$request->getPayload()->get('term', '')",
        "form": "$request->request->get('field', '')",
        "header": "$request->headers->get('X-Term', '')",
        "cookie": "$request->cookies->get('term', '')",
        "upload": "$request->files->get('upload')->getClientOriginalName()",
    },
    "\\Symfony\\Component\\HttpFoundation",
    "symfony/http-foundation",
)
_COMMAND = Framework(
    _template("main(array $argv)", "\nmain($argv);\n"),
    {
        "argv": Channel("$argv[1] ?? ''"),
        "env": Channel("(string) getenv('ITEM_TERM')"),
        "stdin": Channel("trim((string) fgets(STDIN))"),
    },
    reject="return;",
    entry="main",
    kind="command-line",
    dependency="php",
)


def _replace(token: str) -> str:
    return "str_replace('" + token + "', '', {v})"


_PDO = "$db = new \\PDO('sqlite:app.db');\n"


class _Dialect(Php):
    frameworks = {"laravel": _LARAVEL, "symfony": _SYMFONY, "none": _COMMAND}
    sinks = {
        "CWE-22": Sink(
            "file_get_contents",
            "file_get_contents('reports/' . {v} . '.txt');",
            "file_get_contents('reports/' . basename({v}) . '.txt');",
            "base-name",
            weak=_replace("../"),
        ),
        "CWE-78": Sink(
            "shell_exec",
            "shell_exec('echo ' . {v});",
            "shell_exec('echo ' . escapeshellarg({v}));",
            "shell-argument",
            weak=_replace(";"),
        ),
        "CWE-79": Sink(
            "htmlspecialchars",
            "{v}",
            "htmlspecialchars({v}, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8')",
            "html-escape",
            weak=_replace("<script>"),
        ),
        "CWE-89": Sink(
            "query",
            _PDO + '$db->query("SELECT id FROM items WHERE name = \'" . {v} . "\'");',
            _PDO + '$db->prepare("SELECT id FROM items WHERE name = ?")->execute([{v}]);',
            "bind",
            good_api="prepare",
            weak=_replace(";"),
        ),
        "CWE-95": Sink(
            "eval",
            "eval({v});",
            "json_decode({v}, true);",
            "data-parser",
            good_api="json_decode",
            weak=_replace("import"),
        ),
        "CWE-502": Sink(
            "unserialize",
            "unserialize({v}, ['allowed_classes' => true]);",
            "json_decode({v}, true, 512, JSON_THROW_ON_ERROR);",
            "data-parser",
            good_api="json_decode",
        ),
        "CWE-601": Sink(
            "rawurlencode",
            "{v}",
            "'/items?q=' . rawurlencode({v})",
            "fixed-origin",
            weak=_replace("http:"),
        ),
        "CWE-918": Sink(
            "fopen",
            "fopen({v}, 'rb');",
            "fopen('https://example.invalid/?q=' . rawurlencode({v}), 'rb');",
            "fixed-origin",
            weak=_replace("localhost"),
        ),
    }


DIALECT = _Dialect()
