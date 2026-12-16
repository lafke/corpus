"""PHP request handlers and a command line entrypoint."""

from corpus.generators.native.profile import Frame, Profile, Sink
from corpus.generators.spec import Spec

FRAMES = {
    "laravel": Frame(
        r"function handle(\Illuminate\Http\Request $request) {",
        "(string) $request->query('q', '')",
        "handle",
    ),
    "symfony": Frame(
        r"function handle(\Symfony\Component\HttpFoundation\Request $request) {",
        "(string) $request->query->get('q', '')",
        "handle",
    ),
    "none": Frame("function main(array $argv) {", "$argv[1] ?? ''", "main", "}\nmain($argv);"),
}

SINKS = {
    "CWE-89": Sink(
        "query",
        """return $db->query("SELECT id FROM items WHERE name = '" . $value . "'");""",
        """return $db->prepare("SELECT id FROM items WHERE name = ?")->execute([$value]);""",
        "bind",
    ),
    "CWE-78": Sink(
        "shell_exec",
        "return shell_exec('echo ' . $value);",
        "return shell_exec('echo ' . escapeshellarg($value));",
        "shell-argument",
    ),
    "CWE-22": Sink(
        "file_get_contents",
        "return file_get_contents('reports/' . $value . '.txt');",
        "return file_get_contents('reports/' . bin2hex($value) . '.txt');",
        "hex-segment",
    ),
    "CWE-918": Sink(
        "fopen",
        "return fopen($value, 'rb');",
        "return fopen('https://example.invalid/?q=' . rawurlencode($value), 'rb');",
        "fixed-origin",
    ),
    "CWE-79": Sink(
        "Response",
        "$value",
        "htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8')",
        "html-escape",
    ),
    "CWE-601": Sink(
        "RedirectResponse", "$value", "'/items?q=' . rawurlencode($value)", "fixed-origin"
    ),
    "CWE-95": Sink(
        "eval", "return eval($value);", "return json_decode($value, true);", "data-parser"
    ),
    "CWE-502": Sink(
        "unserialize",
        "return unserialize($value, ['allowed_classes' => true]);",
        "return json_decode($value, true, 512, JSON_THROW_ON_ERROR);",
        "data-parser",
    ),
}


def render(spec: Spec, frame: Frame, sink: Sink, source: str, statement: str):
    header = "<?php\n" + frame.header
    if spec.cwe == "CWE-89":
        header += "\n    global $db;"
    if not source:
        source = r"\Provider::read()"
    callee = sink.api
    if spec.cwe in ("CWE-79", "CWE-601"):
        namespace = (
            r"\Illuminate\Http"
            if spec.framework == "laravel"
            else r"\Symfony\Component\HttpFoundation"
        )
        args = statement + ", 302" if spec.cwe == "CWE-601" else statement
        statement = f"return new {namespace}\\{callee}({args});"
    elif statement == sink.safe:
        callee = {"CWE-89": "prepare", "CWE-95": "json_decode", "CWE-502": "json_decode"}.get(
            spec.cwe, sink.api
        )
    return header, f"    $input = {source};", "    " + statement, frame.footer, callee


PROFILE = Profile(
    "php",
    "8.2",
    FRAMES,
    SINKS,
    {
        "direct": "    $value = $input;",
        "reference": "    $value =& $input;",
        "destructure": "    ['q' => $value] = ['q' => $input];",
        "closure": "    $read = static fn(): string => $input;\n    $value = $read();",
    },
    {
        "straight": "",
        "nonempty": "    if ($input === '') { return; }",
        "bounded": "    if (strlen($input) > 256) { return; }",
    },
    {"none": "", "trim": "    $input = trim($input);"},
    {"array-key": "['q' => @]['q']", "object-property": "((object) ['q' => @])->q"},
    render,
)
