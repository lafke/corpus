from corpus.generators.scenario.model import Channel, Dialect, Framework, Sink


class CSharp(Dialect):
    language = "csharp"
    version = "12"
    extension = ".cs"
    reserved = frozenset({"new", "case", "class", "default", "switch", "params", "string"})

    for_ = "foreach (var {i} in {c}) {"
    catch = "} catch (System.Exception) {"
    eq = "{a} == {b}"
    ne = "{a} != {b}"
    length = "{v}.Length"
    list_of = "new[] { {a}, {b} }"
    one = "new[] { {a} }"
    func = "static string {name}({params}) {"
    proc = "static void {name}({params}) {"
    param = "string {n}"
    int_param = "int {n}"
    log = "System.Console.WriteLine({v});"
    closure = "System.Func<string> {f} = () => {e};"
    callback = "new[] { {v} }.Select(entry => entry).First()"
    callback_imports = ("using System.Linq;",)
    asynchronous = (
        "var {n} = System.Threading.Tasks.Task.FromResult({v}).GetAwaiter().GetResult();",
    )
    reference = ("ref var {p}Ref = ref {v};", "var {n} = {p}Ref;")
    record = "var {n} = new { Data = {v} };"
    field_of = "{o}.Data"
    record_pair = "var {n} = new { Data = {a}, Label = {b} };"
    field_pair = "{o}.Label"
    map_of = "new System.Collections.Generic.Dictionary<string, string> { [{k}] = {v} }"
    map_get = "{m}[{k}]"
    holder = (
        "class {cls} {",
        "    public string Data;",
        "    public {cls}(string data) {",
        "        Data = data;",
        "    }",
        "}",
    )
    holder_get = "{o}.Data"
    injected = (
        "class {cls} {",
        "    private readonly System.Func<string> source;",
        "    public {cls}(System.Func<string> source) {",
        "        this.source = source;",
        "    }",
        "    public string Read() {",
        "        return source();",
        "    }",
        "}",
    )
    injected_get = "{o}.Read()"
    module = "{imports}\n\nstatic class {module} {\n    {decls}\n}\n"
    module_prefix = "public "
    module_call = "{m}.{f}({args})"
    carrier = "new[] { {e} }[0]"
    manifest = (
        "App.csproj",
        '<Project Sdk="Microsoft.NET.Sdk.Web">\n  <ItemGroup>\n'
        '    <PackageReference Include="{dependency}" />\n  </ItemGroup>\n</Project>\n',
    )
    settings = 'static class Settings {\n    public const string ServiceName = "reports";\n}\n'

    def fn(self, name):
        head = self.ident(name)
        return head[0].upper() + head[1:]

    def module_name(self, module):
        return self.type_name(module)


def _attribute(attribute: str) -> Channel:
    return Channel(param=attribute + " string {raw}")


_ASPNET = Framework(
    "{imports}\n\n[ApiController]\npublic class Handler : ControllerBase {\n    {decls}\n\n"
    '    [HttpPost("items/{term?}")]\n    public IActionResult Handle({params}) {\n'
    "        {body}\n    }\n}\n",
    {
        "query": _attribute('[FromQuery(Name = "term")]'),
        "path": _attribute('[FromRoute(Name = "term")]'),
        "form": _attribute('[FromForm(Name = "field")]'),
        "header": _attribute('[FromHeader(Name = "X-Term")]'),
        "json": Channel(
            'decoded["term"]',
            "[FromBody] System.Collections.Generic.Dictionary<string, string> decoded",
        ),
        "cookie": Channel('Request.Cookies["term"]'),
        "upload": Channel("upload.FileName", "IFormFile upload"),
    },
    imports=("using Microsoft.AspNetCore.Http;", "using Microsoft.AspNetCore.Mvc;"),
    reject="return BadRequest();",
    done='return Ok("ok");',
    entry="Handle",
    html=('return Content({v}, "text/html");', "Content"),
    redirect=("return Redirect({v});", "Redirect"),
    dependency="Microsoft.AspNetCore.App",
)
_COMMAND = Framework(
    "{imports}\n\nclass Program {\n    {decls}\n\n    static void Main(string[] args) {\n"
    "        {body}\n    }\n}\n",
    {
        "argv": Channel("args[0]", before=("if (args.Length == 0) { return; }",)),
        "env": Channel('System.Environment.GetEnvironmentVariable("ITEM_TERM") ?? ""'),
        "stdin": Channel('System.Console.ReadLine() ?? ""'),
    },
    reject="return;",
    entry="Main",
    kind="command-line",
    dependency="Microsoft.NETCore.App",
)


def _replace(token: str) -> str:
    return '{v}.Replace("' + token + '", "")'


_SQLITE = 'var connection = new Microsoft.Data.Sqlite.SqliteConnection("Data Source=app.db");\n'
_COMMAND_OF = "new Microsoft.Data.Sqlite.SqliteCommand("


class _Dialect(CSharp):
    frameworks = {"aspnet": _ASPNET, "none": _COMMAND}
    sinks = {
        "CWE-22": Sink(
            "ReadAllText",
            'System.IO.File.ReadAllText("reports/" + {v} + ".txt");',
            'System.IO.File.ReadAllText("reports/" + System.IO.Path.GetFileName({v}) + ".txt");',
            "base-name",
            weak=_replace("../"),
        ),
        "CWE-78": Sink(
            "Process.Start",
            'System.Diagnostics.Process.Start("/bin/sh", "-c \\"echo " + {v} + "\\"");',
            'var info = new System.Diagnostics.ProcessStartInfo("/bin/echo"); '
            "info.ArgumentList.Add({v}); System.Diagnostics.Process.Start(info);",
            "argument-vector",
            weak=_replace(";"),
        ),
        "CWE-79": Sink(
            "HtmlEncode",
            "{v}",
            "System.Net.WebUtility.HtmlEncode({v})",
            "html-escape",
            weak=_replace("<script>"),
        ),
        "CWE-89": Sink(
            "ExecuteReader",
            _SQLITE
            + _COMMAND_OF
            + '"SELECT id FROM items WHERE name = \'" + {v} + "\'", connection).ExecuteReader();',
            _SQLITE
            + "var command = "
            + _COMMAND_OF
            + '"SELECT id FROM items WHERE name = @name", connection); '
            'command.Parameters.AddWithValue("@name", {v}); command.ExecuteReader();',
            "bind",
            weak=_replace(";"),
        ),
        "CWE-502": Sink(
            "DeserializeObject",
            "Newtonsoft.Json.JsonConvert.DeserializeObject({v}, "
            "new Newtonsoft.Json.JsonSerializerSettings "
            "{ TypeNameHandling = Newtonsoft.Json.TypeNameHandling.All });",
            "Newtonsoft.Json.JsonConvert.DeserializeObject({v});",
            "type-name-handling-off",
        ),
        "CWE-601": Sink(
            "EscapeDataString",
            "{v}",
            '"/items?q=" + System.Uri.EscapeDataString({v})',
            "fixed-origin",
            weak=_replace("http:"),
        ),
        "CWE-918": Sink(
            "GetStringAsync",
            "new System.Net.Http.HttpClient().GetStringAsync({v}).Wait();",
            "new System.Net.Http.HttpClient().GetStringAsync("
            '"https://example.invalid/?q=" + System.Uri.EscapeDataString({v})).Wait();',
            "fixed-origin",
            weak=_replace("localhost"),
        ),
    }


DIALECT = _Dialect()
