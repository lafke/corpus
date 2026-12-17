from corpus.generators.scenario.model import (
    Channel,
    Dialect,
    Framework,
    Line,
    Sink,
    indent,
    line,
)


class Ruby(Dialect):
    language = "ruby"
    version = "3.3"
    extension = ".rb"
    case = "snake"
    indent = "  "
    reserved = frozenset({"alias", "case", "class", "def", "end", "next", "self", "then"})

    end = "end"
    noop = "nil"
    decl = "{n} = {e}"
    assign = "{n} = {e}"
    ret = "return {e}"
    stop = "return"
    if_ = "if {c}"
    for_ = "{c}.each do |{i}|"
    eq = "{a} == {b}"
    ne = "{a} != {b}"
    length = "{v}.length"
    func = "def {name}({params})"
    proc = "def {name}({params})"
    log = "puts({v})"
    closure = "{f} = -> { {e} }"
    call_closure = "{f}.call"
    callback = "[{v}].map { |entry| entry }.first"
    asynchronous = ("{n} = Thread.new({v}) { |entry| entry }.value",)
    record = "{n} = Struct.new(:data).new({v})"
    field_of = "{o}.data"
    record_pair = "{n} = Struct.new(:data, :label).new({a}, {b})"
    field_pair = "{o}.label"
    map_of = "{ {k} => {v} }"
    map_get = "{m}[{k}]"
    holder = (
        "class {cls}",
        "  attr_reader :data",
        "  def initialize(data)",
        "    @data = data",
        "  end",
        "end",
    )
    holder_new = "{cls}.new({v})"
    injected = (
        "class {cls}",
        "  def initialize(source)",
        "    @source = source",
        "  end",
        "  def read",
        "    @source.call",
        "  end",
        "end",
    )
    injected_new = "{cls}.new(-> { {v} })"
    module_import = 'require_relative "{m}"'
    carrier = "[{e}][0]"
    manifest = ("Gemfile", 'source "https://rubygems.org"\n\ngem "{dependency}"\n')
    settings = 'SERVICE_NAME = "reports"\n'

    def choose(self, subject, key, hit, miss) -> list[Line]:
        return [
            line(f"case {subject}"),
            line(f"when {self.q(key)}"),
            *indent(hit),
            line("else"),
            *indent(miss),
            line("end"),
        ]

    def guarded(self, body) -> list[Line]:
        return [
            line("begin"),
            *indent(body),
            line("rescue StandardError"),
            line("  nil"),
            line("end"),
        ]


def _requires(*names: str) -> tuple[str, ...]:
    return tuple(f'require "{name}"' for name in names)


def _channels(upload: str, route: str = "") -> dict[str, Channel]:
    return {
        "query": Channel("params[:term].to_s"),
        "path": Channel("params[:id].to_s", route=route),
        "form": Channel("params[:field].to_s"),
        "json": Channel('JSON.parse(request.body.read)["term"].to_s', imports=_requires("json")),
        "header": Channel('request.env["HTTP_X_TERM"].to_s'),
        "cookie": Channel('request.cookies["term"].to_s'),
        "upload": Channel(upload),
    }


_RAILS = Framework(
    "{imports}\n\nclass ItemsController < ApplicationController\n  {decls}\n\n  def handle\n"
    "    {body}\n  end\nend\n",
    _channels("params[:upload].original_filename"),
    reject="return head(:bad_request)",
    done='render plain: "ok"',
    html=("render html: {v}.html_safe", "render"),
    redirect=("redirect_to({v}, allow_other_host: true)", "redirect_to"),
    dependency="rails",
)
_SINATRA = Framework(
    "{imports}\n\nclass Handler < Sinatra::Base\n  {decls}\n\n  def handle\n    {body}\n  end\n\n"
    '  post("{route}") { handle }\nend\n',
    _channels("params[:upload][:filename]", "/items/:id"),
    imports=_requires("sinatra/base"),
    reject="return halt(400)",
    done='"ok"',
    html=("return {v}", "return"),
    redirect=("redirect({v})", "redirect"),
    dependency="sinatra",
)
_COMMAND = Framework(
    "{imports}\n\n{decls}\n\ndef main\n  {body}\nend\n\nmain\n",
    {
        "argv": Channel('ARGV.fetch(0, "")'),
        "env": Channel('ENV.fetch("ITEM_TERM", "")'),
        "stdin": Channel("$stdin.gets.to_s.chomp"),
    },
    reject="return",
    entry="main",
    kind="command-line",
    dependency="rake",
)


def _replace(token: str) -> str:
    return '{v}.sub("' + token + '", "")'


class _Dialect(Ruby):
    frameworks = {"rails": _RAILS, "sinatra": _SINATRA, "none": _COMMAND}
    sinks = {
        "CWE-22": Sink(
            "File.read",
            'File.read("reports/" + {v} + ".txt")',
            'File.read("reports/" + File.basename({v}) + ".txt")',
            "base-name",
            weak=_replace("../"),
        ),
        "CWE-78": Sink(
            "system",
            'system("echo " + {v})',
            'system("/bin/echo", {v})',
            "argument-vector",
            weak=_replace(";"),
        ),
        "CWE-79": Sink(
            "html_escape",
            "{v}",
            "ERB::Util.html_escape({v})",
            "html-escape",
            imports=_requires("erb"),
            weak=_replace("<script>"),
        ),
        "CWE-89": Sink(
            "execute",
            'ActiveRecord::Base.connection.execute("SELECT id FROM items WHERE name = \'" '
            '+ {v} + "\'")',
            "ActiveRecord::Base.connection.exec_query("
            '"SELECT id FROM items WHERE name = ?", "items", [{v}])',
            "bind",
            good_api="exec_query",
            weak=_replace(";"),
        ),
        "CWE-95": Sink(
            "eval",
            "eval({v})",
            "Integer({v}, 10)",
            "number-parser",
            good_api="Integer",
            weak=_replace("require"),
        ),
        "CWE-502": Sink(
            "Marshal.load",
            "Marshal.load({v})",
            "JSON.parse({v})",
            "data-parser",
            good_api="JSON.parse",
            imports=(),
            good_imports=_requires("json"),
        ),
        "CWE-601": Sink(
            "encode_www_form_component",
            "{v}",
            '"/items?q=" + URI.encode_www_form_component({v})',
            "fixed-origin",
            imports=_requires("uri"),
            weak=_replace("http:"),
        ),
        "CWE-918": Sink(
            "Net::HTTP.get",
            "Net::HTTP.get(URI({v}))",
            "Net::HTTP.get(URI("
            '"https://example.invalid/?q=" + URI.encode_www_form_component({v})))',
            "fixed-origin",
            imports=_requires("net/http"),
            weak=_replace("localhost"),
        ),
    }


DIALECT = _Dialect()
