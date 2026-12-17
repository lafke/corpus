"""React components in TSX. The input comes from the browser location."""

from corpus.generators.scenario.languages.typescript import TypeScript
from corpus.generators.scenario.model import Channel, Framework, Sink

ROUTER = ('import { useParams } from "react-router-dom";',)


class Tsx(TypeScript):
    language = "tsx"
    extension = ".tsx"
    # A hook may only be called by a component, so the flows cannot move to another file.
    projects = False
    asynchronous = ()
    promise = ()
    extra_flows = {
        "state-hook": ("const [{p}State] = useState({v});", "const {n} = {p}State;"),
        "memo-hook": ("const {n} = useMemo(() => {v}, [{v}]);",),
    }
    extra_flow_imports = ('import { useMemo, useState } from "react";',)
    module_import = 'import { {f} } from "./{m}";'
    component_func = "function {name}({params}) {"
    component_params = "{ {n} }: { {n}: string }"
    component_call = "return <{name} {n}={{v}} />;"


_REACT = Framework(
    "{imports}\n\n{decls}\n\nexport function Handler() {\n    {body}\n}\n",
    {
        "query": Channel('new URLSearchParams(window.location.search).get("term") ?? ""'),
        "path": Channel('String(useParams().term ?? "")', imports=ROUTER),
        "hash": Channel("window.location.hash.slice(1)"),
    },
    reject="return null;",
    done="return <p>ok</p>;",
    entry="Handler",
    html=("return <div dangerouslySetInnerHTML={{ __html: {v} }} />;", "dangerouslySetInnerHTML"),
    redirect=("window.location.assign({v});", "assign"),
    dependency="react",
)


class _Dialect(Tsx):
    frameworks = {"react": _REACT}
    sinks = {
        "CWE-79": Sink(
            "sanitize",
            "{v}",
            "DOMPurify.sanitize({v})",
            "html-sanitizer",
            imports=('import DOMPurify from "dompurify";',),
            weak='{v}.replace("<script>", "")',
        ),
        "CWE-95": Sink(
            "eval",
            "globalThis.eval({v});",
            "Number.parseFloat({v});",
            "number-parser",
            good_api="parseFloat",
        ),
        "CWE-601": Sink(
            "encodeURIComponent",
            "{v}",
            '"/items?q=" + encodeURIComponent({v})',
            "fixed-origin",
        ),
    }


DIALECT = _Dialect()
