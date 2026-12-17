from corpus.generators.scenario.languages.javascript import SINKS, JavaScript, frameworks


class TypeScript(JavaScript):
    language = "typescript"
    version = "5"
    extension = ".ts"

    func = "function {name}({params}): string {"
    proc = "async function {name}({params}): Promise<void> {"
    async_func = "async function {name}({params}): Promise<string> {"
    param = "{n}: string"
    int_param = "{n}: number"
    closure = "const {f} = (): string => {e};"
    callback = "[{v}].map((entry: string) => entry)[0]"
    asynchronous = ("const {n} = await (async (entry: string) => entry)({v});",)
    promise = ("const {n} = await Promise.resolve({v}).then((entry) => entry);",)
    module_import = 'import { {f} } from "./{m}";'
    reexport = 'export { {f} } from "./{m}";'
    holder = (
        "class {cls} {",
        "    data: string;",
        "    constructor(data: string) {",
        "        this.data = data;",
        "    }",
        "}",
    )
    injected = (
        "class {cls} {",
        "    source: () => string;",
        "    constructor(source: () => string) {",
        "        this.source = source;",
        "    }",
        "    read(): string {",
        "        return this.source();",
        "    }",
        "}",
    )


class _Dialect(TypeScript):
    frameworks = frameworks(typed=True)
    sinks = SINKS


DIALECT = _Dialect()
