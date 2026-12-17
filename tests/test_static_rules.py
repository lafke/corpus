"""Structural rules that a parser does not enforce. Each has a defect it must find and code it must
accept. Sources are parsed, never run."""

import pytest

from corpus.parsers import parse
from corpus.validators.static import (
    await_outside_async,
    go_unused_locals,
    java_capture_of_reassigned,
    java_member_of_primitive,
)


def found(rule, language, source):
    return list(rule(parse(language, source)))


@pytest.mark.parametrize("language", ["javascript", "typescript"])
def test_await_needs_an_async_function(language):
    bad = "export function f(x) {\n    const y = await g(x);\n    return y;\n}\n"
    good = "export async function f(x) {\n    const y = await g(x);\n    return y;\n}\n"
    assert found(await_outside_async, language, bad)
    assert not found(await_outside_async, language, good)


def test_await_in_an_async_arrow_inside_a_plain_function_is_accepted():
    source = "function f(x) {\n    return async () => await g(x);\n}\n"
    assert not found(await_outside_async, "javascript", source)


def test_python_await_needs_an_async_def():
    bad = "def f(x):\n    y = await g(x)\n    return y\n"
    good = "async def f(x):\n    y = await g(x)\n    return y\n"
    assert found(await_outside_async, "python", bad)
    assert not found(await_outside_async, "python", good)


GO_UNUSED = 'package main\n\nfunc f(v string) {\n    spare := "a"\n    used := v\n    _ = used\n}\n'
GO_USED = 'package main\n\nfunc f(v string) {\n    spare := "a"\n    _ = spare\n}\n'
GO_ASSIGNED_ONLY = 'package main\n\nfunc f(v string) {\n    spare := v\n    spare = "a"\n}\n'


def test_go_rejects_a_local_that_is_not_read():
    assert found(go_unused_locals, "go", GO_UNUSED)
    assert found(go_unused_locals, "go", GO_ASSIGNED_ONLY)
    assert not found(go_unused_locals, "go", GO_USED)


def test_go_reads_inside_a_closure_count():
    source = (
        "package main\n\nfunc f(v string) {\n    kept := v\n"
        "    func() {\n        _ = kept\n    }()\n}\n"
    )
    assert not found(go_unused_locals, "go", source)


def test_go_blank_and_parameters_are_not_locals():
    source = "package main\n\nfunc f(v string, w string) {\n    _ = v\n}\n"
    assert not found(go_unused_locals, "go", source)


JAVA_INT_EQUALS = (
    "class A {\n    static String f(String s, int n) {\n"
    "        if (n.equals(0)) {\n            return s;\n        }\n        return s;\n    }\n}\n"
)
JAVA_INT_OK = JAVA_INT_EQUALS.replace("n.equals(0)", "n == 0")


def test_java_primitives_have_no_methods():
    assert found(java_member_of_primitive, "java", JAVA_INT_EQUALS)
    assert not found(java_member_of_primitive, "java", JAVA_INT_OK)


JAVA_LAMBDA_BAD = (
    'class A {\n    static void f(String s) {\n        var t = "a";\n        t = s;\n'
    "        java.util.function.Supplier<String> g = () -> t;\n    }\n}\n"
)
JAVA_LAMBDA_OK = (
    "class A {\n    static void f(String s) {\n        var t = s;\n"
    "        java.util.function.Supplier<String> g = () -> t;\n    }\n}\n"
)


def test_java_lambda_captures_only_locals_assigned_once():
    assert found(java_capture_of_reassigned, "java", JAVA_LAMBDA_BAD)
    assert not found(java_capture_of_reassigned, "java", JAVA_LAMBDA_OK)
