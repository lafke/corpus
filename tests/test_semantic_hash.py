"""The structure hash of scenario cases keeps what can decide a weakness."""

import pytest

from corpus.hashing import structure_hash
from corpus.parsers import parse
from corpus.semantics import declared_names, semantic_shape


def digest(path, source):
    return structure_hash([{"path": path, "content": source}], [path], "semantic-1")


JAVA = 'class A {{ void f(String {v}) {{ {call}({v}, "{text}"); }} }}'


def java(v="term", call="Store.run", text="daily report"):
    return digest("A.java", JAVA.format(v=v, call=call, text=text))


def test_own_names_and_free_text_do_not_make_a_new_case():
    assert java() == java(v="needle") == java(text="weekly summary")


def test_called_names_and_security_literals_do():
    assert java() != java(call="Store.check")
    assert java(text="MD5") != java(text="SHA-256")
    assert java(text="name = ?") != java(text="name = ")


@pytest.mark.parametrize(
    "path,left,right",
    [
        ("a.py", "def f(a):\n    return int(a)\n", "def f(a):\n    return str(a)\n"),
        ("a.kt", "fun f(a: String) = escape(a)", "fun f(a: String) = trim(a)"),
        ("a.rb", "def f(a)\n  escape(a)\nend\n", "def f(a)\n  strip(a)\nend\n"),
        ("a.js", "function f(a) { return eval(a); }", "function f(a) { return parse(a); }"),
    ],
)
def test_a_different_library_call_is_a_different_case(path, left, right):
    assert digest(path, left) != digest(path, right)


def test_layout_and_comments_are_ignored():
    assert digest("a.py", "def f(a):\n    return a\n") == digest(
        "a.py", "# note\ndef f(b):\n\n    return b  # done\n"
    )


def test_manifest_files_do_not_hide_the_structure():
    code = {"path": "a.py", "content": "def f(a):\n    return a\n"}
    manifest = {"path": "requirements.txt", "content": "flask==3.1.0\n"}
    one = structure_hash([code, manifest], ["a.py"], "semantic-1")
    assert one == structure_hash([code], ["a.py"], "semantic-1")


def test_an_object_initializer_member_is_not_a_declared_name():
    source = "class A { void F() { var o = new CookieOptions { Secure = true }; } }"
    names = declared_names([parse("csharp", source)])
    assert "o" in names
    assert "Secure" not in names


ASSIGNED = {
    "python": "term = {}\n",
    "javascript": "let term = {};",
    "typescript": "const term: string = {};",
    "tsx": "const term: string = {};",
    "go": "package p\nfunc f() {{ term := {}; _ = term }}",
    "php": "<?php $term = {};",
    "java": "class A{{ void f() {{ var term = {}; }} }}",
    "csharp": "class A{{ void F() {{ var term = {}; }} }}",
    "kotlin": "fun f() {{ val term = {} }}",
    "ruby": "term = {}\n",
}


@pytest.mark.parametrize("language", ASSIGNED)
def test_the_value_that_is_assigned_is_not_a_declared_name(language):
    names = declared_names([parse(language, ASSIGNED[language].format("Imported"))])
    assert "Imported" not in names


@pytest.mark.parametrize("language", ASSIGNED)
def test_the_two_boolean_values_differ(language):
    yes, no = ("True", "False") if language == "python" else ("true", "false")
    source = ASSIGNED[language]
    shapes = [semantic_shape([parse(language, source.format(v))]) for v in (yes, no)]
    assert shapes[0] != shapes[1]
