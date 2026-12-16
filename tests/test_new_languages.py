"""Grammars of the languages the scenario generator adds."""

import pytest

from corpus.languages import LANGUAGES

NEW = {
    "java": (".java", "class A { String f(String v) { return v; } }"),
    "csharp": (".cs", "class A { string F(string v) { return v; } }"),
    "kotlin": (".kt", "fun f(v: String): String { return v }"),
    "ruby": (".rb", "def f(v)\n  v\nend\n"),
    "tsx": (".tsx", "export const F = (p: { v: string }) => <p>{p.v}</p>;"),
}


@pytest.mark.parametrize("language", NEW)
def test_new_languages_are_parsed(language):
    extension, source = NEW[language]
    assert LANGUAGES[language].extensions == (extension,)
    LANGUAGES[language].parse(source, "1")
    with pytest.raises(SyntaxError):
        LANGUAGES[language].parse("class {{{ (", "1")
