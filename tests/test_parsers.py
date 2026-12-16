import pytest

from corpus.hashing import structure_hash
from corpus.validators.hints import hint_issues
from corpus.validators.syntax import syntax_issues


@pytest.mark.parametrize(
    ("language", "ext", "source"),
    [
        ("typescript", "ts", "const item: string = 'a';"),
        ("javascript", "js", "const item = 'a';"),
        ("go", "go", 'package sample\nvar item = "a"\n'),
        ("php", "php", "<?php $item = 'a';"),
    ],
)
def test_parse_and_normalize(language, ext, source):
    def files(code):
        return [{"path": "index." + ext, "content": code}]

    assert not syntax_issues(language, "1", files(source))
    assert syntax_issues(language, "1", files(source + " {"))
    assert structure_hash(files(source), []) == structure_hash(
        files(source.replace("item", "other") + " // note\n"), []
    )
    assert hint_issues(files(source.replace("item", "unsafeValue")), "", language)
    assert hint_issues(files(source + " // vulnerable\n"), "", language)


def test_php_requires_code():
    assert syntax_issues("php", "8", [{"path": "a.php", "content": "plain text"}])
