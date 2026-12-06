import os
from pathlib import Path

import pytest

from corpus.validators.hints import hint_issues
from corpus.validators.paths import path_issues, safe_join, tree_issues
from corpus.validators.secrets import secret_issues
from corpus.validators.syntax import syntax_issues


def codes(issues):
    return {issue.code for issue in issues}


# ---------------------------------------------------------------- paths


@pytest.mark.parametrize("path", ["app.py", "pkg_1/mod-2.py", "a/b/c.py"])
def test_ordinary_paths_are_accepted(path):
    assert path_issues(path, extensions=(".py",)) == []


@pytest.mark.parametrize(
    "path",
    [
        "",
        "/etc/passwd.py",
        "../escape.py",
        "a/../../escape.py",
        "a//b.py",
        "./a.py",
        "a\\b.py",
        "C:/x.py",
        "c:x.py",
        ".hidden.py",
        "a/.git/x.py",
        "nul.py",
        "COM1.py",
        "trailing.py.",
        "space .py",
        "uni\u00e9.py",
        "new\nline.py",
        "x" * 300 + ".py",
        "noext",
        "data.txt",
    ],
)
def test_unsafe_or_unusual_paths_are_rejected(path):
    assert path_issues(path, extensions=(".py",))


def test_safe_join_stays_inside_the_root(tmp_path):
    assert safe_join(tmp_path, "a/b.py") == tmp_path.resolve() / "a" / "b.py"
    with pytest.raises(ValueError):
        safe_join(tmp_path, "../x.py")
    with pytest.raises(ValueError):
        safe_join(tmp_path, "/abs.py")


@pytest.mark.skipif(os.name == "nt", reason="symbolic links need privileges on Windows")
def test_safe_join_refuses_a_symlink_that_leaves_the_root(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    root = tmp_path / "root"
    root.mkdir()
    (root / "link").symlink_to(outside, target_is_directory=True)
    with pytest.raises(ValueError):
        safe_join(root, "link/x.py")


@pytest.mark.skipif(os.name == "nt", reason="symbolic links need privileges on Windows")
def test_tree_issues_reports_symlinks(tmp_path):
    (tmp_path / "real.txt").write_text("x")
    (tmp_path / "alias.txt").symlink_to(tmp_path / "real.txt")
    assert "symlink" in codes(tree_issues(tmp_path))


def test_tree_issues_accepts_a_plain_tree(tmp_path: Path):
    (tmp_path / "d").mkdir()
    (tmp_path / "d" / "f.txt").write_text("x")
    assert tree_issues(tmp_path) == []


# --------------------------------------------------------------- syntax


def test_valid_python_has_no_syntax_issue():
    files = [{"path": "a.py", "content": "def f(x):\n    return x\n"}]
    assert syntax_issues("python", "3.10", files) == []


def test_syntax_error_is_reported_with_the_file():
    files = [{"path": "a.py", "content": "def f(:\n"}]
    issues = syntax_issues("python", "3.10", files)
    assert codes(issues) == {"syntax"}
    assert "a.py" in issues[0].message


def test_syntax_check_honors_the_language_version():
    files = [{"path": "a.py", "content": "match 1:\n    case 1:\n        pass\n"}]
    assert syntax_issues("python", "3.10", files) == []
    assert syntax_issues("python", "3.9", files)


def test_null_bytes_are_rejected():
    files = [{"path": "a.py", "content": "x = 1\x00\n"}]
    assert syntax_issues("python", "3.10", files)


def test_unknown_language_is_reported():
    assert codes(syntax_issues("cobol", "1", [{"path": "a.py", "content": ""}])) == {"language"}


def test_syntax_check_never_executes_the_code(tmp_path):
    marker = tmp_path / "executed"
    source = f"open({str(marker)!r}, 'w').write('x')\n"
    syntax_issues("python", "3.10", [{"path": "a.py", "content": source}])
    assert not marker.exists()


# -------------------------------------------------------------- secrets


def fake(*parts: str) -> str:
    # Assembled at run time so that this file holds no complete token.
    return "".join(parts)


@pytest.mark.parametrize(
    "text",
    [
        "key = '" + fake("AKIA", "ABCDEFGHIJKLMNOP") + "'\n",
        fake("-----BEGIN RSA PRIV", "ATE KEY-----\n"),
        "t = '" + fake("ghp", "_", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8") + "'\n",
        "t = '" + fake("xox", "b-", "123456789012-abcdefghijkl") + "'\n",
        "password = '" + fake("Zx9", "Qw3Er7", "Ty1Ui5") + "'\n",
        "contact = 'jane.doe@" + fake("real", "-company.io") + "'\n",
    ],
)
def test_suspected_secrets_are_reported(text):
    assert secret_issues(text)


@pytest.mark.parametrize(
    "text",
    [
        "x = 1\n",
        "password = ''\n",
        "token = request.args.get('token')\n",
        "contact = 'user@example.com'\n",
        "name = 'placeholder'\n",
    ],
)
def test_ordinary_code_is_not_flagged(text):
    assert secret_issues(text) == []


def test_secret_issues_never_echo_the_secret():
    token = fake("AKIA", "ABCDEFGHIJKLMNOP")
    issues = secret_issues(f"key = '{token}'\n")
    assert issues
    assert all(token not in issue.message for issue in issues)


# ---------------------------------------------------------------- hints


def test_neutral_names_and_comments_pass():
    files = [
        {
            "path": "service.py",
            "content": "# look up the record\ndef fetch_item(term):\n    return term\n",
        }
    ]
    assert hint_issues(files, "A handler reads a value and runs a query.") == []


@pytest.mark.parametrize(
    "path",
    ["vulnerable_app.py", "safe/app.py", "good_case.py", "bad.py", "app_cwe89.py", "sanitizer.py"],
)
def test_label_words_in_paths_are_reported(path):
    assert "hint" in codes(hint_issues([{"path": path, "content": "x = 1\n"}], "ok"))


def test_label_words_in_comments_are_reported():
    files = [{"path": "a.py", "content": "# this is the secure variant\nx = 1\n"}]
    assert "hint" in codes(hint_issues(files, "ok"))


def test_label_words_in_defined_identifiers_are_reported():
    files = [
        {"path": "a.py", "content": "def sanitized_lookup(safeValue):\n    return safeValue\n"}
    ]
    assert len(hint_issues(files, "ok")) >= 2


def test_label_words_in_the_description_are_reported():
    files = [{"path": "a.py", "content": "x = 1\n"}]
    assert hint_issues(files, "An SQL injection in a handler.")


def test_library_names_are_not_hints():
    # html.escape is vocabulary of the standard library, not a name the case chose.
    files = [
        {"path": "a.py", "content": "import html\n\ndef show(v):\n    return html.escape(v)\n"}
    ]
    assert hint_issues(files, "ok") == []
