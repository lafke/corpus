from corpus.hashing import structure_hash


def files(source: str, path: str = "app.py") -> list[dict[str, str]]:
    return [{"path": path, "content": source}]


BASE = """
import os
from flask import request

def search():
    term = request.args.get("q", "")
    place = os.path.join("/srv/data", term)
    return open(place).read()
"""


def test_structure_hash_ignores_local_names():
    renamed = BASE.replace("term", "needle").replace("place", "target").replace("search", "find")
    assert structure_hash(files(BASE), ["app.py"]) == structure_hash(files(renamed), ["app.py"])


def test_structure_hash_ignores_comments_layout_and_literal_values():
    changed = BASE.replace('"/srv/data"', '"/var/other"').replace('"q"', '"name"')
    changed = "# a comment\n" + changed.replace("\n\n", "\n\n\n")
    assert structure_hash(files(BASE), ["app.py"]) == structure_hash(files(changed), ["app.py"])


def test_structure_hash_keeps_library_names_and_attributes():
    other = BASE.replace("request.args.get", "request.form.get")
    assert structure_hash(files(BASE), ["app.py"]) != structure_hash(files(other), ["app.py"])
    other = BASE.replace("os.path.join", "os.path.abspath")
    assert structure_hash(files(BASE), ["app.py"]) != structure_hash(files(other), ["app.py"])


def test_structure_hash_sees_a_structural_change():
    other = BASE.replace("    return open", "    if term:\n        return open")
    assert structure_hash(files(BASE), ["app.py"]) != structure_hash(files(other), ["app.py"])


def test_structure_hash_follows_renames_across_files():
    entry = "from helpers import build\n\ndef show(value):\n    return build(value)\n"
    helper = "def build(item):\n    return item.strip()\n"
    renamed_entry = entry.replace("build", "assemble").replace("show", "render")
    renamed_helper = helper.replace("build", "assemble")
    one = [
        {"path": "app.py", "content": entry},
        {"path": "helpers.py", "content": helper},
    ]
    two = [
        {"path": "app.py", "content": renamed_entry},
        {"path": "helpers.py", "content": renamed_helper},
    ]
    assert structure_hash(one, ["app.py"]) == structure_hash(two, ["app.py"])


def test_structure_hash_is_independent_of_file_order_in_the_record():
    entry = "from helpers import build\n\ndef show(value):\n    return build(value)\n"
    helper = "def build(item):\n    return item.strip()\n"
    one = [{"path": "app.py", "content": entry}, {"path": "helpers.py", "content": helper}]
    assert structure_hash(one, ["app.py"]) == structure_hash(list(reversed(one)), ["app.py"])


def test_a_local_renamed_in_one_function_only_keeps_the_structure_hash():
    first = (
        "def a():\n    found = 1\n    return found\n\n\ndef b():\n    found = 2\n    return found\n"
    )
    second = first.replace("found = 1", "other = 1").replace(
        "return found\n\n\ndef b", "return other\n\n\ndef b"
    )
    one = [{"path": "m.py", "content": first}]
    two = [{"path": "m.py", "content": second}]
    assert structure_hash(one, ["m.py"]) == structure_hash(two, ["m.py"])


def test_locals_of_different_shape_still_differ():
    one = [{"path": "m.py", "content": "def a(x):\n    y = x\n    return y\n"}]
    two = [{"path": "m.py", "content": "def a(x):\n    y = x\n    return x\n"}]
    assert structure_hash(one, ["m.py"]) != structure_hash(two, ["m.py"])
