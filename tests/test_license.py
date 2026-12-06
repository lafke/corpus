import json
import tomllib
from pathlib import Path

from corpus.schema.case import DEFAULT_LICENSE, schema_errors
from tests.factories import make_case

ROOT = Path(__file__).resolve().parent.parent


def test_the_license_file_is_apache_2_0_with_the_lafke_copyright():
    text = (ROOT / "LICENSE").read_text(encoding="utf-8")
    assert text.lstrip().startswith("Apache License\n")
    assert "Version 2.0, January 2004" in text
    assert "Copyright 2026 Lafke contributors" in text
    assert "http://www.apache.org/licenses/LICENSE-2.0" in text


def test_the_package_declares_the_spdx_identifier_and_ships_the_license_file():
    project = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
    assert project["license"] == "Apache-2.0"
    assert project["license-files"] == ["LICENSE"]


def test_cases_carry_the_same_license_as_the_code():
    assert DEFAULT_LICENSE == "Apache-2.0"
    assert make_case()["license"] == "Apache-2.0"
    assert schema_errors(make_case()) == []


def test_no_trace_of_the_placeholder_license_remains():
    needle = "LicenseRef-Lafke-Corpus-Undecided"
    checked = [ROOT / "samples" / "cases.jsonl", *ROOT.glob("*.md"), *ROOT.glob("docs/*.md")]
    checked += [*ROOT.glob("corpus/**/*.py"), *ROOT.glob("corpus/**/*.json")]
    for path in checked:
        assert needle not in path.read_text(encoding="utf-8"), path
    assert not (ROOT / "LICENSING.md").exists()


def test_the_committed_samples_state_the_license():
    path = ROOT / "samples" / "cases.jsonl"
    licenses = {json.loads(line)["license"] for line in path.read_text().splitlines()}
    assert licenses == {"Apache-2.0"}
