"""Outputs that other repositories pin must not move by accident."""

import hashlib

import pytest

from corpus.adapters.tree import export_tree
from corpus.pipelines.config import load_suite
from corpus.pipelines.generate import generate
from corpus.pipelines.layout import Layout

#: ``files_digest`` as Lafke benchmarks computes it, and the configuration hash of each suite.
PINS = {
    "default": (
        "659e03fa42985734c7240a33ba03100d9cb65e5c30b4f5387bc966079030182b",
        "7b0c48bbdd910f22c522e1a5e59fea66ae3277693e47346aba54437cb5e40662",
    ),
    "typescript": (
        "d6c296b76d7b6b175a0983b038fb5079152f2f26908424c1226101b94ed17953",
        "3faf4a66323325e47bcce961b83a5c990bea1e97dcd5c0eb81e6aa5d0906db9c",
    ),
    "javascript": (
        "389684cc3a2192927316321c4fb923021e0521bbfcd481be1bc38503cae802d7",
        "8cd72a3cc86534ef367e82ae664d536572d5d597ee0d9b9480544f21d6b6b2b1",
    ),
    "go": (
        "801fcb45d092ba4776fe5041569522ae18fb1302e5da0f6f16a0feeec22311bd",
        "4cf977afd196f3692136ab29cb74e5bbe6c8ab946fda3b7457e867eefeceedcf",
    ),
    "php": (
        "c1649c8040b1299016301a3de9b90ed11812c590d480eb94dd2e17d33cdd414d",
        "9a6168639f5e28b9cfc9c64e3de757bf48c520805eeb2b74684920ae6b4b7677",
    ),
    "regression": (
        "1fe51399415f7a81d29f3c1d18c3ae53c1934c3036b4573ffd1c35182306cce9",
        "0d4aa3defea3da04fd60e97ff313008e6f4e11cc40c31d062ad1830492a658c7",
    ),
}


def files_digest(manifest):
    digest = hashlib.sha256()
    for file in sorted(manifest["files"], key=lambda f: f["path"]):
        digest.update(f"{file['path']}\0{file['sha256']}\0{file['bytes']}\n".encode())
    return digest.hexdigest()


@pytest.mark.parametrize("suite", PINS)
def test_suite_output_is_unchanged(suite, tmp_path):
    generate(load_suite(suite), tmp_path / "corpus")
    manifest = export_tree(Layout(tmp_path / "corpus"), tmp_path / "tree")
    assert (files_digest(manifest), manifest["config_hash"]) == PINS[suite]
