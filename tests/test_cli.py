import pytest

from corpus import __version__
from corpus.cli import main


def test_version_flag_prints_the_package_version(capsys):
    with pytest.raises(SystemExit) as exit_info:
        main(["--version"])
    assert exit_info.value.code == 0
    assert __version__ in capsys.readouterr().out


def test_help_lists_the_program_name(capsys):
    assert main([]) == 0
    assert "corpus" in capsys.readouterr().out
