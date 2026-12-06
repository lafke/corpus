from corpus.pipelines.config import load_suite
from corpus.pipelines.generate import generate
from corpus.pipelines.layout import Layout
from corpus.pipelines.stats import compute_stats
from corpus.validators.corpus import validate_corpus


def test_the_default_suite_writes_the_documented_corpus(tmp_path):
    """README.md and DATA_CARD.md quote these numbers; update them with this test."""
    result = generate(load_suite("default"), tmp_path / "c")
    layout = Layout(tmp_path / "c")
    assert result.units == 160 and result.units_accepted == 160
    assert result.cases_written == 1008 and not result.rejected
    stats = compute_stats(layout.iter_cases())
    assert stats["status"] == {"safe": 480, "unknown": 48, "vulnerable": 480}
    assert stats["generation_method"] == {"template": 336, "transformation": 672}
    assert stats["human_reviewed"] == 0
    assert validate_corpus(layout.iter_cases).ok
