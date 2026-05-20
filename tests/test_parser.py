"""Testes para o parser de requirements.txt."""
from __future__ import annotations

from vuln_scanner.parser import parse_requirements


def test_parses_simple_pinned():
    content = "flask==2.2.2\nrequests==2.28.0"
    result = parse_requirements(content)
    assert len(result) == 2
    assert result[0].name == "flask"
    assert result[0].version == "2.2.2"
    assert result[1].name == "requests"


def test_normalizes_name_to_lowercase():
    result = parse_requirements("Flask==2.2.2")
    assert result[0].name == "flask"


def test_skips_comments_and_blanks():
    content = """
    # comentário
    flask==2.2.2

    # outro comentário
    requests==2.28.0
    """
    result = parse_requirements(content)
    assert len(result) == 2


def test_strips_inline_comments():
    result = parse_requirements("flask==2.2.2  # commented")
    assert result[0].version == "2.2.2"


def test_skips_unpinned():
    content = "flask>=2.2.0\nrequests~=2.28.0\nsomething\nfoo==1.0.0"
    result = parse_requirements(content)
    assert len(result) == 1
    assert result[0].name == "foo"


def test_skips_includes_and_urls():
    content = """
    -r other-requirements.txt
    -c constraints.txt
    -e git+https://github.com/x/y.git@v1
    https://example.com/pkg.tar.gz
    flask==2.2.2
    """
    result = parse_requirements(content)
    assert len(result) == 1
    assert result[0].name == "flask"


def test_handles_extras():
    result = parse_requirements("requests[security]==2.28.0")
    assert len(result) == 1
    assert result[0].name == "requests"


def test_handles_pep508_markers():
    result = parse_requirements('flask==2.2.2 ; python_version >= "3.10"')
    assert len(result) == 1
    assert result[0].version == "2.2.2"


def test_preserves_line_numbers():
    content = "\n\nflask==2.2.2\n\nrequests==2.28.0"
    result = parse_requirements(content)
    assert result[0].line_number == 3
    assert result[1].line_number == 5
