from triage.validate import validate_technique


def test_matches_known_keyword():
    tid, name = validate_technique("This looks like remote access trojan C2 beacon traffic")
    assert tid is not None
    assert "Application Layer Protocol" in name or "External Remote Services" in name


def test_no_match_returns_none():
    tid, name = validate_technique("completely unrelated made up nonsense xyz123")
    assert tid is None and name is None


def test_empty_string_returns_none():
    assert validate_technique("") == (None, None)
    assert validate_technique(None) == (None, None)
