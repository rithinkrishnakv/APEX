import os

from apex.util.fs import safe_join, safe_name


def test_safe_name_removes_path_separators():
    assert "/" not in safe_name("../../../etc/passwd")


def test_safe_name_strips_leading_dots():
    assert not safe_name("../../../etc/passwd").startswith(".")


def test_safe_name_neutralizes_absolute_path_override():
    # pathlib silently discards everything before an absolute right-hand
    # operand: Path("out") / "/etc/passwd" == Path("/etc/passwd"). safe_name
    # must strip the leading separator so a sanitized value can never do this.
    assert not safe_name("/etc/passwd").startswith("/")


def test_safe_name_empty_or_all_dots_falls_back_to_unnamed():
    assert safe_name("") == "unnamed"
    assert safe_name("...") == "unnamed"


def test_safe_name_lone_separator_becomes_safe_non_empty_component():
    # "/" alone isn't dots, so it becomes "_" rather than the "unnamed"
    # fallback — still a single safe path component either way.
    assert safe_name("/") == "_"


def test_safe_join_traversal_attempt_stays_within_base():
    """Regression for the CLI `evidence` command, which previously joined a
    raw, user-supplied finding_id straight onto output_dir with no
    sanitization at all (CWE-22)."""
    base = "/tmp/apex-evidence-test"
    result = safe_join(base, "../../../etc/passwd")
    assert result.startswith(os.path.abspath(base) + os.sep)


def test_safe_join_normal_name_is_unchanged():
    base = "/tmp/apex-evidence-test"
    result = safe_join(base, "FINDING-0001")
    assert result == os.path.join(os.path.abspath(base), "FINDING-0001")
