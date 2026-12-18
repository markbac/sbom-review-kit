import json

import yaml

from sbom_tools import yaml_roundtrip as rt


def save(path, edit=None):
    doc, _ = rt.load(path)
    plain = json.loads(json.dumps(rt.to_plain(doc)))
    if edit:
        edit(plain)
    return rt.dump(rt.merge_into(doc, plain)), plain


def test_unchanged_save_is_identical(example_copy):
    out, _ = save(example_copy)
    assert out == example_copy.read_text(encoding="utf-8")


def test_edit_changes_only_the_value(example_copy):
    def edit(plain):
        plain["application_firmware"]["third_party"][0]["version"] = "1.2.1"
    out, _ = save(example_copy, edit)
    before = example_copy.read_text(encoding="utf-8").splitlines()
    assert len(before) == len(out.splitlines())
    changed = [(a, b) for a, b in zip(before, out.splitlines()) if a != b]
    assert changed == [('      version: "1.2.0"', '      version: "1.2.1"')]


def test_added_key_goes_before_the_next_components_banner(example_copy):
    def edit(plain):
        plain["application_firmware"]["third_party"][3]["review"] = {
            "history": [{"held": "2026-12-18", "outcome": "first review"}]}
    out, _ = save(example_copy, edit)
    lines = out.splitlines()
    review_at = lines.index("      review:", lines.index('    - name: "Example MCU HAL SDK"'))
    compiler_at = lines.index('    - name: "Example C Compiler"')
    assert review_at < compiler_at
    assert "    # ---" not in "\n".join(lines[review_at:compiler_at])
    held = yaml.safe_load(out)["application_firmware"]["third_party"][3]["review"]["history"][0]["held"]
    assert str(held) == "2026-12-18"         # written as a date, not a string


def test_comments_survive(example_copy):
    out, _ = save(example_copy, lambda p: p["product"].update(version="9.9.9"))
    before = [l for l in example_copy.read_text(encoding="utf-8").splitlines() if l.lstrip().startswith("#")]
    after = [l for l in out.splitlines() if l.lstrip().startswith("#")]
    assert before == after


def test_numeric_looking_strings_stay_strings(example_copy):
    out, _ = save(example_copy, lambda p: p["product"].update(version="2.10"))
    assert yaml.safe_load(out)["product"]["version"] == "2.10"
