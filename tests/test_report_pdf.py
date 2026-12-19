import io

import pytest
from pypdf import PdfReader

from sbom_tools import review_pdf

from conftest import EXAMPLE, TODAY


def pdf_text(data: bytes) -> str:
    return "\n".join(page.extract_text() for page in PdfReader(io.BytesIO(data)).pages)


def test_context(manifest):
    ctx = review_pdf.build_context(manifest, TODAY, base_dir=EXAMPLE.parent, reviewer="B. Reviewer")
    assert ctx["report"]["title"] == "Component Review"
    assert ctx["report"]["classification"] == "Internal"
    assert ctx["logo"].startswith("data:image/png;base64,")
    assert len(ctx["components"]) == 7
    assert ctx["counts"]["Never reviewed"] == 3 and ctx["counts"]["Overdue"] == 1
    assert ctx["issue_count"] == 6
    assert ctx["planned"] == [{"component": "ExampleTLS", "ships": "3.6.0", "version": "3.6.1",
                               "ticket": "SENS-142",
                               "rationale": "We validate server certificate chains on every connection."}]


def test_context_for_selected_components(manifest):
    ctx = review_pdf.build_context(manifest, TODAY, components=["ExampleRTOS"], base_dir=EXAMPLE.parent)
    assert [c["name"] for c in ctx["components"]] == ["ExampleRTOS"]
    assert ctx["scope"] == "selected" and ctx["issue_count"] == 0


def test_defaults_without_report_settings(manifest):
    del manifest["metadata"]["report"]
    ctx = review_pdf.build_context(manifest, TODAY, base_dir=EXAMPLE.parent)
    assert ctx["logo"] == "" and ctx["report"]["organisation"] == "Example Devices Ltd"


def test_html_report(manifest):
    html = review_pdf.build_report(manifest, EXAMPLE, "html", today=TODAY, reviewer="B. Reviewer")
    assert "<h1>Component Review</h1>" in html
    assert "Prepared by <b>B. Reviewer</b> &middot; report generated " in html
    assert "10 day(s) late" in html
    assert "EXAMPLE-ADVISORY-0001" in html


def test_html_is_escaped(manifest):
    manifest["application_firmware"]["third_party"][0]["review"]["upstream_releases"][1]["rationale"] = "<script>x</script>"
    html = review_pdf.build_report(manifest, EXAMPLE, "html", today=TODAY)
    assert "<script>x</script>" not in html and "&lt;script&gt;" in html


def test_pdf_report(manifest):
    data = review_pdf.build_report(manifest, EXAMPLE, "pdf", today=TODAY, reviewer="B. Reviewer")
    assert data.startswith(b"%PDF")
    text = pdf_text(data)
    for expected in ("Component Review", "Example Smart Sensor", "ExampleNet IP Stack",
                     "Planned upgrades", "SENS-142", "Internal", "page 1 of", "Generated "):
        assert expected in text


def test_custom_template(manifest, tmp_path):
    (tmp_path / "mine.html").write_text(
        "<html><body><h1>{{ report.title }}</h1>{% for c in components %}<p>{{ c.name }}={{ c.status }}</p>{% endfor %}</body></html>",
        encoding="utf-8")
    manifest["metadata"]["report"] = {"title": "Quarterly check", "template": "mine.html"}
    target = tmp_path / "components.yaml"
    html = review_pdf.build_report(manifest, target, "html", today=TODAY)
    assert "<h1>Quarterly check</h1>" in html and "<p>ExampleNet IP Stack=Overdue</p>" in html
    assert "Quarterly check" in pdf_text(review_pdf.build_report(manifest, target, "pdf", today=TODAY))


def test_missing_logo_is_an_error(manifest):
    manifest["metadata"]["report"]["logo"] = "nope.png"
    with pytest.raises(review_pdf.ReportError, match="logo not found"):
        review_pdf.build_report(manifest, EXAMPLE, "html", today=TODAY)
