import json
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

import pytest

from sbom_tools import review_report, ui


def test_review_report_strict_exit_code(example_copy, tmp_path, capsys):
    out = tmp_path / "review.md"
    assert review_report.main(["--manifest", str(example_copy), "--today", "2026-12-18", "-o", str(out)]) == 0
    assert review_report.main(["--manifest", str(example_copy), "--today", "2026-12-18", "--strict", "-o", str(out)]) == 1
    assert out.read_text(encoding="utf-8").startswith("# Component Review")
    assert "6 issue(s)" in capsys.readouterr().err


@pytest.fixture
def server(example_copy):
    ui.MANIFEST = example_copy
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), ui.Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}"
    httpd.shutdown()


def call(url, body=None, content_type="application/json"):
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(url, data=data, headers={"Content-Type": content_type})
    try:
        with urllib.request.urlopen(req) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read())


def test_ui_page_and_manifest(server):
    with urllib.request.urlopen(server + "/") as r:
        assert b"Components &amp; SBOM" in r.read()
    status, d = call(server + "/api/manifest")
    assert status == 200
    assert d["doc"]["product"]["name"] == "Example Smart Sensor"
    assert "radio_firmware" in d["review_sections"]
    assert "application_firmware.first_party" not in d["review_sections"]


def test_ui_review_and_generate(server):
    _, d = call(server + "/api/manifest")
    status, review = call(server + "/api/review", {"doc": d["doc"]})
    assert status == 200 and len(review["components"]) == 7
    status, gen = call(server + "/api/generate", {"doc": d["doc"], "version": "2.4.0"})
    assert status == 200
    assert gen["sbom_errors"] == "" and gen["cbom_errors"] == ""
    # 9 assets + 2 providers + the 3 assemblies holding them (not the radio)
    assert len(gen["cbom"]["components"]) == 16


def test_ui_save_writes_backup_and_detects_conflicts(server, example_copy):
    _, d = call(server + "/api/manifest")
    d["doc"]["product"]["version"] = "2.5.0"
    status, saved = call(server + "/api/save", {"doc": d["doc"], "hash": d["hash"]})
    assert status == 200
    assert 'version: "2.5.0"' in example_copy.read_text(encoding="utf-8")
    assert example_copy.with_suffix(".yaml.bak").exists()
    status, err = call(server + "/api/save", {"doc": d["doc"], "hash": d["hash"]})   # stale hash
    assert status == 409 and "changed on disk" in err["error"]


def test_ui_rejects_non_json_posts(server):
    status, _ = call(server + "/api/save", {"doc": {}, "hash": ""}, content_type="text/plain")
    assert status == 415


def test_ui_rejects_other_host_names(server):
    req = urllib.request.Request(server + "/api/manifest", headers={"Host": "attacker.example:80"})
    with pytest.raises(urllib.error.HTTPError) as err:
        urllib.request.urlopen(req)
    assert err.value.code == 403


def test_ui_report_pdf_and_html(server, example_copy):
    import shutil
    from conftest import EXAMPLE
    shutil.copyfile(EXAMPLE.parent / "logo.png", example_copy.parent / "logo.png")
    _, d = call(server + "/api/manifest")
    body = json.dumps({"doc": d["doc"], "format": "pdf", "components": ["ExampleRTOS"]}).encode()
    req = urllib.request.Request(server + "/api/report", data=body, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req) as r:
        assert r.headers["Content-Type"] == "application/pdf"
        assert r.read().startswith(b"%PDF")
    body = json.dumps({"doc": d["doc"], "format": "html"}).encode()
    req = urllib.request.Request(server + "/api/report", data=body, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req) as r:
        assert "text/html" in r.headers["Content-Type"]
        assert b"ExampleNet IP Stack" in r.read()


def test_ui_report_missing_logo_is_noted(server):
    _, d = call(server + "/api/manifest")
    d["doc"]["metadata"]["report"]["logo"] = "missing.png"
    body = json.dumps({"doc": d["doc"], "format": "html"}).encode()
    req = urllib.request.Request(server + "/api/report", data=body, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req) as r:
        notes = json.loads(r.headers["X-Notes"])
        assert "<h1>Component Review</h1>" in r.read().decode()
    assert any("logo not found" in n for n in notes)


def test_review_report_cli_pdf(example_copy, tmp_path):
    import shutil
    from conftest import EXAMPLE
    shutil.copyfile(EXAMPLE.parent / "logo.png", example_copy.parent / "logo.png")
    out = tmp_path / "r.pdf"
    assert review_report.main(["--manifest", str(example_copy), "--today", "2026-12-18",
                               "-o", str(tmp_path / "r.md"), "--pdf", str(out)]) == 0
    assert out.read_bytes().startswith(b"%PDF")


def test_ui_allowed_host_names(server):
    from sbom_tools import ui as ui_mod
    url = server + "/api/manifest"
    port = server.rsplit(":", 1)[1]

    def status(host):
        req = urllib.request.Request(url, headers={"Host": host})
        try:
            with urllib.request.urlopen(req) as r:
                return r.status
        except urllib.error.HTTPError as e:
            return e.code

    assert status(f"localhost:{port}") == 200
    assert status("localhost:9999") == 200          # published port may differ (Docker)
    assert status("sbom.example.lan:8100") == 403
    ui_mod.ALLOWED_HOSTS.add("sbom.example.lan")
    try:
        assert status("sbom.example.lan:8100") == 200
        assert status("SBOM.example.lan") == 200
    finally:
        ui_mod.ALLOWED_HOSTS.discard("sbom.example.lan")


def raw_post(server, path, body):
    req = urllib.request.Request(server + path, data=json.dumps(body).encode(),
                                 headers={"Content-Type": "application/json"})
    try:
        r = urllib.request.urlopen(req)
        return r.status, dict(r.headers), r.read()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read()


UPLOADED = """# my product
product:
  name: "Uploaded Widget"
  version: "0.3.0"
libs:
  - name: "SomeLib"   # a comment to keep
    version: "1.0"
"""


def test_ui_upload_parses_and_rejects(server):
    status, d = call(server + "/api/upload", {"text": UPLOADED})
    assert status == 200 and d["doc"]["product"]["name"] == "Uploaded Widget"
    assert d["review_sections"] == ["libs"]
    assert call(server + "/api/upload", {"text": "a: [1,"})[0] == 400
    assert call(server + "/api/upload", {"text": "- just\n- a list\n"})[0] == 400
    assert call(server + "/api/upload", {"text": "foo: bar\n"})[0] == 400


def test_ui_download_each_output(server):
    _, d = call(server + "/api/upload", {"text": UPLOADED})
    doc = d["doc"]
    doc["libs"][0]["version"] = "1.1"
    base = {"doc": doc, "base_text": UPLOADED, "filename": "mine.yaml"}
    status, h, data = raw_post(server, "/api/download", {**base, "what": "yaml"})
    assert status == 200 and 'filename="mine.yaml"' in h["Content-Disposition"]
    text = data.decode()
    assert "# a comment to keep" in text and 'version: "1.1"' in text and "# my product" in text
    status, h, data = raw_post(server, "/api/download", {**base, "what": "sbom"})
    assert status == 200 and 'filename="sbom-0.3.0.cdx.json"' in h["Content-Disposition"]
    assert json.loads(data)["metadata"]["component"]["name"] == "Uploaded Widget"
    status, h, data = raw_post(server, "/api/download", {**base, "what": "cbom"})
    assert status == 400 and b"Nothing to put in a CBOM" in data
    status, h, data = raw_post(server, "/api/download", {**base, "what": "md"})
    assert status == 200 and data.startswith(b"# Component Review")
    status, h, data = raw_post(server, "/api/download", {**base, "what": "pdf"})
    assert status == 200 and data.startswith(b"%PDF")
    assert raw_post(server, "/api/download", {**base, "what": "exe"})[0] == 400


def test_ui_download_zip(server):
    import io
    import zipfile
    _, d = call(server + "/api/manifest")
    status, h, data = raw_post(server, "/api/download", {"doc": d["doc"], "what": "zip"})
    assert status == 200 and h["Content-Type"] == "application/zip"
    names = sorted(zipfile.ZipFile(io.BytesIO(data)).namelist())
    assert "components.yaml" in names and "cbom-2.4.0.cdx.json" in names and "sbom-2.4.0.cdx.json" in names
    assert any(n.endswith(".pdf") for n in names) and any(n.endswith(".md") for n in names)
    assert "NOTES.txt" in names        # the example's logo isn't beside the test copy


def test_ui_save_uploaded_file(server, example_copy):
    _, m = call(server + "/api/manifest")
    _, d = call(server + "/api/upload", {"text": UPLOADED})
    doc = d["doc"]
    doc["libs"][0]["version"] = "2.0"
    status, saved = call(server + "/api/save", {"doc": doc, "hash": m["hash"], "base_text": UPLOADED})
    assert status == 200 and saved["doc"]["product"]["name"] == "Uploaded Widget"
    text = example_copy.read_text(encoding="utf-8")
    assert "# a comment to keep" in text and 'version: "2.0"' in text
    assert "Example Smart Sensor" in example_copy.with_suffix(".yaml.bak").read_text(encoding="utf-8")


def test_ui_yaml_text_keeps_comments(server):
    _, m = call(server + "/api/manifest")
    status, d = call(server + "/api/yaml", {"doc": m["doc"]})
    assert status == 200 and "# " in d["text"] and "Example Smart Sensor" in d["text"]
    status, d = call(server + "/api/yaml", {"doc": {"product": {"name": "X"}}, "base_text": UPLOADED})
    assert status == 200 and "# my product" in d["text"] and 'name: "X"' in d["text"] and "libs" not in d["text"]


def test_ui_logo_upload(server, example_copy):
    import base64
    png = base64.b64encode(b"\x89PNG\r\n\x1a\n" + b"\0" * 40).decode()
    status, d = call(server + "/api/logo", {"data": png})
    assert status == 200 and d["logo"] == "report-logo.png"
    assert (example_copy.parent / "report-logo.png").read_bytes().startswith(b"\x89PNG")
    call(server + "/api/logo", {"data": png})
    assert (example_copy.parent / "report-logo.png.bak").exists()
    assert call(server + "/api/logo", {"data": base64.b64encode(b"<svg/>").decode()})[0] == 400
    assert call(server + "/api/logo", {"data": "not base64!"})[0] == 400


def test_ui_serves_editor_bundle_or_404(server, monkeypatch, tmp_path):
    from sbom_tools import ui
    r = urllib.request.urlopen(server + "/static/yaml-editor.js")
    assert r.headers["Content-Type"].startswith("text/javascript")
    assert b"YamlEditor" in r.read()
    assert b"MIT" in urllib.request.urlopen(server + "/static/yaml-editor.LICENSES.txt").read()
    with urllib.request.urlopen(server + "/static/logo.svg") as r:
        assert r.headers["Content-Type"].startswith("image/svg+xml") and b"<svg" in r.read()
    # the Neutralino UI kit, not cached (its address has no version)
    with urllib.request.urlopen(server + "/static/nt/nt.css") as r:
        assert r.headers["Content-Type"].startswith("text/css") and r.headers["Cache-Control"] == "no-store"
        assert b"Neutralino" in r.read()
    assert urllib.request.urlopen(server + "/static/nt/nt.js").headers["Content-Type"].startswith("text/javascript")
    # nothing else under /static, and no paths from the request
    for path in ("/static/ui.py", "/static/../ui.py", "/static/%2e%2e/ui.py", "/static/nt/../../ui.py", "/static/nt/nt-kit.json"):
        with pytest.raises(urllib.error.HTTPError) as e:
            urllib.request.urlopen(server + path)
        assert e.value.code == 404
    # not installed: 404, and the page falls back to its text box
    monkeypatch.setattr(ui, "HERE", tmp_path)
    with pytest.raises(urllib.error.HTTPError) as e:
        urllib.request.urlopen(server + "/static/yaml-editor.js")
    assert e.value.code == 404


def test_ui_page_uses_the_ui_kit(server):
    page = urllib.request.urlopen(server + "/").read().decode("utf-8")
    assert 'data-app-type="tool"' in page and 'class="nt-shell-page"' in page
    assert page.index("/static/nt/nt.css") < page.index("<style>")  # the page's own rules come after the kit's
    assert "data-nt-appearance" in page and "data-nt-about" in page and 'data-nt-menu="#downloadMenu"' in page
    assert page.count('role="tab"') == 7 and 'id="aboutBtn"' not in page
    assert '<meta name="nt-app-help" content="#helpDlg">' in page and '<template id="nt-about-more">' in page


def test_ui_manifest_gives_the_version_and_its_date(server):
    import re
    from sbom_tools import __version__
    with urllib.request.urlopen(server + "/api/manifest") as r:
        d = json.loads(r.read())
    assert d["version"] == __version__ and re.fullmatch(r"\d{4}-\d{2}-\d{2}", d["version_date"])


def test_ui_get_ignores_query_string(server):
    assert b"Components &amp; SBOM" in urllib.request.urlopen(server + "/?x=1").read()
    assert urllib.request.urlopen(server + "/static/yaml-editor.js?v=1.1.0").status == 200


def test_ui_history_off_by_default(server, example_copy):
    ui.HISTORY = None
    st, d = call(server + "/api/history", {})
    assert st == 200 and d == {"enabled": False, "entries": []}
    st, d = call(server + "/api/manifest")
    assert d["history"] is False


def test_ui_history_keeps_saves_and_compare(server, example_copy, monkeypatch):
    from sbom_tools.history import History
    monkeypatch.setattr(ui, "HISTORY", History(example_copy.parent / ".history"))
    st, m = call(server + "/api/manifest")
    assert m["history"] is True
    doc = m["doc"]
    doc["application_firmware"]["third_party"][1]["version"] = "3.6.1"
    st, saved = call(server + "/api/save", {"doc": doc, "hash": m["hash"], "by": "Tess"})
    assert st == 200
    st, h = call(server + "/api/history", {})
    first, second = h["entries"][1], h["entries"][0]            # newest first
    assert first["note"].startswith("as it was before") and second["by"] == "Tess"
    st, v = call(server + "/api/history", {"id": second["id"]})
    assert '+      version: "3.6.1"' in v["diff"]
    st, c = call(server + "/api/compare", {"old": {"kind": "history", "id": first["id"]}, "new": {"kind": "doc", "doc": saved["doc"]}})
    assert st == 200 and c["result"]["changed"][0]["new_version"] == "3.6.1"
    assert "| ExampleTLS | 3.6.0 | 3.6.1 | adopt |" in c["markdown"]
    st, err = call(server + "/api/history", {"id": "../x"})
    assert st == 400
    st, err = call(server + "/api/compare", {"old": {"kind": "text", "text": "{]"}, "new": {"kind": "doc", "doc": doc}})
    assert st == 400


def test_ui_checks_endpoints(server, monkeypatch):
    from sbom_tools import check_upstream, check_vulns
    monkeypatch.setattr(check_upstream, "check_component", lambda c: {"name": c["name"], "latest": "1"})
    monkeypatch.setattr(check_vulns, "_request", lambda *a, **k: (_ for _ in ()).throw(check_vulns.VulnError("offline")))
    st, m = call(server + "/api/manifest")
    st, u = call(server + "/api/upstream", {"doc": m["doc"], "components": ["ExampleTLS"]})
    assert st == 200 and u["results"] == [{"name": "ExampleTLS", "latest": "1"}]
    st, v = call(server + "/api/vulns", {"doc": m["doc"]})
    assert st == 200 and "Known vulnerabilities" in v["markdown"]
