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
    assert len(gen["cbom"]["components"]) == 14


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


def test_ui_report_bad_setting_is_400(server):
    _, d = call(server + "/api/manifest")
    d["doc"]["metadata"]["report"]["logo"] = "missing.png"
    status, err = call(server + "/api/report", {"doc": d["doc"], "format": "html"})
    assert status == 400 and "logo not found" in err["error"]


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
