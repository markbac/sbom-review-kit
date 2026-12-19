"""The web page in a real (headless) browser.

These catch what the server tests can't: script errors, layout overflow,
the YAML editor (and its fallback), and the main flows - edit and save,
online checks, saved versions and comparing. The online checks are given
canned replies, so nothing here goes on the internet.

Needs Playwright and its Chromium build; skipped otherwise:
    pip install -r requirements-browser.txt
    python -m playwright install chromium-headless-shell
"""

import json
import threading
from http.server import ThreadingHTTPServer

import pytest

from sbom_tools import ui
from sbom_tools.history import History

sync_api = pytest.importorskip("playwright.sync_api")


@pytest.fixture(scope="module")
def browser():
    with sync_api.sync_playwright() as p:
        try:
            b = p.chromium.launch()
        except Exception as exc:                       # browser not installed
            pytest.skip(f"Chromium for Playwright is not installed: {exc}")
        yield b
        b.close()


@pytest.fixture
def site(example_copy, monkeypatch):
    monkeypatch.setattr(ui, "MANIFEST", example_copy)
    monkeypatch.setattr(ui, "HISTORY", History(example_copy.parent / ".history"))
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), ui.Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}"
    httpd.shutdown()


@pytest.fixture
def page(browser, site):
    ctx = browser.new_context(viewport={"width": 1280, "height": 820})
    pg = ctx.new_page()
    pg.errors = []
    pg.on("pageerror", lambda e: pg.errors.append(str(e)))
    # a 400 is the server refusing bad input, which some tests do on purpose
    pg.on("console", lambda m: m.type == "error" and "status of 400" not in m.text and pg.errors.append(m.text))
    pg.dialogs = []
    pg.on("dialog", lambda d: (pg.dialogs.append(d.message), d.accept()))
    pg.goto(site + "/?from=test")                     # a query string must not 404
    pg.wait_for_selector("#tree .item, #tree div")
    yield pg
    ctx.close()


def tab(pg, name):
    pg.click(f'#tabs button[data-tab="{name}"]')
    pg.wait_for_selector(f"#view-{name}.on")


def no_overflow(pg):
    return pg.evaluate("document.documentElement.scrollWidth <= window.innerWidth + 1")


def test_every_tab_renders_without_errors(page):
    assert page.text_content("#ver").strip().startswith("v")
    for name in ["components", "review", "sbom", "cbom", "yaml", "checks", "history"]:
        tab(page, name)
        if name in ("sbom", "cbom"):
            page.click(f"#{name} button.primary")      # Generate
            page.wait_for_selector(f"#{name} table, #{name} .tree, #{name} .banner")
            page.locator(f"#{name} tr.click").nth(1).click()
        assert no_overflow(page), f"{name} tab is wider than the window"
    assert page.errors == []


def test_yaml_editor_edit_apply_and_save(page, example_copy):
    tab(page, "yaml")
    page.wait_for_selector("#yaml .cm-editor")
    assert page.locator("#yaml .cm-lineNumbers .cm-gutterElement").count() > 10
    # a syntax error is refused and the line marked
    page.evaluate("ySet(yGet().replace('product:', 'product: [oops'))")
    page.click("#yamlApply")
    page.wait_for_function("document.getElementById('yamlErr').textContent.includes('line')")
    page.wait_for_selector("#yaml .cm-editor .cm-lintRange-error, #yaml .cm-editor .cm-diagnostic-error, #yaml .cm-editor .cm-lint-marker-error")
    page.click("#yamlRevert")
    page.evaluate("ySet(yGet().replace('name: \"ExampleTLS\"', 'name: \"ExampleTLS\"  # checked in test'))")
    with page.expect_response("**/api/save"):
        page.keyboard.press("Control+s")
    page.wait_for_function("!S.dirty")
    assert "# checked in test" in example_copy.read_text(encoding="utf-8")
    assert page.errors == []


def test_yaml_editor_falls_back_without_bundle(browser, site):
    ctx = browser.new_context()
    pg = ctx.new_page()
    pg.route("**/static/yaml-editor.js*", lambda r: r.fulfill(status=404, body="{}"))
    pg.goto(site)
    pg.wait_for_selector("#tree div")
    pg.click('#tabs button[data-tab="yaml"]')
    pg.wait_for_function("document.getElementById('yamlKind').textContent.includes('Basic editor')")
    pg.wait_for_selector("#yamlText", state="visible")
    assert "ExampleTLS" in pg.input_value("#yamlText")
    ctx.close()


def test_guided_review_lookup_and_checks(page):
    upstream = {"results": [{"name": "ExampleTLS", "shipped": "3.6.0", "source": "github:o/tls", "latest": "3.6.4",
                             "latest_released": "2026-10-01", "latest_url": "https://example.com/3.6.4",
                             "newer": [{"version": v, "released": "2026-10-01", "url": "https://example.com/" + v, "prerelease": False}
                                       for v in ["3.6.1", "3.6.2", "3.6.4"]],
                             "not_assessed": ["3.6.2", "3.6.4"], "recorded_latest": "", "error": "", "manual": "",
                             "track": "", "latest_overall": ""}]}
    vulns = {"markdown": "# Known vulnerabilities\n", "results": [{"name": "ExampleTLS", "version": "3.6.0", "looked_up": ["NVD cpe"],
             "error": "", "note": "", "unhandled": 1,
             "findings": [{"id": "CVE-2026-0001", "aliases": [], "summary": "A bug", "severity": "HIGH 7.5", "fixed_in": [],
                           "url": "https://example.com/cve", "source": "NVD", "handled": ""}]}]}
    page.route("**/api/upstream", lambda r: r.fulfill(status=200, content_type="application/json", body=json.dumps(upstream)))
    page.route("**/api/vulns", lambda r: r.fulfill(status=200, content_type="application/json", body=json.dumps(vulns)))
    tab(page, "review")
    page.locator("#review tr", has_text="ExampleTLS").get_by_role("button", name="Review").click()
    page.get_by_role("button", name="Look up upstream releases and known vulnerabilities").click()
    page.get_by_role("button", name="Use 3.6.4 as latest available").click()
    page.get_by_role("button", name="+ Assess the 2 not yet assessed").click()   # 3.6.1 is in the example's log
    page.wait_for_selector("#review .lookup >> text=all assessed")
    rv = page.evaluate("findComponent('ExampleTLS').review")
    assert rv["latest_available"] == "3.6.4"
    assert rv["upstream_releases"][-1]["version"] == "3.6.4"
    assert rv["upstream_releases"][-1]["release_notes"] == "https://example.com/3.6.4"
    row = page.locator("#review .lookup table tr", has_text="CVE-2026-0001")
    row.locator("select").select_option("not_affected")
    row.locator("input").fill("feature not built")
    row.get_by_role("button", name="Record").click()
    assert page.evaluate("findComponent('ExampleTLS').review.vulnerabilities.at(-1)") == {
        "id": "CVE-2026-0001", "state": "not_affected", "note": "feature not built"}
    # the Checks tab shows the same results
    tab(page, "checks")
    assert "3.6.4" in page.locator("#checks tr", has_text="ExampleTLS").first.text_content()
    assert no_overflow(page) and page.errors == []


def test_saved_versions_compare_and_restore(page, example_copy):
    page.evaluate("findComponent('Example C Compiler').version = '13.1'; changed()")
    with page.expect_response("**/api/save"):
        page.click("#saveBtn")
    tab(page, "history")
    page.wait_for_selector("#history table")
    page.get_by_role("button", name="Compare", exact=True).click()
    page.wait_for_selector("#history h3 >> text=Version changes")
    assert "13.1" in page.text_content("#history")
    page.locator("#history table button", has_text="Changes").first.click()
    page.wait_for_selector("#history pre.diff .add")
    page.locator("#history table button", has_text="Restore").last.click()      # the copy from before the save
    page.wait_for_function("S.dirty")
    assert page.evaluate("findComponent('Example C Compiler').version") == "12.2"
    with page.expect_response("**/api/save"):
        page.click("#saveBtn")
    assert '"12.2"' in example_copy.read_text(encoding="utf-8")
    assert page.errors == []
