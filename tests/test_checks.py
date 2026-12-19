"""Release comparison, upstream and vulnerability checks, saved versions,
and VEX output. Network calls are replaced with canned replies: nothing
here goes online."""

import json
import subprocess

import pytest
import yaml

from sbom_tools import check_upstream as cu
from sbom_tools import check_vulns as cv
from sbom_tools import compare as cmp
from sbom_tools import generate_sbom as gs
from sbom_tools.history import History
from sbom_tools.ui import validate


def third_party(manifest, name):
    return next(c for c in manifest["application_firmware"]["third_party"] if c["name"] == name)


# ---------------------------------------------------------------------------
# compare
# ---------------------------------------------------------------------------

def test_compare_versions_added_removed_and_decisions(manifest):
    new = yaml.safe_load(yaml.safe_dump(manifest))
    tls = third_party(new, "ExampleTLS")
    tls["version"] = "3.6.1"                  # the example records adopt for 3.6.1
    tp = new["application_firmware"]["third_party"]
    tp[:] = [c for c in tp if c["name"] != "Example C Compiler"]
    tp.append({"name": "NewLib", "version": "4.4.0", "type": "library"})
    third_party(new, "ExampleRTOS")["version"] = "9.9.9"
    third_party(new, "ExampleRTOS")["spdx_expression"] = "Apache-2.0"
    r = cmp.compare_boms(cmp.bom_from_manifest(manifest), cmp.bom_from_manifest(new))
    assert [c["name"] for c in r["added"]] == ["NewLib"]
    assert [c["name"] for c in r["removed"]] == ["Example C Compiler"]
    by = {c["name"]: c for c in r["changed"]}
    assert by["ExampleTLS"]["decision"] == "adopt" and by["ExampleTLS"]["new_version"] == "3.6.1"
    assert by["ExampleRTOS"]["decision"] == ""
    assert any(d["field"] == "Licence" for d in by["ExampleRTOS"]["diffs"])
    md = cmp.compare_markdown(r)
    assert "| ExampleTLS | 3.6.0 | 3.6.1 | adopt |" in md
    assert "No review decision recorded for the new version of:** ExampleRTOS" in md
    assert cmp.has_changes(r)


def test_compare_cbom_names_the_changed_field(manifest):
    new = yaml.safe_load(yaml.safe_dump(manifest))
    new["cryptographic_assets"]["algorithms"][2]["key_size_bits"] = 256
    r = cmp.compare_boms(cmp.bom_from_manifest(manifest, cbom=True), cmp.bom_from_manifest(new, cbom=True))
    (c,) = r["changed"]
    assert [d["field"] for d in c["diffs"]] == ["algorithmProperties.parameterSetIdentifier"]


def test_compare_same_is_no_change_and_reads_json_and_git(manifest, tmp_path, example_copy):
    bom = cmp.bom_from_manifest(manifest)
    (tmp_path / "a.cdx.json").write_text(json.dumps(bom), encoding="utf-8")
    a, _ = cmp.load_side(str(tmp_path / "a.cdx.json"))
    b, _ = cmp.load_side(str(example_copy))
    assert not cmp.has_changes(cmp.compare_boms(a, b))
    with pytest.raises(cmp.CompareError, match="not a CycloneDX"):
        cmp.bom_from_text('{"x": 1}')
    with pytest.raises(cmp.CompareError, match="file not found"):
        cmp.load_side(str(tmp_path / "missing.yaml"))
    # git:<ref>
    subprocess.run(["git", "init", "-q", str(tmp_path / "g")], check=True)
    g = tmp_path / "g"
    (g / "components.yaml").write_text(example_copy.read_text(encoding="utf-8"), encoding="utf-8")
    env = ["-c", "user.name=t", "-c", "user.email=t@example.com"]
    subprocess.run(["git", *env, "-C", str(g), "add", "."], check=True)
    subprocess.run(["git", *env, "-C", str(g), "commit", "-qm", "x"], check=True)
    import os
    cwd = os.getcwd()
    os.chdir(g)
    try:
        bom_git, label = cmp.load_side("git:HEAD")
    finally:
        os.chdir(cwd)
    assert label == "components.yaml at HEAD"
    assert not cmp.has_changes(cmp.compare_boms(bom_git, b))


def test_compare_cli_fail_on_change(example_copy, tmp_path, capsys):
    other = tmp_path / "other.yaml"
    other.write_text(example_copy.read_text(encoding="utf-8").replace('version: "3.6.0"', 'version: "3.6.1"', 1), encoding="utf-8")
    assert cmp.main([str(example_copy), str(example_copy), "--fail-on-change"]) == 0
    assert cmp.main([str(example_copy), str(other), "--fail-on-change"]) == 1
    assert "3.6.1" in capsys.readouterr().out


# ---------------------------------------------------------------------------
# upstream
# ---------------------------------------------------------------------------

def test_version_ordering():
    k = cu.version_key
    assert k("1.10.0") > k("1.9.9") and k("3.6.10") > k("3.6.2")
    assert k("1.2.0") > k("1.2.0rc1") and k("1.0.post1") > k("1.0")
    assert k("6.0.3") > k("6.0") and k("v2.1") > k("2.0.9")
    assert cu.version_from_tag("mbedtls-3.6.2", "mbedtls-") == "3.6.2"
    assert cu.version_from_tag("release_4.4.6") == "4.4.6"
    assert cu.is_prerelease("2.0.0-rc.1") and not cu.is_prerelease("2.0.0")


def fake_github(monkeypatch, tags):
    def get(url, headers=None):
        if url.endswith("/releases?per_page=100"):
            return [{"tag_name": t, "published_at": "2026-01-02T00:00:00Z", "html_url": f"https://x/{t}",
                     "prerelease": "rc" in t, "draft": False} for t in tags]
        raise AssertionError(url)
    monkeypatch.setattr(cu, "_get_json", get)


def test_upstream_newer_and_not_assessed(monkeypatch):
    fake_github(monkeypatch, ["lib-1.0.0", "lib-1.1.0", "lib-1.2.0", "lib-2.0.0", "lib-2.1.0rc1"])
    c = {"name": "Lib", "version": "1.0.0", "upstream": {"github": "o/lib", "tag_prefix": "lib-"},
         "review": {"upstream_releases": [{"version": "1.1.0", "decision": "skip"}]}}
    r = cu.check_component(c)
    assert r["latest"] == "2.0.0"                         # rc left out
    assert [x["version"] for x in r["newer"]] == ["1.1.0", "1.2.0", "2.0.0"]
    assert r["not_assessed"] == ["1.2.0", "2.0.0"]
    c["upstream"]["track"] = "1"
    r = cu.check_component(c)
    assert r["latest"] == "1.2.0" and r["latest_overall"] == "2.0.0"


def test_upstream_sources_and_errors(monkeypatch):
    def boom(url, headers=None):
        raise cu.UpstreamError("no connection (offline)")
    monkeypatch.setattr(cu, "_get_json", boom)
    assert cu.source_of({"purl": "pkg:pypi/pyyaml@6.0"})[:2] == ("pypi", "pyyaml")
    assert cu.source_of({"purl": "pkg:generic/x@1"})[0] == ""
    assert "no upstream source" in cu.check_component({"name": "x", "version": "1"})["error"]
    assert cu.check_component({"name": "x", "version": "1", "upstream": "https://e.com/r"})["manual"] == "https://e.com/r"
    assert cu.check_component({"name": "x", "version": "1", "upstream": {"pypi": "x"}})["error"] == "no connection (offline)"


def test_upstream_write_sets_latest_available(monkeypatch, example_copy):
    monkeypatch.setattr(cu, "check_component", lambda c: {"name": c["name"], "latest": "9.0.0"} if c["name"] == "ExampleTLS" else {"name": c["name"], "latest": ""})
    m = yaml.safe_load(example_copy.read_text(encoding="utf-8"))
    n = cu.write_latest(example_copy, cu.check_manifest(m, ["ExampleTLS"]))
    text = example_copy.read_text(encoding="utf-8")
    assert n == 1 and "latest_available: 9.0.0" in text.replace('"', "")
    assert "# " in text                                    # comments kept


# ---------------------------------------------------------------------------
# vulnerabilities
# ---------------------------------------------------------------------------

def test_vulns_matched_against_review_log(monkeypatch):
    def req(url, body=None, headers=None):
        if url.endswith("/querybatch"):
            return {"results": [{"vulns": [{"id": "GHSA-aaaa"}, {"id": "GHSA-bbbb"}, {"id": "GHSA-cccc"}]}]}
        if "/vulns/" in url:
            vid = url.rsplit("/", 1)[1]
            alias = {"GHSA-aaaa": ["CVE-2026-1"], "GHSA-bbbb": ["CVE-2026-2"], "GHSA-cccc": []}[vid]
            return {"id": vid, "aliases": alias, "summary": "s " + vid,
                    "database_specific": {"severity": "HIGH"},
                    "affected": [{"package": {"name": "lib"}, "ranges": [{"events": [{"introduced": "0"}, {"fixed": "1.1"}]}]}]}
        if "nvd.nist.gov" in url:
            return {"vulnerabilities": [{"cve": {"id": "CVE-2026-1", "descriptions": [{"lang": "en", "value": "dup"}]}},
                                        {"cve": {"id": "CVE-2026-9", "descriptions": [{"lang": "en", "value": "nvd only"}],
                                                 "metrics": {"cvssMetricV31": [{"cvssData": {"baseSeverity": "LOW", "baseScore": 3.1}}]}}}]}
        raise AssertionError(url)
    monkeypatch.setattr(cv, "_request", req)
    monkeypatch.setattr(cv.time, "sleep", lambda s: None)
    m = {"libs": [{"name": "lib", "version": "1.0", "purl": "pkg:pypi/lib@1.0", "cpe": "cpe:2.3:a:x:lib:1.0:*:*:*:*:*:*:*",
                   "review": {"upstream_releases": [{"version": "1.1", "decision": "defer", "security": ["CVE-2026-1"]}],
                              "vulnerabilities": [{"id": "GHSA-cccc", "state": "not_affected", "note": "unused"}]}},
                  {"name": "plain", "version": "2", "purl": "pkg:generic/plain@2"}]}
    lib, plain = cv.check_manifest(m)
    ids = {f["id"]: f for f in lib["findings"]}
    assert set(ids) == {"GHSA-aaaa", "GHSA-bbbb", "GHSA-cccc", "CVE-2026-9"}   # NVD duplicate merged
    assert ids["GHSA-aaaa"]["handled"].startswith("fixed in 1.1")
    assert ids["GHSA-cccc"]["handled"] == "triaged: not_affected - unused"
    assert lib["unhandled"] == 2 and ids["GHSA-aaaa"]["fixed_in"] == ["1.1"]
    assert plain["note"].startswith("not looked up") and not plain["findings"]
    md = cv.vulns_markdown([lib, plain])
    assert "2 not yet covered by the review log" in md and "**not assessed**" in md


def test_vulns_offline_is_reported_per_component(monkeypatch):
    def boom(url, body=None, headers=None):
        raise cv.VulnError("no connection (offline)")
    monkeypatch.setattr(cv, "_request", boom)
    (r,) = cv.check_manifest({"libs": [{"name": "lib", "version": "1", "purl": "pkg:npm/lib@1"}]})
    assert r["error"] == "OSV: no connection (offline)"


def test_vex_in_sbom(manifest):
    tls = third_party(manifest, "ExampleTLS")
    tls["upstream"] = {"github": "o/tls"}
    tls["review"]["vulnerabilities"] = [
        {"id": "CVE-2026-1", "state": "not_affected", "justification": "code_not_reachable", "note": "client only"},
        {"id": "GHSA-x", "state": "under_investigation", "justification": "made up"}]
    bom = gs.build_cyclonedx(manifest, "2.4.0", None)
    assert validate(bom) == ""
    v = {x["id"]: x for x in bom["vulnerabilities"]}
    assert v["CVE-2026-1"]["analysis"] == {"state": "not_affected", "justification": "code_not_reachable", "detail": "client only"}
    assert v["GHSA-x"]["analysis"] == {"state": "in_triage"}          # bad justification left out
    assert v["CVE-2026-1"]["affects"] == [{"ref": "application-firmware-third-party-exampletls"}]
    comp = next(c for c in bom["components"] if c["name"] == "ExampleTLS") if any(c["name"] == "ExampleTLS" for c in bom["components"]) \
        else next(c for c in cmp._flatten(bom["components"], []) if c["name"] == "ExampleTLS")
    assert {"type": "vcs", "url": "https://github.com/o/tls"} in comp["externalReferences"]


# ---------------------------------------------------------------------------
# saved versions
# ---------------------------------------------------------------------------

def test_history_records_diffs_and_prunes(tmp_path):
    h = History(tmp_path / ".history", keep=3)
    a = h.record("a: 1\n", "h1", by="  Ann  ")
    assert h.record("a: 1\n", "h1") == a                 # same as last: not kept twice
    for i in range(2, 6):
        h.record(f"a: {i}\n", f"h{i}")
    e = h.entries()
    assert len(e) == 3 and e[-1]["hash"] == "h5" and (e[-1]["added"], e[-1]["removed"]) == (1, 1)
    v = h.version(e[-1]["id"])
    assert v["text"] == "a: 5\n" and "-a: 4" in v["diff"] and "+a: 5" in v["diff"]
    assert len(list((tmp_path / ".history").glob("*.yaml"))) == 3
    with pytest.raises(KeyError):
        h.text("../../etc/passwd")
    assert a["by"] == "Ann"
