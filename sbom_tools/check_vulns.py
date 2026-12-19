"""
check_vulns.py - known vulnerabilities in the shipped versions.

Looks each third-party component up in public vulnerability databases and
checks every finding against the review log:

  * OSV.dev, for components whose purl names a package ecosystem OSV
    covers (pkg:pypi, npm, maven, golang, cargo, nuget, gem, composer,
    hex, pub, github ...), at the shipped version;
  * the NIST NVD, for components with a `cpe` (CPE 2.3 with the version).

Generic purls (pkg:generic/...) and names are never sent anywhere. For
embedded C code that usually means adding a `cpe` to get any match.

A finding counts as handled when its id (or an alias, e.g. the CVE of a
GHSA) appears in an assessed release's `security` list, or in the
component's triage list:

    review:
      vulnerabilities:
        - id: "CVE-2025-12345"
          state: not_affected          # not_affected | affected | fixed | under_investigation
          note: "Only the DTLS server is affected; we are a client."

    python -m sbom_tools.check_vulns                     # table
    python -m sbom_tools.check_vulns -o vulns.md         # Markdown report
    python -m sbom_tools.check_vulns --strict            # exit 1 if any are unhandled

Needs internet access. NVD_API_KEY (optional) raises the NVD's rate limit;
without one, CPE lookups are spaced six seconds apart.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from sbom_tools import __version__
from sbom_tools.check_upstream import third_party_components

TIMEOUT = 20
USER_AGENT = f"sbom-review-kit/{__version__} (vulnerability check)"
OSV_ECOSYSTEMS = {"pypi", "npm", "maven", "golang", "cargo", "nuget", "gem", "composer",
                  "hex", "pub", "github", "swift", "cocoapods", "conan", "hackage", "cran"}
TRIAGE_STATES = ("not_affected", "affected", "fixed", "under_investigation")


class VulnError(Exception):
    pass


def _request(url: str, body: dict | None = None, headers: dict | None = None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, headers={
        "User-Agent": USER_AGENT, "Accept": "application/json",
        **({"Content-Type": "application/json"} if data else {}), **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
            return json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        if exc.code in (403, 429):
            raise VulnError("rate limited - try later (or set NVD_API_KEY)") from exc
        raise VulnError(f"HTTP {exc.code} from {urllib.parse.urlsplit(url).netloc}") from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise VulnError(f"no connection ({getattr(exc, 'reason', exc)})") from exc
    except ValueError as exc:
        raise VulnError("unexpected reply (not JSON)") from exc


# ---------------------------------------------------------------------------
# OSV
# ---------------------------------------------------------------------------

def osv_purl(c: dict) -> str:
    """The component's purl with the shipped version, if OSV covers it."""
    purl = str(c.get("purl") or "").strip()
    m = re.match(r"pkg:([a-z]+)/([^@?#]+)(?:@([^?#]+))?", purl)
    if not m or m.group(1) not in OSV_ECOSYSTEMS:
        return ""
    version = str(c.get("version") or "").strip() or (m.group(3) or "")
    if not version or version.lower() == "unknown":
        return ""
    return f"pkg:{m.group(1)}/{m.group(2)}@{version}"


def _osv_summary(v: dict, purl: str) -> dict:
    sev = (v.get("database_specific") or {}).get("severity") or ""
    if not sev:
        for s in v.get("severity") or []:
            sev = s.get("score", "")
            break
    fixed = []
    name = purl.split("/", 1)[1].split("@")[0].lower() if "/" in purl else ""
    for a in v.get("affected") or []:
        pkg = (a.get("package") or {}).get("name", "").lower()
        if name and pkg and pkg.split("/")[-1] != name.split("/")[-1]:
            continue
        for r in a.get("ranges") or []:
            fixed += [e["fixed"] for e in r.get("events") or [] if e.get("fixed")]
    return {
        "id": v.get("id", ""), "aliases": v.get("aliases") or [],
        "summary": " ".join((v.get("summary") or (v.get("details") or "").split("\n")[0]).split())[:300],
        "severity": sev, "fixed_in": sorted(set(fixed)),
        "url": f"https://osv.dev/vulnerability/{v.get('id', '')}", "source": "OSV",
    }


def osv_lookup(purls: list[str]) -> dict[str, list[dict]]:
    """purl -> findings, in one batch query plus a detail fetch per id."""
    if not purls:
        return {}
    batch = _request("https://api.osv.dev/v1/querybatch",
                     {"queries": [{"package": {"purl": p}} for p in purls]})
    ids = {p: [v["id"] for v in (res.get("vulns") or [])]
           for p, res in zip(purls, batch.get("results") or [])}
    unique = sorted({i for v in ids.values() for i in v})
    with ThreadPoolExecutor(max_workers=8) as pool:
        details = dict(zip(unique, pool.map(
            lambda i: _request(f"https://api.osv.dev/v1/vulns/{urllib.parse.quote(i)}"), unique)))
    return {p: [_osv_summary(details[i], p) for i in v] for p, v in ids.items()}


# ---------------------------------------------------------------------------
# NVD
# ---------------------------------------------------------------------------

def nvd_lookup(cpe: str) -> list[dict]:
    key = os.environ.get("NVD_API_KEY")
    url = ("https://services.nvd.nist.gov/rest/json/cves/2.0?isVulnerable&resultsPerPage=200&cpeName="
           + urllib.parse.quote(cpe, safe=":*"))
    data = _request(url, headers={"apiKey": key} if key else None)
    out = []
    for item in data.get("vulnerabilities") or []:
        cve = item.get("cve") or {}
        desc = next((d["value"] for d in cve.get("descriptions") or [] if d.get("lang") == "en"), "")
        sev = ""
        for metric in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            for m in (cve.get("metrics") or {}).get(metric) or []:
                d = m.get("cvssData") or {}
                sev = f"{d.get('baseSeverity') or m.get('baseSeverity') or ''} {d.get('baseScore', '')}".strip()
                break
            if sev:
                break
        out.append({"id": cve.get("id", ""), "aliases": [], "summary": " ".join(desc.split())[:300], "severity": sev,
                    "fixed_in": [], "url": f"https://nvd.nist.gov/vuln/detail/{cve.get('id', '')}", "source": "NVD"})
    return out


# ---------------------------------------------------------------------------
# matching against the review log
# ---------------------------------------------------------------------------

def _handled(c: dict) -> dict[str, str]:
    """Vulnerability id (upper case) -> how the review log covers it."""
    review = c.get("review") or {}
    out = {}
    for r in review.get("upstream_releases") or []:
        if not r:
            continue
        sec = r.get("security") or []
        sec = [sec] if isinstance(sec, str) else sec
        for i in sec:
            for part in re.split(r"[,\s]+", str(i)):
                if part:
                    out[part.upper()] = (f"fixed in {r.get('version', '?')}, assessed: "
                                         f"{r.get('decision') or 'undecided'}")
    for t in review.get("vulnerabilities") or []:
        if t and t.get("id"):
            note = f" - {' '.join(str(t.get('note')).split())}" if t.get("note") else ""
            out[str(t["id"]).upper()] = f"triaged: {t.get('state') or 'no state'}{note}"
    return out


def check_manifest(manifest: dict, names: "list[str] | None" = None, nvd: bool = True) -> list[dict]:
    comps = [c for c in third_party_components(manifest) if not names or c["name"] in names]
    results = []
    purls = {}
    for c in comps:
        r = {"name": c["name"], "version": str(c.get("version") or ""), "looked_up": [], "findings": [],
             "error": "", "note": ""}
        p = osv_purl(c)
        if p:
            purls[c["name"]] = p
            r["looked_up"].append(f"OSV {p}")
        if c.get("cpe") and nvd:
            r["looked_up"].append(f"NVD {c['cpe']}")
        if not r["looked_up"]:
            r["note"] = ("not looked up: CPE lookups skipped (--no-nvd)" if c.get("cpe")
                         else "not looked up: no pkg:pypi/npm/... purl and no cpe")
        results.append(r)
    by_name = {r["name"]: r for r in results}
    try:
        found = osv_lookup(sorted(set(purls.values())))
        for name, p in purls.items():
            by_name[name]["findings"] += found.get(p, [])
    except VulnError as exc:
        for name in purls:
            by_name[name]["error"] = f"OSV: {exc}"
    if nvd:
        key = os.environ.get("NVD_API_KEY")
        first = True
        for c in comps:
            if not c.get("cpe"):
                continue
            if not first and not key:
                time.sleep(6)            # NVD allows 5 requests / 30 s without a key
            first = False
            try:
                by_name[c["name"]]["findings"] += nvd_lookup(str(c["cpe"]))
            except VulnError as exc:
                by_name[c["name"]]["error"] = (by_name[c["name"]]["error"] + "; " if by_name[c["name"]]["error"] else "") + f"NVD: {exc}"
    for c in comps:
        r = by_name[c["name"]]
        handled = _handled(c)
        seen = {}
        for f in r["findings"]:                       # one row per vulnerability, OSV + NVD merged
            key = next((a for a in [f["id"], *f["aliases"]] if a.upper().startswith("CVE-")), f["id"]).upper()
            if key in seen:
                seen[key]["aliases"] = sorted(set(seen[key]["aliases"]) | {f["id"], *f["aliases"]} - {seen[key]["id"]})
                continue
            seen[key] = f
        r["findings"] = list(seen.values())
        for f in r["findings"]:
            match = next((handled[i.upper()] for i in [f["id"], *f["aliases"]] if i.upper() in handled), "")
            f["handled"] = match
        r["unhandled"] = sum(1 for f in r["findings"] if not f["handled"])
    return results


# ---------------------------------------------------------------------------
# output
# ---------------------------------------------------------------------------

def _cell(v) -> str:
    return " ".join(str(v or "").split()).replace("|", "\\|") or "-"


def vulns_markdown(results: list[dict], today: "dt.date | None" = None) -> str:
    today = today or dt.date.today()
    total = sum(len(r["findings"]) for r in results)
    open_ = sum(r.get("unhandled", 0) for r in results)
    lines = ["# Known vulnerabilities", "",
             f"Checked {dt.datetime.now().strftime('%Y-%m-%d %H:%M')} against OSV.dev and the NVD: "
             f"{total} finding(s), {open_} not yet covered by the review log.", ""]
    if open_:
        lines += [f"> **Warning:** {open_} vulnerability finding(s) need assessing.", ""]
    lines += ["| Component | Version | Findings | Not handled | Looked up |", "|---|---|---|---|---|"]
    for r in results:
        looked = "; ".join(r["looked_up"]) or r["note"]
        if r["error"]:
            looked += f" (error: {r['error']})"
        lines.append(f"| {_cell(r['name'])} | {_cell(r['version'])} | {len(r['findings'])} | "
                     f"{r.get('unhandled', 0)} | {_cell(looked)} |")
    for r in results:
        if not r["findings"]:
            continue
        lines += ["", f"## {r['name']} {r['version']}", "",
                  "| Id | Severity | Fixed in | Summary | Review log |", "|---|---|---|---|---|"]
        for f in r["findings"]:
            ident = f"[{f['id']}]({f['url']})" + (f" ({', '.join(f['aliases'][:3])})" if f["aliases"] else "")
            lines.append(f"| {ident} | {_cell(f['severity'])} | {_cell(', '.join(f['fixed_in']))} | "
                         f"{_cell(f['summary'])} | {_cell(f['handled'] or '**not assessed**')} |")
    return "\n".join(lines) + "\n"


def table(results: list[dict]) -> str:
    out = []
    for r in results:
        head = f"{r['name']} {r['version']}: "
        if r["error"]:
            out.append(head + f"error - {r['error']}")
        elif not r["looked_up"]:
            out.append(head + r["note"])
        else:
            out.append(head + f"{len(r['findings'])} finding(s), {r['unhandled']} not handled")
        for f in r["findings"]:
            out.append(f"    {f['id']:<22} {f['severity'][:12]:<12} {'ok' if f['handled'] else 'NOT ASSESSED':<13} {f['summary'][:70]}")
    return "\n".join(out)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Known vulnerabilities in the shipped versions, checked against the review log.")
    ap.add_argument("--manifest", default="components.yaml")
    ap.add_argument("--component", action="append", help="only this component (repeatable)")
    ap.add_argument("--no-nvd", action="store_true", help="skip CPE lookups in the NVD")
    ap.add_argument("-o", "--output", help="write a Markdown report")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--strict", action="store_true", help="exit 1 if any finding is not covered by the review log")
    args = ap.parse_args(argv)
    import yaml
    manifest = yaml.safe_load(Path(args.manifest).read_text(encoding="utf-8"))
    results = check_manifest(manifest, args.component, nvd=not args.no_nvd)
    print(json.dumps(results, indent=2) if args.json else table(results))
    if args.output:
        Path(args.output).write_text(vulns_markdown(results), encoding="utf-8")
        print(f"Written: {args.output}", file=sys.stderr)
    return 1 if args.strict and any(r.get("unhandled") for r in results) else 0


if __name__ == "__main__":
    sys.exit(main())
