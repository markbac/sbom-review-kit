"""
check_upstream.py - look up the newest upstream release of each component.

For the "check upstream" step of a review. A component's source comes
from its `upstream` key, or failing that its purl:

    upstream:
      github: "Mbed-TLS/mbedtls"     # GitHub releases (tags if there are none)
      tag_prefix: "mbedtls-"         # optional: tag text before the version
      include_prereleases: false     # optional
      track: "3.6"                   # optional: only this release line (e.g. an LTS branch)
    # or  pypi: "PyYAML" / npm: "codemirror" / url: "https://..." (checked by hand)

    purl pkg:pypi/..., pkg:npm/..., pkg:github/owner/repo work without it.

Reports the newest release, every release newer than the shipped version,
and which of those have no assessment in the review log yet. Nothing is
decided for you: the result is what to assess.

    python -m sbom_tools.check_upstream                 # table
    python -m sbom_tools.check_upstream --write         # also set review.latest_available
    python -m sbom_tools.check_upstream --json

Needs internet access. GITHUB_TOKEN (optional) raises GitHub's limit of 60
requests an hour. Only the source names above are sent, to GitHub, PyPI
or the npm registry.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from sbom_tools import __version__
from sbom_tools.sections import iter_sections

TIMEOUT = 15
USER_AGENT = f"sbom-review-kit/{__version__} (upstream release check)"
PRE = re.compile(r"(?i)(?:^|[\d.\-_+])(?:a|alpha|b|beta|rc|pre|preview|dev|snapshot)\d*(?:$|[.\-_+])")
VERSION_IN_TAG = re.compile(r"\d+(?:\.\d+)+(?:[-+._]?[A-Za-z0-9]+)*|\d+")


class UpstreamError(Exception):
    pass


# ---------------------------------------------------------------------------
# versions
# ---------------------------------------------------------------------------

def version_key(v: str) -> tuple:
    """Sort key for version strings: numbers compare as numbers, and a
    pre-release (1.2.0rc1) sorts before its release (1.2.0)."""
    m = re.match(r"\s*[vV]?(\d+(?:\.\d+)*)(.*)$", str(v))
    if not m:
        return ((), (0, str(v).lower()))
    nums = [int(x) for x in m.group(1).split(".")]
    nums += [0] * (8 - len(nums))                 # 6.0 == 6.0.0 < 6.0.3
    rest = m.group(2).strip(".-_+ ")
    if not rest:
        return (tuple(nums), (1,))                # a release ...
    tokens = tuple((0, int(t), "") if t.isdigit() else (1, 0, t.lower())
                   for t in re.findall(r"\d+|[A-Za-z]+", rest))
    # ... sorts after its pre-releases (rc1), but post-releases (.post1) after it
    return (tuple(nums), (2,) + tokens) if rest.lower().startswith("post") else (tuple(nums), (0,) + tokens)


def is_prerelease(v: str) -> bool:
    return bool(PRE.search(str(v)))


def version_from_tag(tag: str, prefix: str = "") -> str:
    tag = str(tag).strip()
    if prefix and tag.startswith(prefix):
        tag = tag[len(prefix):]
    m = VERSION_IN_TAG.search(tag)
    return m.group(0) if m else ""


# ---------------------------------------------------------------------------
# sources
# ---------------------------------------------------------------------------

def _get_json(url: str, headers: dict | None = None):
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json", **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
            return json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            raise UpstreamError(f"not found ({url})") from exc
        if exc.code in (403, 429):
            raise UpstreamError("rate limited - try later, or set GITHUB_TOKEN for GitHub") from exc
        raise UpstreamError(f"HTTP {exc.code} from {urllib.parse.urlsplit(url).netloc}") from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise UpstreamError(f"no connection ({getattr(exc, 'reason', exc)})") from exc
    except ValueError as exc:
        raise UpstreamError("unexpected reply (not JSON)") from exc


def github_releases(repo: str, prefix: str = "") -> list[dict]:
    headers = {"Accept": "application/vnd.github+json"}
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    base = f"https://api.github.com/repos/{urllib.parse.quote(repo, safe='/')}"
    out = []
    for r in _get_json(f"{base}/releases?per_page=100", headers):
        if r.get("draft"):
            continue
        v = version_from_tag(r.get("tag_name", ""), prefix)
        if v:
            out.append({"version": v, "released": (r.get("published_at") or "")[:10],
                        "url": r.get("html_url", ""), "prerelease": bool(r.get("prerelease"))})
    if not out:                        # some projects only tag
        for t in _get_json(f"{base}/tags?per_page=100", headers):
            v = version_from_tag(t.get("name", ""), prefix)
            if v:
                out.append({"version": v, "released": "",
                            "url": f"https://github.com/{repo}/releases/tag/{t.get('name', '')}",
                            "prerelease": is_prerelease(v)})
    return out


def pypi_releases(name: str) -> list[dict]:
    data = _get_json(f"https://pypi.org/pypi/{urllib.parse.quote(name)}/json")
    out = []
    for v, files in (data.get("releases") or {}).items():
        files = [f for f in files if not f.get("yanked")]
        if not files:
            continue
        out.append({"version": v, "released": min(f.get("upload_time", "") for f in files)[:10],
                    "url": f"https://pypi.org/project/{name}/{v}/", "prerelease": is_prerelease(v)})
    return out


def npm_releases(name: str) -> list[dict]:
    data = _get_json(f"https://registry.npmjs.org/{urllib.parse.quote(name, safe='@')}")
    times = data.get("time") or {}
    return [{"version": v, "released": (times.get(v) or "")[:10],
             "url": f"https://www.npmjs.com/package/{name}/v/{v}", "prerelease": "-" in v}
            for v, meta in (data.get("versions") or {}).items() if not (meta or {}).get("deprecated")]


def source_of(c: dict) -> tuple[str, str, dict]:
    """(kind, name, options) for a component, or ('', '', {}) if none."""
    up = c.get("upstream") or {}
    if isinstance(up, str):
        up = {"url": up}
    for kind in ("github", "pypi", "npm", "url"):
        if up.get(kind):
            return kind, str(up[kind]).strip(), up
    purl = str(c.get("purl") or "")
    m = re.match(r"pkg:(pypi|npm|github)/([^@?#]+)", purl)
    if m:
        kind, name = m.group(1), urllib.parse.unquote(m.group(2))
        return kind, name, up
    return "", "", up


def check_component(c: dict) -> dict:
    """Everything known about one component's upstream releases."""
    name = str(c.get("name", ""))
    shipped = str(c.get("version") or "").strip()
    review = c.get("review") or {}
    assessed = {str(r.get("version", "")).strip() for r in (review.get("upstream_releases") or []) if r}
    kind, src, opts = source_of(c)
    out = {"name": name, "shipped": shipped, "source": f"{kind}:{src}" if kind else "",
           "latest": "", "latest_released": "", "latest_url": "", "newer": [], "not_assessed": [],
           "recorded_latest": str(review.get("latest_available") or "").strip(), "error": "", "manual": "",
           "track": "", "latest_overall": ""}
    if not kind:
        out["error"] = "no upstream source: add `upstream:` (github, pypi or npm) or a pkg:pypi/npm/github purl"
        return out
    if kind == "url":
        out["manual"] = src
        return out
    try:
        if kind == "github":
            rels = github_releases(src, str(opts.get("tag_prefix") or ""))
        elif kind == "pypi":
            rels = pypi_releases(src)
        else:
            rels = npm_releases(src)
    except UpstreamError as exc:
        out["error"] = str(exc)
        return out
    if not opts.get("include_prereleases"):
        rels = [r for r in rels if not r["prerelease"]]
    if not rels:
        out["error"] = "no releases found"
        return out
    rels.sort(key=lambda r: version_key(r["version"]))
    track = str(opts.get("track") or "").strip()
    if track:
        out["track"], out["latest_overall"] = track, rels[-1]["version"]
        rels = [r for r in rels if r["version"] == track or r["version"].startswith(track + ".")]
        if not rels:
            out["error"] = f"no releases on the {track} line (newest overall {out['latest_overall']})"
            return out
    latest = rels[-1]
    out.update(latest=latest["version"], latest_released=latest["released"], latest_url=latest["url"])
    if shipped and shipped.lower() != "unknown":
        sk = version_key(shipped)
        out["newer"] = [r for r in rels if version_key(r["version"]) > sk]
    out["not_assessed"] = [r["version"] for r in out["newer"] if r["version"] not in assessed]
    return out


def third_party_components(manifest: dict) -> list[dict]:
    return [c for section, items in iter_sections(manifest) if not section.first_party
            for c in items if isinstance(c, dict) and c.get("name")]


def check_manifest(manifest: dict, names: "list[str] | None" = None) -> list[dict]:
    comps = [c for c in third_party_components(manifest) if not names or c["name"] in names]
    with ThreadPoolExecutor(max_workers=6) as pool:
        return list(pool.map(check_component, comps))


# ---------------------------------------------------------------------------
# command line
# ---------------------------------------------------------------------------

def table(results: list[dict]) -> str:
    rows = [("Component", "Ships", "Latest upstream", "Newer releases", "Not assessed", "Note")]
    for r in results:
        note = r["error"] or (f"check by hand: {r['manual']}" if r["manual"] else "")
        if r["track"] and not r["error"]:
            note = f"{r['track']} line; newest overall {r['latest_overall']}"
        rows.append((r["name"], r["shipped"] or "-", r["latest"] or "-",
                     str(len(r["newer"])) if r["latest"] else "-",
                     ", ".join(r["not_assessed"]) or "-", note))
    widths = [min(max(len(str(x[i])) for x in rows), 40) for i in range(5)]
    lines = []
    for i, row in enumerate(rows):
        lines.append("  ".join(str(v)[:40].ljust(widths[j]) for j, v in enumerate(row[:5])) + ("  " + row[5] if row[5] else ""))
        if i == 0:
            lines.append("  ".join("-" * w for w in widths))
    return "\n".join(lines)


def write_latest(path: Path, results: list[dict]) -> int:
    """Set review.latest_available from the results, keeping comments."""
    from sbom_tools import yaml_roundtrip as rt
    doc, _ = rt.load(path)
    plain = rt.to_plain(doc)
    latest = {r["name"]: r["latest"] for r in results if r["latest"]}
    n = 0
    for section, items in iter_sections(plain):
        for c in items:
            if isinstance(c, dict) and c.get("name") in latest and not section.first_party:
                review = c.setdefault("review", {})
                if str(review.get("latest_available") or "") != latest[c["name"]]:
                    review["latest_available"] = latest[c["name"]]
                    n += 1
    if n:
        path.write_text(rt.dump(rt.merge_into(doc, plain)), encoding="utf-8")
    return n


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Look up the newest upstream release of each third-party component.")
    ap.add_argument("--manifest", default="components.yaml")
    ap.add_argument("--component", action="append", help="only this component (repeatable)")
    ap.add_argument("--write", action="store_true", help="set review.latest_available in the manifest")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    import yaml
    path = Path(args.manifest)
    manifest = yaml.safe_load(path.read_text(encoding="utf-8"))
    results = check_manifest(manifest, args.component)
    print(json.dumps(results, indent=2) if args.json else table(results))
    if args.write:
        n = write_latest(path, results)
        print(f"\nlatest_available updated for {n} component(s) in {path}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
