"""
compare.py - what changed between two releases.

Compares two SBOMs (or CBOMs): components added, removed and changed
(version, licence, supplier, identifiers), and for every version change
the review decision recorded for the new version, so a release review can
see what moved and why. Either side can be a CycloneDX JSON file, a
components.yaml (the SBOM is generated from it), or a components.yaml
from git (git:<ref>[:<path>], e.g. git:v2.3.0).

    python -m sbom_tools.compare sbom-2.3.0.cdx.json sbom-2.4.0.cdx.json
    python -m sbom_tools.compare git:v2.3.0 components.yaml -o changes.md
    python -m sbom_tools.compare old.yaml new.yaml --cbom

Exit status: 0, or 1 with --fail-on-change if anything changed.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

import yaml

# fields compared on every component, with the label used in reports
FIELDS = [
    ("version", "Version"),
    ("purl", "purl"),
    ("cpe", "CPE"),
    ("licence", "Licence"),
    ("supplier", "Supplier"),
    ("type", "Type"),
    ("group", "Group"),
]
CRYPTO_FIELDS = [
    ("provided_by", "Provided by"),
    ("used_by", "Used by"),
]


class CompareError(Exception):
    pass


# ---------------------------------------------------------------------------
# loading
# ---------------------------------------------------------------------------

def load_side(spec: str, cbom: bool = False) -> tuple[dict, str]:
    """A BOM from a file name or git:<ref>[:<path>]. Returns (bom, label)."""
    if spec.startswith("git:"):
        ref, _, path = spec[4:].partition(":")
        path = path or "components.yaml"
        try:
            text = subprocess.run(["git", "show", f"{ref}:{path}"], capture_output=True,
                                  text=True, check=True, encoding="utf-8").stdout
        except FileNotFoundError as exc:
            raise CompareError("git is not installed") from exc
        except subprocess.CalledProcessError as exc:
            raise CompareError(f"git show {ref}:{path} failed: {exc.stderr.strip()}") from exc
        return bom_from_text(text, cbom, label=f"{path} at {ref}"), f"{path} at {ref}"
    p = Path(spec)
    if not p.is_file():
        raise CompareError(f"file not found: {spec}")
    return bom_from_text(p.read_text(encoding="utf-8"), cbom, label=p.name), p.name


def bom_from_text(text: str, cbom: bool = False, label: str = "") -> dict:
    """JSON text is taken as a CycloneDX document; anything else as a
    components.yaml, from which the SBOM (or CBOM) is generated."""
    stripped = text.lstrip()
    if stripped.startswith("{"):
        try:
            doc = json.loads(text)
        except json.JSONDecodeError as exc:
            raise CompareError(f"{label or 'file'}: not valid JSON: {exc}") from exc
        if doc.get("bomFormat") != "CycloneDX":
            raise CompareError(f"{label or 'file'}: not a CycloneDX document")
        return doc
    try:
        manifest = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise CompareError(f"{label or 'file'}: not valid YAML: {exc}") from exc
    if not isinstance(manifest, dict):
        raise CompareError(f"{label or 'file'}: not a components.yaml")
    return bom_from_manifest(manifest, cbom)


def bom_from_manifest(manifest: dict, cbom: bool = False) -> dict:
    from sbom_tools import generate_sbom as gs
    version = str((manifest.get("product") or {}).get("version") or "").strip() or "unversioned"
    if cbom:
        bom, *_ = gs.build_cbom(manifest, version, gs.flatten_components(manifest))
        return bom or {"bomFormat": "CycloneDX", "components": [], "metadata": {}}
    return gs.build_cyclonedx(manifest, version, None)


# ---------------------------------------------------------------------------
# comparing
# ---------------------------------------------------------------------------

def _prop(c: dict, suffix: str) -> str:
    for p in c.get("properties") or []:
        name = p.get("name", "")
        if name == suffix or name.endswith(":" + suffix):
            return str(p.get("value", ""))
    return ""


def _licence(c: dict) -> str:
    out = []
    for item in c.get("licenses") or []:
        lic = item.get("license") or {}
        out.append(lic.get("id") or lic.get("name") or item.get("expression") or "")
    return ", ".join(x for x in out if x)


def _crypto_flat(value, prefix="", out=None) -> dict:
    """cryptoProperties as dotted keys, so a change names the field:
    {'algorithmProperties.parameterSetIdentifier': '128', ...}."""
    out = {} if out is None else out
    if isinstance(value, dict):
        for k, v in value.items():
            _crypto_flat(v, f"{prefix}{k}.", out)
    elif isinstance(value, list):
        out[prefix[:-1]] = ", ".join(str(x) for x in value)
    elif value is not None and prefix:
        out[prefix[:-1]] = str(value)
    return out


def _flatten(components, out):
    for c in components or []:
        out.append(c)
        _flatten(c.get("components"), out)
    return out


def _summary(bom: dict) -> dict:
    """name -> comparable fields, for every component that isn't an
    assembly (assemblies come from `structure` and aren't shipped code)."""
    comps = _flatten(bom.get("components"), [])
    by_ref = {c.get("bom-ref"): c.get("name", "") for c in comps}
    provided, used = {}, {}
    for d in bom.get("dependencies") or []:
        for r in d.get("provides") or []:
            provided.setdefault(r, []).append(by_ref.get(d["ref"], d["ref"]))
        for r in d.get("dependsOn") or []:
            used.setdefault(r, []).append(by_ref.get(d["ref"], d["ref"]))
    out = {}
    for c in comps:
        ref = str(c.get("bom-ref", ""))
        if ref.startswith("assembly-"):
            continue
        name = str(c.get("name", "")).strip()
        key = name if name not in out else f"{name} [{_prop(c, 'group') or ref}]"
        is_crypto = c.get("type") == "cryptographic-asset"
        out[key] = {
            "name": name,
            "version": str(c.get("version", "") or ""),
            "purl": c.get("purl", "") or "",
            "cpe": c.get("cpe", "") or "",
            "licence": _licence(c),
            "supplier": (c.get("supplier") or {}).get("name", "") or "",
            "type": c.get("type", "") or "",
            "group": _prop(c, "cdx:group") or _prop(c, "group"),
            "crypto": _crypto_flat(c.get("cryptoProperties")) if is_crypto else {},
            "provided_by": ", ".join(sorted(provided.get(ref, []))) if is_crypto else "",
            "used_by": ", ".join(sorted(used.get(ref, []))) if is_crypto else "",
            "decision": _prop(c, "review:decision"),
            "rationale": _prop(c, "review:rationale"),
            "ticket": _prop(c, "review:ticket"),
            "assessed": _prop(c, "review:assessedReleases"),
            "crypto_asset": is_crypto,
            "first_party": "first-party" in (_prop(c, "cdx:group") or "").lower(),
        }
    return out


def compare_boms(old: dict, new: dict, old_label: str = "before", new_label: str = "after") -> dict:
    """The differences between two CycloneDX documents."""
    a, b = _summary(old), _summary(new)
    fields = FIELDS + CRYPTO_FIELDS
    changed = []
    for key in sorted(set(a) & set(b), key=str.lower):
        diffs = [{"field": label, "old": a[key][f], "new": b[key][f]}
                 for f, label in fields if a[key][f] != b[key][f]]
        ca, cb = a[key]["crypto"], b[key]["crypto"]
        diffs += [{"field": k, "old": ca.get(k, ""), "new": cb.get(k, "")}
                  for k in sorted(set(ca) | set(cb)) if ca.get(k) != cb.get(k)]
        if diffs:
            n = b[key]
            changed.append({
                "name": n["name"], "group": n["group"], "diffs": diffs,
                "version_changed": a[key]["version"] != n["version"],
                "old_version": a[key]["version"], "new_version": n["version"],
                "decision": n["decision"], "rationale": n["rationale"], "ticket": n["ticket"],
                "assessed": n["assessed"], "crypto_asset": n["crypto_asset"],
                "first_party": n["first_party"],
            })
    product = lambda bom: (bom.get("metadata") or {}).get("component") or {}
    return {
        "old": {"label": old_label, "product": product(old).get("name", ""), "version": product(old).get("version", "")},
        "new": {"label": new_label, "product": product(new).get("name", ""), "version": product(new).get("version", "")},
        "added": [b[k] for k in sorted(set(b) - set(a), key=str.lower)],
        "removed": [a[k] for k in sorted(set(a) - set(b), key=str.lower)],
        "changed": changed,
        "unchanged": len(set(a) & set(b)) - len(changed),
    }


def has_changes(result: dict) -> bool:
    return bool(result["added"] or result["removed"] or result["changed"])


# ---------------------------------------------------------------------------
# report
# ---------------------------------------------------------------------------

def _cell(value) -> str:
    text = " ".join(str(value or "").split()).replace("|", "\\|")
    return text or "-"


def compare_markdown(r: dict) -> str:
    o, n = r["old"], r["new"]
    title = lambda s: f"{s['product']} {s['version']}".strip() or s["label"]
    lines = [
        "# Changes between releases",
        "",
        f"From **{title(o)}** ({o['label']}) to **{title(n)}** ({n['label']}): "
        f"{len(r['added'])} added, {len(r['removed'])} removed, {len(r['changed'])} changed, "
        f"{r['unchanged']} unchanged.",
        "",
    ]
    ups = [c for c in r["changed"] if c["version_changed"]]
    if ups:
        lines += ["## Version changes", "",
                  "| Component | From | To | Decision | Ticket | Reason |", "|---|---|---|---|---|---|"]
        for c in ups:
            decision = c["decision"] or ("first party" if c["first_party"] else "not recorded")
            lines.append(f"| {_cell(c['name'])} | {_cell(c['old_version'])} | {_cell(c['new_version'])} | "
                         f"{_cell(decision)} | {_cell(c['ticket'])} | {_cell(c['rationale'])} |")
        missing = [c["name"] for c in ups if not c["decision"] and not c["crypto_asset"] and not c["first_party"]]
        if missing:
            lines += ["", f"> **No review decision recorded for the new version of:** {', '.join(missing)}."]
        lines.append("")
    if r["added"]:
        lines += ["## Added", "", "| Component | Version | Group | Licence |", "|---|---|---|---|"]
        lines += [f"| {_cell(c['name'])} | {_cell(c['version'])} | {_cell(c['group'] or c['type'])} | {_cell(c['licence'])} |"
                  for c in r["added"]]
        lines.append("")
    if r["removed"]:
        lines += ["## Removed", "", "| Component | Version | Group |", "|---|---|---|"]
        lines += [f"| {_cell(c['name'])} | {_cell(c['version'])} | {_cell(c['group'] or c['type'])} |"
                  for c in r["removed"]]
        lines.append("")
    other = [c for c in r["changed"] if any(d["field"] != "Version" for d in c["diffs"])]
    if other:
        lines += ["## Other changes", "", "| Component | What | Before | After |", "|---|---|---|---|"]
        for c in other:
            for d in c["diffs"]:
                if d["field"] != "Version":
                    lines.append(f"| {_cell(c['name'])} | {d['field']} | {_cell(d['old'])} | {_cell(d['new'])} |")
        lines.append("")
    if not has_changes(r):
        lines += ["No component changed.", ""]
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# command line
# ---------------------------------------------------------------------------

def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="What changed between two releases (SBOM or CBOM).")
    ap.add_argument("old", help="earlier release: .cdx.json, components.yaml, or git:<ref>[:<path>]")
    ap.add_argument("new", help="later release, same forms")
    ap.add_argument("--cbom", action="store_true", help="compare the CBOMs (crypto assets) when generating from components.yaml")
    ap.add_argument("-o", "--output", help="write the Markdown report here (default: stdout)")
    ap.add_argument("--json", action="store_true", help="print the differences as JSON instead")
    ap.add_argument("--fail-on-change", action="store_true", help="exit 1 if anything changed")
    args = ap.parse_args(argv)
    try:
        old, ol = load_side(args.old, args.cbom)
        new, nl = load_side(args.new, args.cbom)
    except CompareError as exc:
        print(f"[error] {exc}", file=sys.stderr)
        return 2
    result = compare_boms(old, new, ol, nl)
    text = json.dumps(result, indent=2) if args.json else compare_markdown(result)
    if args.output:
        Path(args.output).write_text(text, encoding="utf-8")
        print(f"Written: {args.output}", file=sys.stderr)
    else:
        sys.stdout.write(text + ("\n" if not text.endswith("\n") else ""))
    return 1 if args.fail_on_change and has_changes(result) else 0


if __name__ == "__main__":
    sys.exit(main())
