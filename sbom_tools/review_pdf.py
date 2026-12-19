"""
sbom_tools.review_pdf - the component review report as a branded HTML or PDF
document, from a template you can replace.

The report is an HTML page rendered from a Jinja2 template, then turned into
a PDF by xhtml2pdf (pure Python; install with pip install -r
requirements-pdf.txt). Branding and the template are set in components.yaml:

    metadata:
      report:
        title: "Component Review"          # default "Component Review"
        organisation: "Example Devices Ltd" # default metadata.supplier
        logo: "logo.png"                    # PNG or JPEG, relative to components.yaml
        template: "my-report.html"          # optional, relative to components.yaml;
                                            # default sbom_tools/templates/review_report.html
        accent_colour: "#1f4e79"
        classification: "Internal"          # shown in the footer
        footer: "free text"                 # extra footer text

Templates get the variables documented in docs/report-templates.md.
"""

import base64
import datetime as dt
import io
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

from sbom_tools.component_review import ComponentReview, load_component_reviews
from sbom_tools.sections import review_interval_months

TEMPLATE_DIR = Path(__file__).resolve().parent / "templates"
DEFAULT_TEMPLATE = TEMPLATE_DIR / "review_report.html"
STATUS_ORDER = ["Overdue", "Never reviewed", "Due soon", "Not scheduled", "Current"]


class ReportError(Exception):
    """A report setting points at something that can't be used."""


def report_settings(manifest: dict) -> dict:
    """metadata.report with defaults filled in."""
    meta = manifest.get("metadata") or {}
    product = manifest.get("product") or {}
    cfg = dict(meta.get("report") or {})
    cfg.setdefault("title", "Component Review")
    cfg.setdefault("organisation", meta.get("supplier") or product.get("supplier") or "")
    cfg.setdefault("accent_colour", "#1f4e79")
    cfg.setdefault("classification", "")
    cfg.setdefault("footer", "")
    return cfg


def _resolve(base_dir: Path, value, what: str) -> "Path | None":
    if not value:
        return None
    path = Path(str(value))
    if not path.is_absolute():
        path = base_dir / path
    if not path.is_file():
        raise ReportError(f"report {what} not found: {path}")
    return path.resolve()


def _data_uri(path: Path) -> str:
    """Embed the logo, so the HTML preview and the PDF both show it."""
    kinds = {".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".gif": "image/gif"}
    kind = kinds.get(path.suffix.lower())
    if not kind:
        raise ReportError(f"report logo must be PNG, JPEG or GIF: {path}")
    return f"data:{kind};base64," + base64.b64encode(path.read_bytes()).decode("ascii")


def _iso(value) -> str:
    return value.isoformat() if value else ""


def _review_dict(r: ComponentReview) -> dict:
    return {
        "name": r.name,
        "group": r.group,
        "ships": r.shipped_version,
        "latest_available": r.latest_available,
        "last_reviewed": _iso(r.last_reviewed),
        "next_review": _iso(r.next_review),
        "reviewed_by": r.reviewed_by,
        "status": r.status,
        "notes": r.notes,
        "issues": list(r.issues),
        "history": [
            {"held": _iso(e.held), "due": _iso(e.due), "days_late": e.days_late,
             "reviewed_by": e.reviewed_by, "outcome": e.outcome}
            for e in r.history
        ],
        "releases": [
            {"version": x.version, "released": _iso(x.released),
             "assessed": _iso(x.assessed), "assessed_by": x.assessed_by,
             "decision": x.decision, "planned": x.planned,
             "adopted_in": x.adopted_in, "rationale": x.rationale,
             "ticket": x.ticket, "changes": x.changes, "security": x.security,
             "release_notes": x.release_notes}
            for x in r.releases
        ],
    }


def build_context(manifest: dict, today: "dt.date | None" = None,
                  components: "list[str] | None" = None,
                  reviewer: str = "", base_dir: "Path | None" = None,
                  notes: "list[str] | None" = None) -> dict:
    """Everything a report template can use.

    Args:
        manifest: Parsed components.yaml.
        today: Date the report is as at (default today).
        components: Only these component names (e.g. the ones reviewed in
            one session); default every third-party component.
        reviewer: Who produced the report, shown on the cover.
        base_dir: Directory logo and template paths are relative to.
    """
    today = today or dt.date.today()
    base_dir = base_dir or Path.cwd()
    cfg = report_settings(manifest)
    product = manifest.get("product") or {}
    all_reviews = load_component_reviews(manifest, today)
    if components:
        wanted = set(components)
        reviews = [r for r in all_reviews if r.name in wanted]
    else:
        reviews = all_reviews
    items = [_review_dict(r) for r in reviews]

    counts = {s: 0 for s in STATUS_ORDER}
    for r in items:
        counts[r["status"]] = counts.get(r["status"], 0) + 1
    held_today = [r for r in items if any(e["held"] == today.isoformat() for e in r["history"])]
    planned = [
        {"component": r["name"], "ships": r["ships"], "version": x["version"],
         "ticket": x["ticket"], "rationale": x["rationale"]}
        for r in items for x in r["releases"] if x["planned"]
    ]
    try:
        logo = _resolve(base_dir, cfg.get("logo"), "logo")
    except ReportError as exc:
        if notes is None:
            raise
        notes.append(f"{exc} - report made without a logo")
        logo = None
    return {
        "report": cfg,
        "logo": _data_uri(logo) if logo else "",
        "product": {"name": product.get("name", ""), "version": str(product.get("version", "")),
                    "supplier": product.get("supplier", ""), "description": product.get("description", "")},
        "today": today.isoformat(),
        "generated": dt.datetime.now().strftime("%Y-%m-%d %H:%M"),
        "reviewer": reviewer,
        "interval_months": review_interval_months(manifest),
        "scope": "selected" if components else "all",
        "components": items,
        "counts": counts,
        "issue_count": sum(len(r["issues"]) for r in items),
        "issues": [f"{r['name']}: {i}" for r in items for i in r["issues"]],
        "reviewed_today": [r["name"] for r in held_today],
        "planned": planned,
    }


def render_html(context: dict, template: "Path | None" = None) -> str:
    """Render the report HTML with the given template (default built-in)."""
    template = Path(template) if template else DEFAULT_TEMPLATE
    env = Environment(
        loader=FileSystemLoader([str(template.parent), str(TEMPLATE_DIR)]),
        autoescape=select_autoescape(["html", "htm"]),
        trim_blocks=True,
        lstrip_blocks=True,
    )
    return env.get_template(template.name).render(**context)


def html_to_pdf(html: str, base_dir: Path) -> bytes:
    """Convert report HTML to PDF bytes with xhtml2pdf."""
    try:
        from xhtml2pdf import pisa
    except ImportError as exc:
        raise ReportError(
            "PDF output needs xhtml2pdf: pip install -r requirements-pdf.txt"
        ) from exc

    def link_callback(uri, rel):
        # Images and fonts referenced by the template: absolute paths as
        # given, others relative to the manifest's directory.
        if uri.startswith("data:"):
            return uri
        path = Path(uri)
        return str(path if path.is_absolute() else (base_dir / path).resolve())

    out = io.BytesIO()
    result = pisa.CreatePDF(html, dest=out, encoding="utf-8", link_callback=link_callback)
    if result.err:
        raise ReportError(f"PDF conversion failed ({result.err} error(s))")
    return out.getvalue()


def build_report(manifest: dict, manifest_path: Path, fmt: str = "pdf", *,
                 today: "dt.date | None" = None, components: "list[str] | None" = None,
                 reviewer: str = "", template: "Path | None" = None,
                 notes: "list[str] | None" = None) -> "bytes | str":
    """The report for a manifest as PDF bytes (fmt='pdf') or HTML text.

    With a ``notes`` list, a logo or template that can't be found is
    skipped (the built-in template is used) and the reason appended to
    ``notes``, instead of raising ReportError - for an uploaded file whose
    logo isn't on the server.
    """
    base_dir = Path(manifest_path).resolve().parent
    context = build_context(manifest, today, components, reviewer, base_dir, notes)
    if not template:
        try:
            template = _resolve(base_dir, context["report"].get("template"), "template")
        except ReportError as exc:
            if notes is None:
                raise
            notes.append(f"{exc} - built-in template used")
            template = None
    html = render_html(context, template)
    return html_to_pdf(html, base_dir) if fmt == "pdf" else html
