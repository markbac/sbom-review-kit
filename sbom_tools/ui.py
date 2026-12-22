#!/usr/bin/env python3
"""
sbom_tools.ui - local web UI to edit components.yaml and view the SBOM/CBOM.

Usage:
    python -m sbom_tools.ui                                   # ./components.yaml
    python -m sbom_tools.ui --manifest examples/components.yaml --port 8765
    python -m sbom_tools.ui --no-browser

Opens http://127.0.0.1:8765 in the browser. Only listens on this machine.

* Components - edit every section of components.yaml, including each
  third-party component's review block. Saving keeps the file's comments,
  key order and quoting; a .bak copy of the previous version is written
  next to it.
* Review - review status of every third-party component, and a guided
  review that takes one component at a time.
* Review report - download the review as a branded PDF (or preview it
  as HTML), for every component or just the ones in a guided review.
* SBOM / CBOM - generate from the current edits (saved or not) and browse
  the result, or open any .cdx.json file.
"""

import argparse
import datetime as dt
import io
import json
import os
import zipfile
import shutil
import sys
import threading
import traceback
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator

from sbom_tools import component_review as cr
from sbom_tools import generate_sbom as gs
from sbom_tools import __version__, review_pdf
from sbom_tools import check_upstream, check_vulns
from sbom_tools import compare as cmp
from sbom_tools.history import History
from sbom_tools.component_review import build_component_review_report, load_component_reviews
from sbom_tools.sections import review_interval_months
from sbom_tools import yaml_roundtrip as rt
from sbom_tools.sections import iter_sections

HERE = Path(__file__).resolve().parent

MANIFEST: Path = Path("components.yaml")
# the only static files served (fixed names, so no path comes from a request)
STATIC = {"/static/yaml-editor.js": "text/javascript",
          "/static/yaml-editor.LICENSES.txt": "text/plain",
          "/static/logo.svg": "image/svg+xml",
          # the Neutralino UI kit (static/nt/): the shared look, light and dark, Appearance and About
          "/static/nt/nt.css": "text/css",
          "/static/nt/nt.js": "text/javascript",
          "/static/nt/nt-icon.svg": "image/svg+xml"}
HISTORY: "History | None" = None   # set by --history
MAX_BODY = 10 * 1024 * 1024        # largest request accepted (uploads)
# Host names the server answers to (the Host header without its port).
ALLOWED_HOSTS = {"127.0.0.1", "localhost"}
SAVE_LOCK = threading.Lock()


def _version_date() -> str:
    global VERSION_DATE
    if VERSION_DATE is None:
        VERSION_DATE = version_date()
    return VERSION_DATE


def version_date() -> str:
    """The date of the running sbom-review-kit, for the page's About: the
    last commit's when this is a git checkout, otherwise when the package
    was installed (YYYY-MM-DD)."""
    import subprocess
    try:
        out = subprocess.run(["git", "log", "-1", "--format=%cs", "--", "."], cwd=HERE, capture_output=True,
                             text=True, timeout=3, check=False).stdout.strip()
        if out:
            return out
    except (OSError, subprocess.SubprocessError):
        pass
    return dt.date.fromtimestamp((HERE / "__init__.py").stat().st_mtime).isoformat()


VERSION_DATE: "str | None" = None


def read_manifest() -> dict:
    doc, text = rt.load(MANIFEST)
    return {
        "path": display_path(MANIFEST),
        "hash": rt.file_hash(text),
        "doc": rt.to_plain(doc),
        "review_sections": review_sections(doc),
        "version": __version__,
        "version_date": _version_date(),
        "history": HISTORY is not None,
    }


def display_path(path: Path) -> str:
    """The manifest path relative to where the UI was started, if it's
    under there; otherwise the full path."""
    try:
        return str(path.resolve().relative_to(Path.cwd().resolve()))
    except ValueError:
        return str(path.resolve())


def review_sections(doc) -> list[str]:
    """Paths of the sections whose components get periodic reviews."""
    return [section.path for section, _ in iter_sections(doc) if not section.first_party]


def save_manifest(new_doc: dict, base_hash: str, base_text: "str | None" = None, by: str = "") -> dict:
    """Write the edited document. Normally it is merged into the file on
    disk; after an upload (base_text) it is merged into the uploaded text
    instead, so the uploaded file's comments and layout are kept."""
    with SAVE_LOCK:
        doc, text = rt.load(MANIFEST)
        if base_text is not None:
            doc = parse_upload(base_text)[0]
        if rt.file_hash(text) != base_hash:
            raise Conflict(
                f"{MANIFEST.name} was changed on disk since you opened it. "
                "Reload to pick up those changes (your edits here will be lost), "
                "or copy your changes somewhere first."
            )
        new_text = rt.dump(rt.merge_into(doc, new_doc))
        if HISTORY is not None and not HISTORY.entries():
            HISTORY.record(text, rt.file_hash(text), note="as it was before the first recorded save")
        shutil.copyfile(MANIFEST, MANIFEST.with_suffix(MANIFEST.suffix + ".bak"))
        MANIFEST.write_text(new_text, encoding="utf-8")
        if HISTORY is not None:
            HISTORY.record(new_text, rt.file_hash(new_text), by=by)
        saved = rt.make_yaml().load(new_text)
        return {"hash": rt.file_hash(new_text), "doc": rt.to_plain(saved),
                "review_sections": review_sections(saved)}


def review_state(doc: dict) -> dict:
    reviews = cr.load_component_reviews(doc)

    def d(value):
        return value.isoformat() if value else ""

    return {
        "components": [
            {
                "name": r.name,
                "group": r.group,
                "ships": r.shipped_version,
                "latest_available": r.latest_available,
                "last_reviewed": d(r.last_reviewed),
                "next_review": d(r.next_review),
                "reviewed_by": r.reviewed_by,
                "status": r.status,
                "issues": r.issues,
                "history": [
                    {"held": d(e.held), "due": d(e.due), "days_late": e.days_late,
                     "reviewed_by": e.reviewed_by, "outcome": e.outcome}
                    for e in r.history
                ],
                "releases": [
                    {"version": x.version, "released": d(x.released),
                     "assessed": d(x.assessed), "decision": x.decision,
                     "planned": x.planned, "adopted_in": x.adopted_in,
                     "rationale": x.rationale, "ticket": x.ticket,
                     "security": x.security, "changes": x.changes,
                     "release_notes": x.release_notes}
                    for x in r.releases
                ],
            }
            for r in reviews
        ]
    }


def validate(bom: dict) -> str:
    err = JsonStrictValidator(SchemaVersion.V1_6).validate_str(json.dumps(bom))
    return "" if err is None else str(err)


def generate(doc: dict, version: str, nested: bool) -> dict:
    gs.args_nested = bool(nested)
    components = gs.flatten_components(doc)
    sbom = gs.build_cyclonedx(doc, version, None)
    cbom, n_carriers, n_assets, cbom_warnings = gs.build_cbom(doc, version, components)
    unknown = gs.check_unknown_versions(components)
    warnings = []
    if unknown:
        warnings.append("Components with unknown versions: " + ", ".join(unknown))
    warnings += [f"CBOM: {w}" for w in cbom_warnings]
    if n_assets == 0:
        warnings.append(
            "CBOM: nothing to put in it - no cryptographic_assets entries and "
            "no 'crypto' list on any component."
        )
    return {
        "sbom": sbom,
        "sbom_errors": validate(sbom),
        "cbom": cbom if n_assets else None,
        "cbom_errors": validate(cbom) if n_assets else "",
        "warnings": warnings,
    }


class BadRequest(Exception):
    pass


def yaml_error_text(exc) -> str:
    """A YAML error as one line, where it went wrong first:
    'line 101, column 18: expected <block end>, but found '<scalar>'
    (while parsing a block mapping at line 98)'. The page marks that line."""
    pm = getattr(exc, "problem_mark", None)
    if pm is None:
        return str(exc).replace('in "<unicode string>", ', "").replace(' "<unicode string>",', "")
    text = f"line {pm.line + 1}, column {pm.column + 1}: {getattr(exc, 'problem', '') or 'error'}"
    cm, context = getattr(exc, "context_mark", None), getattr(exc, "context", None)
    if context:
        text += f" ({context}" + (f" at line {cm.line + 1}" if cm else "") + ")"
    return text


def parse_upload(text: str):
    """Parse an uploaded components.yaml. Returns (round-trip doc, plain doc)."""
    try:
        doc = rt.make_yaml().load(text)
    except Exception as exc:
        raise BadRequest(f"Not valid YAML: {yaml_error_text(exc)}") from exc
    plain = rt.to_plain(doc)
    if not isinstance(plain, dict):
        raise BadRequest("Not a components.yaml: the top level must be a mapping of sections")
    if not (plain.get("product") or any(True for _ in iter_sections(plain))):
        raise BadRequest("Not a components.yaml: no product and no component sections found")
    return doc, plain


def upload(body: dict) -> dict:
    text = body.get("text")
    if not isinstance(text, str):
        raise BadRequest("expected the file's text")
    _, plain = parse_upload(text)
    return {"doc": plain, "review_sections": review_sections(plain)}


def report(body: dict, notes: list) -> tuple[bytes, str]:
    """The review report for the document in the request, as PDF or HTML.
    A logo or template that isn't on the server is skipped (noted)."""
    fmt = "html" if body.get("format") == "html" else "pdf"
    out = review_pdf.build_report(
        body["doc"], MANIFEST, fmt,
        components=body.get("components") or None,
        reviewer=str(body.get("reviewer") or ""),
        notes=notes,
    )
    if fmt == "html":
        return out.encode("utf-8"), "text/html"
    return out, "application/pdf"


def _safe_name(text: str, default: str) -> str:
    out = "".join(c if c.isalnum() or c in "._-" else "-" for c in str(text or "")).strip("-.")
    return out or default


def export_yaml(doc: dict, base_text: "str | None") -> str:
    """The document as YAML: merged into the uploaded text or the file on
    disk, so comments and layout are kept."""
    base = parse_upload(base_text)[0] if base_text is not None else rt.load(MANIFEST)[0]
    return rt.dump(rt.merge_into(base, doc))


def _side(spec: dict, cbom: bool):
    """One side of a comparison: {kind: 'doc', doc} | {kind: 'text', text}
    (a .cdx.json or a components.yaml) | {kind: 'history', id}."""
    kind = (spec or {}).get("kind")
    try:
        if kind == "doc":
            return cmp.bom_from_manifest(spec["doc"], cbom)
        if kind == "text":
            return cmp.bom_from_text(str(spec.get("text") or ""), cbom, spec.get("label") or "file")
        if kind == "history":
            if HISTORY is None:
                raise BadRequest("history is not enabled")
            return cmp.bom_from_text(HISTORY.text(str(spec.get("id"))), cbom, "history")
    except cmp.CompareError as exc:
        raise BadRequest(str(exc)) from exc
    except KeyError as exc:
        raise BadRequest("no such saved version") from exc
    raise BadRequest("each side needs kind doc, text or history")


def compare_api(body: dict) -> dict:
    cbom = bool(body.get("cbom"))
    old, new = body.get("old") or {}, body.get("new") or {}
    result = cmp.compare_boms(_side(old, cbom), _side(new, cbom),
                              old.get("label") or "before", new.get("label") or "after")
    return {"result": result, "markdown": cmp.compare_markdown(result)}


def vulns_api(body: dict) -> dict:
    results = check_vulns.check_manifest(body["doc"], body.get("components") or None,
                                         nvd=not body.get("no_nvd"))
    return {"results": results, "markdown": check_vulns.vulns_markdown(results)}


def history_api(body: dict) -> dict:
    if HISTORY is None:
        return {"enabled": False, "entries": []}
    if body.get("id"):
        try:
            return HISTORY.version(str(body["id"]))
        except KeyError as exc:
            raise BadRequest("no such saved version") from exc
    return {"enabled": True, "entries": list(reversed(HISTORY.entries()))}


MAX_LOGO = 2 * 1024 * 1024
LOGO_KINDS = {b"\x89PNG\r\n\x1a\n": ".png", b"\xff\xd8\xff": ".jpg", b"GIF87a": ".gif", b"GIF89a": ".gif"}


def save_logo(body: dict) -> dict:
    """Store an uploaded report logo next to the manifest, as
    report-logo.<ext> (the previous one kept as .bak). The page then sets
    metadata.report.logo to the returned name; Save writes that."""
    import base64
    import binascii
    try:
        data = base64.b64decode(str(body.get("data") or ""), validate=True)
    except (binascii.Error, ValueError) as exc:
        raise BadRequest("logo data is not valid base64") from exc
    if not data:
        raise BadRequest("the logo file is empty")
    if len(data) > MAX_LOGO:
        raise BadRequest("logo is too big (2 MB at most)")
    ext = next((e for magic, e in LOGO_KINDS.items() if data.startswith(magic)), None)
    if not ext:
        raise BadRequest("the logo must be a PNG, JPEG or GIF image")
    folder = MANIFEST.resolve().parent
    name = "report-logo" + ext
    target = folder / name
    with SAVE_LOCK:
        if target.exists():
            shutil.copy2(target, target.with_name(target.name + ".bak"))
        tmp = target.with_name(target.name + ".tmp")
        tmp.write_bytes(data)
        os.replace(tmp, target)
    return {"logo": name, "bytes": len(data)}


DOWNLOADS = ("yaml", "sbom", "cbom", "md", "pdf", "zip")


def download(body: dict, notes: list) -> tuple[bytes, str, str]:
    """One output for the document in the request, or all of them as a
    ZIP. Returns (data, content type, file name)."""
    what = body.get("what")
    if what not in DOWNLOADS:
        raise BadRequest(f"what must be one of {', '.join(DOWNLOADS)}")
    doc = body["doc"]
    product = doc.get("product") or {}
    version = str(body.get("version") or product.get("version") or "unversioned").strip()
    today = dt.date.today()
    stem = _safe_name(product.get("name"), "product")
    yaml_name = _safe_name(body.get("filename"), "components.yaml")
    if not yaml_name.endswith((".yaml", ".yml")):
        yaml_name += ".yaml"
    files = {}

    def boms():
        g = generate(doc, version, bool(body.get("nested")))
        if g["sbom_errors"]:
            raise BadRequest("The SBOM is not valid CycloneDX 1.6: " + g["sbom_errors"][:500])
        if g["cbom_errors"]:
            raise BadRequest("The CBOM is not valid CycloneDX 1.6: " + g["cbom_errors"][:500])
        notes.extend(g["warnings"])
        return g

    if what in ("yaml", "zip"):
        files[yaml_name] = (export_yaml(doc, body.get("base_text")).encode("utf-8"), "application/yaml")
    if what in ("sbom", "cbom", "zip"):
        g = boms()
        if what in ("sbom", "zip"):
            files[f"sbom-{_safe_name(version, 'v')}.cdx.json"] = (
                json.dumps(g["sbom"], indent=2).encode("utf-8"), "application/json")
        if what in ("cbom", "zip"):
            if g["cbom"] is None:
                if what == "cbom":
                    raise BadRequest("Nothing to put in a CBOM: no cryptographic_assets and no 'crypto' lists")
            else:
                files[f"cbom-{_safe_name(version, 'v')}.cdx.json"] = (
                    json.dumps(g["cbom"], indent=2).encode("utf-8"), "application/json")
    if what in ("md", "zip"):
        reviews = load_component_reviews(doc, today)
        md = build_component_review_report(
            reviews, review_interval_months(doc), today,
            prepared_by=str(body.get("reviewer") or ""),
            generated=dt.datetime.now().strftime("%Y-%m-%d %H:%M"))
        files[f"review-{stem}-{today.isoformat()}.md"] = (md.encode("utf-8"), "text/markdown")
    if what in ("pdf", "zip"):
        try:
            pdf, _ = report({"doc": doc, "format": "pdf", "reviewer": body.get("reviewer")}, notes)
            files[f"review-{stem}-{today.isoformat()}.pdf"] = (pdf, "application/pdf")
        except review_pdf.ReportError as exc:
            if what == "pdf":
                raise BadRequest(str(exc)) from exc
            notes.append(f"PDF left out: {exc}")

    if what != "zip":
        (name, (data, ctype)), = files.items()
        return data, ctype, name
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, (data, _) in files.items():
            z.writestr(name, data)
        if notes:
            z.writestr("NOTES.txt", "\n".join(notes) + "\n")
    return buf.getvalue(), "application/zip", f"{stem}-{_safe_name(version, 'v')}-{today.isoformat()}.zip"


class Conflict(Exception):
    pass


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):     # quieter console
        if "/api/" in (args[0] if args else ""):
            sys.stderr.write("  " + fmt % args + "\n")

    def _send(self, status: int, body, content_type="application/json", headers=None):
        data = body if isinstance(body, bytes) else json.dumps(body).encode("utf-8")
        self.send_response(status)
        text = content_type.startswith("text/") or content_type == "application/json"
        self.send_header("Content-Type", content_type + ("; charset=utf-8" if text else ""))
        self.send_header("Content-Length", str(len(data)))
        headers = dict(headers or {})
        self.send_header("Cache-Control", headers.pop("Cache-Control", "no-store"))
        for key, value in headers.items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(data)

    def _body(self) -> dict:
        length = int(self.headers.get("Content-Length") or 0)
        if length > MAX_BODY:
            raise BadRequest(f"request too large (over {MAX_BODY // (1024 * 1024)} MB)")
        return json.loads(self.rfile.read(length) or b"{}")

    def _guard(self, fn):
        try:
            self._send(200, fn())
        except Conflict as exc:
            self._send(409, {"error": str(exc)})
        except BadRequest as exc:
            self._send(400, {"error": str(exc)})
        except Exception as exc:
            traceback.print_exc()
            self._send(500, {"error": f"{type(exc).__name__}: {exc}"})

    def _host_ok(self) -> bool:
        """Only answer requests addressed to a known name or address. A
        page on another site that re-points its own hostname at this
        server (DNS rebinding) sends its own name as Host. The port is
        not compared: behind Docker the published port differs."""
        host = (self.headers.get("Host") or "").strip().lower()
        if host.startswith("["):                       # [::1]:8765
            host = host[1:host.find("]")] if "]" in host else host
        else:
            host = host.rsplit(":", 1)[0]
        if host in ALLOWED_HOSTS:
            return True
        self._send(403, {"error": "unexpected Host header"})
        return False

    def do_GET(self):
        if not self._host_ok():
            return
        path = self.path.split("?", 1)[0]
        if path in ("/", "/index.html"):
            self._send(200, (HERE / "ui.html").read_bytes(), "text/html")
        elif path == "/api/manifest":
            self._guard(read_manifest)
        elif path in STATIC:
            # the bundled YAML editor; if it isn't installed the page
            # gets a 404 and falls back to its plain text box. The page
            # adds ?v=<version>, so an upgrade isn't hidden by the cache.
            file = HERE / path.lstrip("/")      # a key of STATIC, never the request's own path
            if file.is_file():
                # the kit's files are not versioned in their address, so they are not cached
                cache = {} if path.startswith("/static/nt/") else {"Cache-Control": "max-age=86400"}
                self._send(200, file.read_bytes(), STATIC[path], cache)
            else:
                self._send(404, {"error": "not installed"})
        else:
            self._send(404, {"error": "not found"})

    def do_POST(self):
        if not self._host_ok():
            return
        # Browsers send a cross-site form POST with a simple content type;
        # requiring JSON keeps other web pages from writing to this server.
        if not (self.headers.get("Content-Type") or "").startswith("application/json"):
            self._send(415, {"error": "expected application/json"})
            return
        try:
            body = self._body()
        except (BadRequest, ValueError) as exc:
            self._send(400, {"error": str(exc)})
            return
        if self.path == "/api/save":
            self._guard(lambda: save_manifest(body["doc"], body["hash"], body.get("base_text"), str(body.get("by") or "")))
        elif self.path == "/api/upload":
            self._guard(lambda: upload(body))
        elif self.path == "/api/compare":
            self._guard(lambda: compare_api(body))
        elif self.path == "/api/upstream":
            self._guard(lambda: {"results": check_upstream.check_manifest(body["doc"], body.get("components") or None)})
        elif self.path == "/api/vulns":
            self._guard(lambda: vulns_api(body))
        elif self.path == "/api/history":
            self._guard(lambda: history_api(body))
        elif self.path == "/api/yaml":
            self._guard(lambda: {"text": export_yaml(body["doc"], body.get("base_text"))})
        elif self.path == "/api/logo":
            self._guard(lambda: save_logo(body))
        elif self.path == "/api/review":
            self._guard(lambda: review_state(body["doc"]))
        elif self.path in ("/api/report", "/api/download"):
            notes = []
            try:
                if self.path == "/api/report":
                    data, ctype = report(body, notes)
                    name = None
                else:
                    data, ctype, name = download(body, notes)
            except (review_pdf.ReportError, BadRequest) as exc:
                self._send(400, {"error": str(exc)})
                return
            except Exception as exc:
                traceback.print_exc()
                self._send(500, {"error": f"{type(exc).__name__}: {exc}"})
                return
            headers = {"X-Notes": json.dumps(notes)}       # shown by the page as a toast
            if name:
                headers["Content-Disposition"] = f'attachment; filename="{name}"'
            self._send(200, data, ctype, headers)
        elif self.path == "/api/generate":
            self._guard(lambda: generate(
                body["doc"], body.get("version") or "preview", body.get("nested")))
        else:
            self._send(404, {"error": "not found"})


def main(argv=None):
    global MANIFEST
    env = os.environ.get
    parser = argparse.ArgumentParser(description="Edit components.yaml and view the SBOM/CBOM")
    parser.add_argument("--manifest", default=env("SBOM_MANIFEST", str(MANIFEST)),
                        help="Path to components.yaml (default: $SBOM_MANIFEST or ./components.yaml)")
    parser.add_argument("--host", default=env("SBOM_UI_HOST", "127.0.0.1"),
                        help="Address to listen on (default 127.0.0.1, this machine only). "
                             "0.0.0.0 serves the network - there is no login")
    parser.add_argument("--port", type=int, default=int(env("SBOM_UI_PORT", "8765")))
    parser.add_argument("--allowed-hosts", default=env("SBOM_UI_ALLOWED_HOSTS", ""),
                        help="Comma-separated host names or addresses browsers will use to reach "
                             "the UI, besides localhost and 127.0.0.1 (e.g. sbom.example.lan,10.0.0.5)")
    parser.add_argument("--no-browser", action="store_true", help="Don't open a browser")
    parser.add_argument("--history", action="store_true",
                        default=env("SBOM_UI_HISTORY", "").lower() in ("1", "true", "yes", "on"),
                        help="Keep every saved version (in --history-dir) and show them in the UI. "
                             "Off by default: locally, git usually keeps the history")
    parser.add_argument("--history-dir", default=env("SBOM_UI_HISTORY_DIR", ""),
                        help="Where to keep saved versions (default: .history beside the manifest)")
    parser.add_argument("--history-keep", type=int, default=int(env("SBOM_UI_HISTORY_KEEP", "500")),
                        help="How many saved versions to keep (default 500)")
    args = parser.parse_args(argv)
    MANIFEST = Path(args.manifest).resolve()
    if not MANIFEST.is_file():
        sys.exit(f"[error] manifest not found: {MANIFEST}")
    ALLOWED_HOSTS.update(h.strip().lower() for h in args.allowed_hosts.split(",") if h.strip())
    global HISTORY
    if args.history:
        HISTORY = History(Path(args.history_dir) if args.history_dir else MANIFEST.parent / ".history",
                          keep=max(args.history_keep, 1))

    server = ThreadingHTTPServer((args.host, args.port), Handler)
    url = f"http://127.0.0.1:{args.port}/"
    print(f"Editing {MANIFEST}\nOpen {url}  (Ctrl+C to stop)")
    if HISTORY is not None:
        print(f"Keeping saved versions in {HISTORY.folder}")
    if args.host not in ("127.0.0.1", "localhost", "::1"):
        print(f"[warning] listening on {args.host}: anyone who can reach this port can edit "
              f"{MANIFEST.name} - there is no login. Answering to: {', '.join(sorted(ALLOWED_HOSTS))}")
    if not args.no_browser:
        threading.Timer(0.5, webbrowser.open, [url]).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
