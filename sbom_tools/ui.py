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
import json
import os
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
from sbom_tools import review_pdf
from sbom_tools import yaml_roundtrip as rt
from sbom_tools.sections import iter_sections

HERE = Path(__file__).resolve().parent

MANIFEST: Path = Path("components.yaml")
# Host names the server answers to (the Host header without its port).
ALLOWED_HOSTS = {"127.0.0.1", "localhost"}
SAVE_LOCK = threading.Lock()


def read_manifest() -> dict:
    doc, text = rt.load(MANIFEST)
    return {
        "path": display_path(MANIFEST),
        "hash": rt.file_hash(text),
        "doc": rt.to_plain(doc),
        "review_sections": review_sections(doc),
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


def save_manifest(new_doc: dict, base_hash: str) -> dict:
    with SAVE_LOCK:
        doc, text = rt.load(MANIFEST)
        if rt.file_hash(text) != base_hash:
            raise Conflict(
                f"{MANIFEST.name} was changed on disk since you opened it. "
                "Reload to pick up those changes (your edits here will be lost), "
                "or copy your changes somewhere first."
            )
        new_text = rt.dump(rt.merge_into(doc, new_doc))
        shutil.copyfile(MANIFEST, MANIFEST.with_suffix(MANIFEST.suffix + ".bak"))
        MANIFEST.write_text(new_text, encoding="utf-8")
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


def report(body: dict) -> tuple[bytes, str]:
    """The review report for the document in the request, as PDF or HTML."""
    fmt = "html" if body.get("format") == "html" else "pdf"
    out = review_pdf.build_report(
        body["doc"], MANIFEST, fmt,
        components=body.get("components") or None,
        reviewer=str(body.get("reviewer") or ""),
    )
    if fmt == "html":
        return out.encode("utf-8"), "text/html"
    return out, "application/pdf"


class Conflict(Exception):
    pass


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):     # quieter console
        if "/api/" in (args[0] if args else ""):
            sys.stderr.write("  " + fmt % args + "\n")

    def _send(self, status: int, body, content_type="application/json"):
        data = body if isinstance(body, bytes) else json.dumps(body).encode("utf-8")
        self.send_response(status)
        text = content_type.startswith("text/") or content_type == "application/json"
        self.send_header("Content-Type", content_type + ("; charset=utf-8" if text else ""))
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def _body(self) -> dict:
        length = int(self.headers.get("Content-Length") or 0)
        return json.loads(self.rfile.read(length) or b"{}")

    def _guard(self, fn):
        try:
            self._send(200, fn())
        except Conflict as exc:
            self._send(409, {"error": str(exc)})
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
        if self.path in ("/", "/index.html"):
            self._send(200, (HERE / "ui.html").read_bytes(), "text/html")
        elif self.path == "/api/manifest":
            self._guard(read_manifest)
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
        body = self._body()
        if self.path == "/api/save":
            self._guard(lambda: save_manifest(body["doc"], body["hash"]))
        elif self.path == "/api/review":
            self._guard(lambda: review_state(body["doc"]))
        elif self.path == "/api/report":
            try:
                data, ctype = report(body)
            except review_pdf.ReportError as exc:
                self._send(400, {"error": str(exc)})
                return
            except Exception as exc:
                traceback.print_exc()
                self._send(500, {"error": f"{type(exc).__name__}: {exc}"})
                return
            self._send(200, data, ctype)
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
    args = parser.parse_args(argv)
    MANIFEST = Path(args.manifest).resolve()
    if not MANIFEST.is_file():
        sys.exit(f"[error] manifest not found: {MANIFEST}")
    ALLOWED_HOSTS.update(h.strip().lower() for h in args.allowed_hosts.split(",") if h.strip())

    server = ThreadingHTTPServer((args.host, args.port), Handler)
    url = f"http://127.0.0.1:{args.port}/"
    print(f"Editing {MANIFEST}\nOpen {url}  (Ctrl+C to stop)")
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
