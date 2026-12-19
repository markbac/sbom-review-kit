# Architecture

The kit is a small Python package, `sbom_tools`, with three entry
points: the review report, the SBOM/CBOM generator, and a local web UI.
All three read the same `components.yaml`. Nothing is stored anywhere
else: no database and no cache. The only files the UI writes are that
file, its `.bak`, and an uploaded report logo beside it. It keeps no
session state on the server.

## Overview

```mermaid
flowchart TB
    Y[(components.yaml)]
    RN[(releases/VERSION.yaml)]

    subgraph sbom_tools
        S[sections.py<br/>finds component sections]
        CR[component_review.py<br/>review model, checks, report]
        G[generate_sbom.py<br/>SBOM + CBOM builder]
        RT[yaml_roundtrip.py<br/>comment-preserving merge]
        RR[review_report.py<br/>CLI]
        RP[review_pdf.py<br/>template + PDF]
        UI[ui.py<br/>local HTTP server]
        H[ui.html<br/>single-page UI]
        C[compare.py<br/>release comparison]
        CU[check_upstream.py<br/>newer releases]
        CV[check_vulns.py<br/>known vulnerabilities]
        HI[history.py<br/>saved versions]
    end
    NET{{GitHub / PyPI / npm<br/>OSV.dev / NVD}}

    Y --> S
    S --> CR
    S --> G
    RN --> G
    CR --> RR --> MD[review.md]
    CR --> RP
    RR --> RP --> PDF[review.pdf / .html]
    UI --> RP
    G --> SB[sbom-VERSION.cdx.json]
    G --> CB[cbom-VERSION.cdx.json]
    UI --> CR
    UI --> G
    UI <--> RT <--> Y
    H <-->|JSON over HTTP| UI
    UI --> LG[(report-logo.*)]
    LG --> RP
    C --> G
    UI --> C
    UI --> CU
    UI --> CV
    CU -.->|only when asked| NET
    CV -.->|only when asked| NET
    UI --> HI --> HD[(.history/)]
```

## Modules

| Module | Responsibility | Depends on |
|---|---|---|
| `sections.py` | Which top-level keys are component sections, their labels, which are first party; `metadata` settings (`review_interval_months`, `property_namespace`) | – |
| `component_review.py` | Parse each component's `review:` block into dataclasses, work out status and issues, render the Markdown report | `sections` |
| `review_report.py` | Command line for the report; `--strict` exit status; `--pdf` / `--html` | `component_review`, `review_pdf` |
| `review_pdf.py` | Branded report: build the template context, render the Jinja2 template (built in or yours), convert to PDF | `component_review`, Jinja2, xhtml2pdf (optional) |
| `templates/review_report.html` | Default report template | – |
| `generate_sbom.py` | Build the CycloneDX SBOM (components, assemblies, review properties, release notes) and CBOM (crypto assets, `provides` links for `provided_by`, `dependsOn` links for `used_by`); validate; command line | `sections`, PyYAML, cyclonedx-python-lib |
| `yaml_roundtrip.py` | Load YAML keeping comments, merge an edited plain document into it, dump; file hash | ruamel.yaml |
| `compare.py` | Differences between two SBOMs/CBOMs (from `components.yaml`, `.cdx.json` or `git:<ref>`): added, removed, changed fields, and the decision recorded for each new version; Markdown report; command line | `generate_sbom` |
| `check_upstream.py` | Newest upstream releases from GitHub, PyPI or npm (`upstream` key or package purl), newer than shipped and not yet assessed; version ordering; `--write` sets `latest_available`; command line | `sections`, `yaml_roundtrip`, urllib |
| `check_vulns.py` | Known vulnerabilities from OSV.dev (package purls, batch query) and the NVD (CPE), merged by CVE id and matched against the review log (`security`, `review.vulnerabilities`); Markdown report; command line | `check_upstream`, urllib |
| `history.py` | Saved versions for the UI: a copy of each save plus `history.jsonl` (time, who, hash, lines changed); diff between versions; pruning | – |
| `ui.py` | HTTP server: serves `ui.html` and a JSON API (edit, review, generate, upload, download, reports, logo, compare, checks, history); calls the other modules | all of the above |
| `ui.html` | The whole UI: HTML, CSS and vanilla JavaScript in one file, no build step, no external resources | `static/yaml-editor.js` (optional) |
| `static/yaml-editor.js` | CodeMirror 6 with YAML support, bundled by `tools/editor/` (esbuild) into one file exposing `YamlEditor.create()`; licences in `yaml-editor.LICENSES.txt` | – |
| `__init__.py` | `__version__`, shown in the UI and written as the tool version in every SBOM/CBOM | – |

### Section discovery (`sections.py`)

Every module that walks components goes through
`iter_sections(manifest)`, which yields `(Section, items)` pairs. The
rules:

- skip the reserved keys `metadata`, `product`, `structure` and
  `cryptographic_assets`;
- a top-level list of mappings is a section (`radio_firmware`);
- a top-level mapping whose values are such lists gives one section per
  list (`application_firmware.first_party`,
  `application_firmware.third_party`);
- a list under a key named `first_party` is first-party.

Because there is a single rule, the report, the generator and the UI
always agree on which components exist and which get reviewed. The UI
is told which sections are reviewable through `review_sections` in the
API, so it doesn't keep its own list.

### Review model (`component_review.py`)

```mermaid
classDiagram
    class ComponentReview {
        name, group, shipped_version
        last_reviewed, reviewed_by, next_review
        latest_available, notes
        status, issues
    }
    class ReviewEvent {
        held, due, reviewed_by, outcome
        days_late
    }
    class ReleaseAssessment {
        version, released, assessed, assessed_by
        decision, rationale, ticket, adopted_in
        changes, security, release_notes
        planned
    }
    ComponentReview "1" --> "*" ReviewEvent : history
    ComponentReview "1" --> "*" ReleaseAssessment : releases
```

`load_component_reviews(manifest, today)` builds one `ComponentReview`
per non-first-party component, in three steps:

1. parse `history` (working out each missing `due`) and
   `upstream_releases` (validating dates and decisions);
2. cross-check the log against the shipped `version`;
3. set the status for `today`.

Problems are collected as plain-English strings in `issues`, not raised
as exceptions. A half-finished review should still produce a report.

### Generator (`generate_sbom.py`)

```mermaid
flowchart LR
    M[manifest] --> F[flatten_components<br/>+ group, first-party flag]
    F --> BC[build_component<br/>+ review_properties]
    BC --> T[build_tree<br/>assemblies: flat dependsOn or nested]
    T --> SB[SBOM]
    M --> INV[inventory_items<br/>cryptographic_assets]
    F --> CC[per-component crypto lists]
    INV --> BA[build_inventory_asset]
    CC --> BA
    BA --> P[resolve provided_by and used_by<br/>to component refs]
    P --> CB[CBOM: assets + linked components<br/>provides + dependsOn]
    SB --> V{CycloneDX 1.6<br/>schema valid?}
    CB --> V
    V -- yes --> W[write file]
    V -- no --> X[error, exit 1]
```

`configure(manifest)` sets the property namespace before each build.
Each component's `bom-ref` comes from its section and name, so it is the
same from one run to the next and the SBOM and CBOM agree on it. The
CBOM includes only the components that provide or use an asset, plus
the assemblies that contain them. A provider gets a `provides` entry
listing its assets; a user gets the assets added to its `dependsOn`,
next to any containment links.

## Web UI

### Server (`ui.py`)

A `ThreadingHTTPServer` from the standard library, bound to
`127.0.0.1` unless `--host` says otherwise (Docker uses `0.0.0.0`).
Settings come from the command line or `SBOM_*` environment variables.
It holds no state except the manifest path. Every request carries the
whole document, so the browser is the only place edits live until they
are saved.

| Method and path | Request | Response |
|---|---|---|
| `GET /` | – | `ui.html` |
| `GET /api/manifest` | – | `{path, hash, doc, review_sections, version, history}` (`history`: whether saved versions are kept) |
| `GET /static/yaml-editor.js`, `/static/yaml-editor.LICENSES.txt` | – | the editor bundle and its licences (only these two names are served); **404** if not installed. A query string (`?v=<version>`) is ignored |
| `POST /api/review` | `{doc}` | `{components: [status, issues, history, releases …]}` |
| `POST /api/generate` | `{doc, version, nested}` | `{sbom, sbom_errors, cbom, cbom_errors, warnings}` |
| `POST /api/upload` | `{text}` | `{doc, review_sections}`: the text parsed and checked to look like a components file; **400** with the line and column if not. Nothing is stored |
| `POST /api/yaml` | `{doc, base_text?}` | `{text}`: the document as YAML, merged into `base_text` (an uploaded or typed file) or the file on disk, so comments are kept |
| `POST /api/report` | `{doc, format: pdf\|html, components?, reviewer}` | the report as `application/pdf` or `text/html` |
| `POST /api/download` | `{doc, what: yaml\|sbom\|cbom\|md\|pdf\|zip, base_text?, filename?, reviewer?, version?}` | the file, with `Content-Disposition` naming it; **400** if the SBOM or CBOM would be invalid |
| `POST /api/logo` | `{data}` (base64) | `{logo, bytes}`: stored as `report-logo.png/.jpg/.gif` beside the manifest, previous one kept as `.bak`; **400** unless PNG, JPEG or GIF of 2 MB at most |
| `POST /api/save` | `{doc, hash, base_text?, by?}` | `{hash, doc, review_sections}`, or **409** if the file changed on disk. With `--history`, the saved text is kept as a version, with `by` (the reviewer name in the browser) |
| `POST /api/compare` | `{old, new, cbom?}`, each side `{kind: doc, doc}`, `{kind: text, text}` (a components.yaml or .cdx.json) or `{kind: history, id}` | `{result, markdown}`; **400** for a side that can't be read |
| `POST /api/upstream` | `{doc, components?}` | `{results}`: per component the newest release, newer releases and those not assessed, or an error. Makes requests to GitHub, PyPI or npm |
| `POST /api/vulns` | `{doc, components?, no_nvd?}` | `{results, markdown}`: per component the findings and how the review log covers each. Makes requests to OSV.dev and the NVD |
| `POST /api/history` | `{}` or `{id}` | `{enabled, entries}` (newest first), or one version's `{entry, text, diff}`; ids are checked against a fixed pattern |

Report and download responses carry an `X-Notes` header: a JSON list of
things left out (a logo or template not found on the server) or
generator warnings, which the page shows. Errors are `{error}` with
**400** for bad input and **500** for anything unexpected.

Every request is checked first:

- the `Host` header (port ignored) must be `127.0.0.1`, `localhost` or a name given with `--allowed-hosts`,
  otherwise **403**;
- a POST must have `Content-Type: application/json`, otherwise **415**;
- a body over 10 MB is refused with **400**.

### Saving

```mermaid
sequenceDiagram
    participant B as Browser (ui.html)
    participant S as ui.py
    participant F as components.yaml
    B->>S: GET /api/manifest
    S->>F: read
    S-->>B: doc (plain JSON) + hash
    Note over B: user edits the doc in memory
    B->>S: POST /api/save {doc, hash}
    S->>F: read again, hash it
    alt hash differs
        S-->>B: 409 changed on disk
    else unchanged
        S->>S: merge edited doc into the commented YAML tree<br/>(the uploaded or typed text instead, if base_text was sent)
        S->>F: copy to components.yaml.bak, write new text
        opt --history
            S->>F: copy the new text to .history/, append to history.jsonl
        end
        S-->>B: new hash + doc as saved
    end
```

With `--history`, the first save also keeps the file as it was before,
so the change it made can be seen. A save identical to the last kept
version is not kept twice.

The save is serialised with a lock, so two tabs can't interleave a
read-check-write.

### Page (`ui.html`)

The page has one state object: the document, its hash, the dirty flag,
the last review result, the guided-review session, the SBOM/CBOM last
generated, and, after an upload or a YAML-tab edit, the YAML text the
document came from (`baseText`), which is sent with save and download
so comments are kept. A small `h()` helper builds the DOM. The tabs and
header render from that state:

- **Components**: a tree built from the document (sections are found
  the same way as in `sections.py`), and a generic editor for objects,
  lists and scalars. The review card is a dedicated editor for the
  `review:` block.
- **Review**: the result of `POST /api/review`. It is refreshed half a
  second after each edit, so status and issues stay current.
- **Guided review**: a queue of component names held in browser
  memory. Completing a component appends a history entry to the
  document.
- **Report buttons**: the *Report details* dialog (prepared-by name,
  logo upload through `POST /api/logo`), then `POST /api/report` with
  the current document. The PDF is downloaded through a blob URL, and
  the HTML preview opens in a new tab.
- **SBOM / CBOM**: the result of `POST /api/generate`, or a local
  `.cdx.json` file read in the browser. `bomTree()` rebuilds the
  hierarchy from `metadata.component`, nested `components` and
  `dependencies` (`dependsOn` for containment and crypto use, `provides`
  for crypto provision); **List** shows the flat array.
- **YAML**: the text from `POST /api/yaml`, in CodeMirror (loaded on
  first use from `/static/yaml-editor.js`) or, if that fails, a plain
  text box; both sit behind the same small get/set/error interface.
  **Apply** sends the text to `POST /api/upload` and, if it parses,
  makes it the document; a parse error's line and column are marked in
  the editor.
- **Checks**: `POST /api/upstream` and `/api/vulns` results, kept by
  component name, shown in a table and in the guided review's **Look
  up** box. "Not yet assessed" is worked out in the page from the
  current edits, so it updates as releases are added. The buttons edit
  the document (`latest_available`, new `upstream_releases` entries,
  `review.vulnerabilities`) like any other edit.
- **Changes**: `POST /api/compare` with each side chosen from this
  document, a file read in the browser, or a saved version; and the
  saved-versions list from `POST /api/history`. **Restore** loads an old
  version's text through `POST /api/upload`, the same as an upload.
- **Header**: **Upload…** reads a file in the browser and sends its text
  to `POST /api/upload`; **Download** posts the document to
  `POST /api/download` (report formats go through *Report details*
  first); **Help** and **About** are static dialogs, with the version
  from `/api/manifest`.

The reviewer's name is kept in the browser's `localStorage`. Nothing
else is kept between visits.

## Deployment

Three ways to run it:

- **Command line**, in CI or by hand: `review_report` and
  `generate_sbom`, no server.
- **Local UI**: `python -m sbom_tools.ui`, on 127.0.0.1, one user.
  Saved versions are off by default (`--history` turns them on);
  `components.yaml` is expected to be in git.
- **Docker**: `Dockerfile` and `docker-compose.yml` run the UI as a
  service. The image is `python:3.12-slim` with the PDF extras, running
  as uid 1000 with a read-only root filesystem, `/tmp` as tmpfs, all
  capabilities dropped and `no-new-privileges`. `/data` is a bind mount
  holding `components.yaml` and, with `SBOM_UI_HISTORY=1` (set in the
  image), its saved versions in `/data/.history`;
  `docker/entrypoint.sh` copies the example in when it is empty. The published port and the allowed host names
  come from `.env`. See [docker.md](docker.md).

## Tests

`tests/` uses pytest and covers:

- section discovery and first-party handling;
- every review status and check;
- `add_months` at month ends;
- SBOM and CBOM schema validity, the property namespace, assemblies,
  release notes, licence expressions, and `provided_by` / `used_by`
  links and warnings;
- YAML round trip: an unchanged save is byte-identical, an edit is one
  line, an added key lands before the next comment banner, comments
  survive, numeric-looking strings stay strings;
- the CLI exit codes;
- the report: template context, HTML escaping, PDF text (prepared by,
  generated date, page footer), a custom template, a missing logo; the
  Markdown report's prepared-by line;
- the UI API, against a real server on a random port: save with backup,
  409 conflict, 415 and 403 rejections, allowed host names, upload
  (good and bad files), every download format and the ZIP, saving an
  uploaded file with its comments, the YAML text, logo upload
  (backup, wrong type, bad data), the editor bundle and its 404 when
  missing (no other paths served), and query strings on GET; saved
  versions, compare and the checks endpoints;
- release comparison (versions, licences, decisions, CBOM fields, JSON
  and `git:` sides, `--fail-on-change`), version ordering, upstream
  releases (newer, not assessed, release lines, errors, `--write`
  keeping comments), vulnerability matching (OSV and NVD merged by CVE,
  handled by `security` or triage, offline), VEX output and saved
  versions (diffs, pruning, ids). The network is replaced with canned
  replies;
- the page in headless Chromium (`test_ui_browser.py`, skipped without
  Playwright; its own CI job): no script errors on any tab, no tab
  wider than the window, the YAML editor (error marked, edit and save)
  and its fallback, the guided-review lookup and triage, and saving,
  comparing and restoring versions.
