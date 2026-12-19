# Architecture

The kit is a small Python package, `sbom_tools`, with three entry
points: the review report, the SBOM/CBOM generator, and a local web UI.
All three read the same `components.yaml`. Nothing is stored anywhere
else: no database and no cache, and the UI keeps no state on the
server.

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
    end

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
    H <-->|JSON over 127.0.0.1| UI
```

## Modules

| Module | Responsibility | Depends on |
|---|---|---|
| `sections.py` | Which top-level keys are component sections, their labels, which are first party; `metadata` settings (`review_interval_months`, `property_namespace`) | – |
| `component_review.py` | Parse each component's `review:` block into dataclasses, work out status and issues, render the Markdown report | `sections` |
| `review_report.py` | Command line for the report; `--strict` exit status; `--pdf` / `--html` | `component_review`, `review_pdf` |
| `review_pdf.py` | Branded report: build the template context, render the Jinja2 template (built in or yours), convert to PDF | `component_review`, Jinja2, xhtml2pdf (optional) |
| `templates/review_report.html` | Default report template | – |
| `generate_sbom.py` | Build the CycloneDX SBOM (components, assemblies, review properties, release notes) and CBOM (crypto assets, `provides` links); validate; command line | `sections`, PyYAML, cyclonedx-python-lib |
| `yaml_roundtrip.py` | Load YAML keeping comments, merge an edited plain document into it, dump; file hash | ruamel.yaml |
| `ui.py` | HTTP server: serves `ui.html` and a JSON API; calls the other modules | all of the above |
| `ui.html` | The whole UI: HTML, CSS and vanilla JavaScript in one file, no build step, no external resources | – |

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
    BA --> P[resolve provided_by<br/>to component refs]
    P --> CB[CBOM: assets + providers<br/>+ provides dependencies]
    SB --> V{CycloneDX 1.6<br/>schema valid?}
    CB --> V
    V -- yes --> W[write file]
    V -- no --> X[error, exit 1]
```

`configure(manifest)` sets the property namespace before each build.
Each component's `bom-ref` comes from its section and name, so it is the
same from one run to the next and the SBOM and CBOM agree on it. The
CBOM includes only the components that provide an asset, plus the
assemblies that contain them.

## Web UI

### Server (`ui.py`)

A `ThreadingHTTPServer` from the standard library, bound to
`127.0.0.1`. It holds no state except the manifest path. Every request
carries the whole document, so the browser is the only place edits live
until they are saved.

| Method and path | Request | Response |
|---|---|---|
| `GET /` | – | `ui.html` |
| `GET /api/manifest` | – | `{path, hash, doc, review_sections}` |
| `POST /api/review` | `{doc}` | `{components: [status, issues, history, releases …]}` |
| `POST /api/generate` | `{doc, version, nested}` | `{sbom, sbom_errors, cbom, cbom_errors, warnings}` |
| `POST /api/report` | `{doc, format: pdf\|html, components?, reviewer?}` | the report as `application/pdf` or `text/html`; **400** for a bad report setting |
| `POST /api/save` | `{doc, hash}` | `{hash, doc, review_sections}`, or **409** if the file changed on disk |

Every request is checked first:

- the `Host` header (port ignored) must be `127.0.0.1`, `localhost` or a name given with `--allowed-hosts`,
  otherwise **403**;
- a POST must have `Content-Type: application/json`, otherwise **415**.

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
        S->>S: merge edited doc into the commented YAML tree
        S->>F: copy to components.yaml.bak, write new text
        S-->>B: new hash + doc as saved
    end
```

The save is serialised with a lock, so two tabs can't interleave a
read-check-write.

### Page (`ui.html`)

The page has one state object: the document, its hash, the dirty flag,
the last review result and the guided-review session. A small `h()`
helper builds the DOM. The four tabs render from that state:

- **Components**: a tree built from the document (sections are found
  the same way as in `sections.py`), and a generic editor for objects,
  lists and scalars. The review card is a dedicated editor for the
  `review:` block.
- **Review**: the result of `POST /api/review`. It is refreshed half a
  second after each edit, so status and issues stay current.
- **Guided review**: a queue of component names held in browser
  memory. Completing a component appends a history entry to the
  document.
- **Report buttons**: `POST /api/report` with the current document. The
  PDF is downloaded through a blob URL, and the HTML preview opens in a
  new tab.
- **SBOM / CBOM**: the result of `POST /api/generate`, or a local
  `.cdx.json` file read in the browser.

The reviewer's name is kept in the browser's `localStorage`. Nothing
else is kept between visits.

## Tests

`tests/` uses pytest and covers:

- section discovery and first-party handling;
- every review status and check;
- `add_months` at month ends;
- SBOM and CBOM schema validity, the property namespace, assemblies,
  release notes, licence expressions, and `provided_by` links and
  warnings;
- YAML round trip: an unchanged save is byte-identical, an edit is one
  line, an added key lands before the next comment banner, comments
  survive, numeric-looking strings stay strings;
- the CLI exit codes;
- the report: template context, HTML escaping, PDF text, a custom
  template, a missing logo;
- the UI API, against a real server on a random port: save with backup,
  409 conflict, 415 and 403 rejections.
