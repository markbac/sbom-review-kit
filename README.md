<img src="sbom_tools/static/logo.svg" alt="" width="72" align="right">

# sbom-review-kit

Keep a product's software components in one YAML file. Review the
third-party ones on a regular schedule, and generate a CycloneDX 1.6
**SBOM** and **CBOM** (cryptography bill of materials) from it.

- **`components.yaml`** is the single source: every component and its
  version, supplier, licence and location. Third-party components also
  carry a **review log**: every review held, and every upstream release
  assessed with an *adopt*, *skip* or *defer* decision and the reason.
  The file also holds an inventory of the product's **cryptographic
  assets**.
- **Review report**: a Markdown report of review status, overdue
  reviews, planned upgrades, review history and every release decision,
  plus checks that the log matches what ships. With `--strict` it fails
  a CI job when something needs attention.
- **SBOM / CBOM generator**: CycloneDX 1.6 JSON, validated against the
  schema. Review status goes into the SBOM as properties; the crypto
  inventory becomes the CBOM, linked to the components that provide each
  asset and those that use it.
- **PDF review report**: the review as a branded document with your
  logo, colours and classification, from an HTML template you can
  replace. It records who prepared it and when it was generated.
  Available from the UI after a review, or from the command line.
- **Upstream and vulnerability checks**: look up the newest release of
  each component (GitHub, PyPI, npm) and the known vulnerabilities in
  the versions shipped (OSV.dev, NVD), against what the review log has
  already assessed. Vulnerabilities you assess go into the SBOM as VEX.
- **Release comparison**: what was added, removed or upgraded between
  two releases (two `components.yaml` files, two SBOMs, or a git tag
  and now), with the decision recorded for each new version.
- **Web UI**: edit `components.yaml` in forms or as plain YAML
  (comments and layout are kept either way), run a guided review one
  component at a time, browse the SBOM and CBOM as a tree, upload a
  `components.yaml` and download its SBOM, CBOM and review report (or
  all of them as a ZIP), upload a report logo, run the online checks,
  compare releases, and (in Docker, or with `--history`) see and restore
  every saved version. Built-in help. Runs on your machine or, in
  Docker, as a service on a trusted network.

![Review tab of the UI](docs/images/ui-review-status.jpg)

## Quick start

Needs Python 3.10 or later.

```bash
pip install -r requirements.txt
pip install -r requirements-pdf.txt     # optional: PDF reports

# Review report for the example product (dates judged as at 2026-12-18)
python -m sbom_tools.review_report --manifest examples/components.yaml --today 2026-12-18

# ... and as a branded PDF, with the example's logo
python -m sbom_tools.review_report --manifest examples/components.yaml --pdf review.pdf

# SBOM and CBOM for firmware 2.4.0, with that release's notes
python -m sbom_tools.generate_sbom --version 2.4.0 \
    --manifest examples/components.yaml \
    --release-notes examples/releases/2.4.0.yaml --output output

# What changed since the release tagged v2.3.0 in git
python -m sbom_tools.compare git:v2.3.0 components.yaml

# Newer upstream releases, and known vulnerabilities (needs internet access)
python -m sbom_tools.check_upstream
python -m sbom_tools.check_vulns -o vulnerabilities.md

# Web UI on http://127.0.0.1:8765
python -m sbom_tools.ui --manifest examples/components.yaml
```

Everything works offline except the two online checks, which run only
when asked and send only package names, purls or CPEs.

Or run the UI in Docker: `docker compose up -d --build`, then open
port 8765. See [docs/docker.md](docs/docker.md).

The UI shows the kit's version in its header and under **About**. This
is version 1.2.0 (`sbom_tools/__init__.py`).

`pip install .` also installs the commands `sbom-review-report`,
`sbom-generate`, `sbom-compare`, `sbom-check-upstream`,
`sbom-check-vulns` and `sbom-ui`.

[`components.yaml`](components.yaml) at the root lists this kit's own
dependencies. CI generates its SBOM, CBOM and review report on every
push.

The example product is fictional. Its supplier, components, versions,
people, tickets and advisories are all made up for illustration. Its
generated outputs are in [`examples/output/`](examples/output/).

**With the other dev tools:** [devtools-installer](https://github.com/markbac/devtools-installer) installs and updates sbom-review-kit on a Windows dev PC, in WSL or in a Windows folder, together with groma, codelens, techwright and the rest.

## Documentation

| Document | What it covers |
|---|---|
| [User guide](docs/user-guide.md) | Installing, the `components.yaml` format, the commands, online checks, comparing releases, using it in CI |
| [Review process](docs/review-process.md) | How the periodic component review works, what is recorded, statuses and checks |
| [UI guide](docs/ui-guide.md) | The web UI, tab by tab, with screenshots: editing, the YAML tab, guided review, checks, changes and saved versions, reports, upload and download |
| [Report templates](docs/report-templates.md) | The PDF review report: logo, branding, writing your own template |
| [Worked example](docs/worked-example.md) | The example product's components, followed through to the review report, SBOM and CBOM |
| [Docker](docs/docker.md) | Running the UI in a container: settings, data folder, security |
| [Architecture](docs/architecture.md) | Modules, data flow, the UI server and its API |
| [Design](docs/design.md) | Design decisions and their reasons, limitations |

## Repository layout

```
sbom_tools/
  sections.py          finds the component sections in components.yaml
  component_review.py  review model, checks and Markdown report
  review_report.py     command line for the review report (Markdown, PDF, HTML)
  review_pdf.py        branded report: template rendering and PDF conversion
  templates/           default report template
  generate_sbom.py     SBOM + CBOM generator (command line too)
  compare.py           what changed between two releases
  check_upstream.py    newest upstream releases (GitHub, PyPI, npm)
  check_vulns.py       known vulnerabilities (OSV.dev, NVD) against the review log
  history.py           saved versions kept by the UI (--history)
  yaml_roundtrip.py    comment-preserving YAML editing for the UI
  ui.py, ui.html       web UI (stdlib HTTP server, no-build page)
  static/              YAML editor bundle (CodeMirror 6) and its licences
examples/
  components.yaml      fictional product used throughout the docs
  releases/2.4.0.yaml  release notes for one firmware version
  logo.png             fictional logo used by the example report
  output/              SBOM, CBOM and review report (Markdown and PDF) generated from it
components.yaml        this kit's own components, kept with its own tools
tools/editor/          how the YAML editor bundle is built (npm + esbuild)
Dockerfile, docker-compose.yml, docker/, .env.example
                       container image and compose file for the UI
docs/                  user guide, review process, UI guide, report
                       templates, worked example, Docker, architecture,
                       design
tests/                 pytest suite (python -m pytest)
```

## Tests

```bash
pip install -r requirements-dev.txt
python -m pytest
```

The browser tests (`tests/test_ui_browser.py`: the page in headless
Chromium) are skipped unless Playwright is installed:

```bash
pip install -r requirements-browser.txt
python -m playwright install chromium-headless-shell
python -m pytest
```

No test goes on the internet: the online checks get canned replies.
