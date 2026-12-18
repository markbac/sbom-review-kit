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
  asset.
- **Local web UI**: edit `components.yaml` without hand-editing YAML
  (comments and layout are kept), run a guided review one component at a
  time, and browse the SBOM and CBOM.

![Review tab of the UI](docs/images/ui-review-status.jpg)

## Quick start

Needs Python 3.10 or later.

```bash
pip install -r requirements.txt

# Review report for the example product (dates judged as at 2026-12-18)
python -m sbom_tools.review_report --manifest examples/components.yaml --today 2026-12-18

# SBOM and CBOM for firmware 2.4.0, with that release's notes
python -m sbom_tools.generate_sbom --version 2.4.0 \
    --manifest examples/components.yaml \
    --release-notes examples/releases/2.4.0.yaml --output output

# Web UI on http://127.0.0.1:8765
python -m sbom_tools.ui --manifest examples/components.yaml
```

`pip install .` also installs the commands `sbom-review-report`,
`sbom-generate` and `sbom-ui`.

[`components.yaml`](components.yaml) at the root lists this kit's own
dependencies. CI generates its SBOM, CBOM and review report on every
push.

The example product is fictional. Its supplier, components, versions,
people, tickets and advisories are all made up for illustration. Its
generated outputs are in [`examples/output/`](examples/output/).

## Documentation

| Document | What it covers |
|---|---|
| [User guide](docs/user-guide.md) | Installing, the `components.yaml` format, the three commands, using it in CI |
| [Review process](docs/review-process.md) | How the periodic component review works, what is recorded, statuses and checks |
| [UI guide](docs/ui-guide.md) | The web UI, tab by tab, with screenshots |
| [Worked example](docs/worked-example.md) | The example product's components, followed through to the review report, SBOM and CBOM |
| [Architecture](docs/architecture.md) | Modules, data flow, the UI server and its API |
| [Design](docs/design.md) | Design decisions and their reasons, limitations |

## Repository layout

```
sbom_tools/
  sections.py          finds the component sections in components.yaml
  component_review.py  review model, checks and Markdown report
  review_report.py     command line for the review report
  generate_sbom.py     SBOM + CBOM generator (command line too)
  yaml_roundtrip.py    comment-preserving YAML editing for the UI
  ui.py, ui.html       local web UI (stdlib HTTP server, no-build page)
examples/
  components.yaml      fictional product used throughout the docs
  releases/2.4.0.yaml  release notes for one firmware version
  output/              SBOM, CBOM and review report generated from it
components.yaml        this kit's own components, kept with its own tools
docs/                  user guide, review process, UI guide, worked
                       example, architecture, design
tests/                 pytest suite (python -m pytest)
```

## Tests

```bash
pip install -r requirements-dev.txt
python -m pytest
```
