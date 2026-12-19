# User guide

This guide covers installing the kit, writing `components.yaml`, and the
commands: the review report, the SBOM and CBOM, comparing releases, the
online checks and the web UI. The review itself is described in
[review-process.md](review-process.md) and the web UI in
[ui-guide.md](ui-guide.md).

- [Install](#install)
- [Where to start](#where-to-start)
- [components.yaml](#componentsyaml)
- [Commands](#commands)
  - [Compare two releases](#compare-two-releases)
  - [Online checks](#online-checks)
- [Using it in CI](#using-it-in-ci)
- [Troubleshooting](#troubleshooting)

## Install

Python 3.10 or later.

```bash
pip install -r requirements.txt          # to use the tools
pip install -r requirements-pdf.txt      # also PDF review reports
pip install -r requirements-dev.txt      # also to run the tests
pip install -r requirements-browser.txt  # also the browser tests (then: python -m playwright install chromium-headless-shell)
pip install .                            # optional: adds the sbom-* commands
```

Dependencies: PyYAML (reading), ruamel.yaml (comment-preserving writes
from the UI), cyclonedx-python-lib with its json-validation extra
(schema validation of every document written) and Jinja2 (report
template). PDF output also needs xhtml2pdf. The online checks use only
the standard library.

## Where to start

Two `components.yaml` files come with the kit:

- [`examples/components.yaml`](../examples/components.yaml) is a
  fictional product that uses every feature. Copy it into your product's
  repository as a starting point. [worked-example.md](worked-example.md)
  walks through it.
- [`components.yaml`](../components.yaml) at the repository root lists
  this kit's own components, kept with its own tools.

Every command reads `./components.yaml` unless you pass `--manifest`. So
keep the file at the root of the product repository and run the commands
from there.

## components.yaml

The file has four kinds of top-level key:

| Key | Purpose |
|---|---|
| `metadata` | Document settings: `project`, `supplier`, `property_namespace`, `review_interval_months`, `report` (PDF branding, see [report-templates.md](report-templates.md)) |
| `product` | The product the SBOM describes: `name`, `version`, `type`, `supplier`, `description`, `copyright`, `cpe` |
| `structure` | Optional: assemblies the components sit in |
| `cryptographic_assets` | Optional: the crypto inventory that becomes the CBOM |
| *anything else* | A **component section** |

### Component sections

Any other top-level key is a component section, in one of two shapes:

```yaml
radio_firmware:              # a list of components
  - name: "Example LTE-M Module Firmware"
    version: "R1.4"

application_firmware:        # a mapping of lists
  first_party:
    - name: "Sensor Application"
  third_party:
    - name: "ExampleRTOS"
      version: "1.2.0"
```

Section names are up to you. Each section becomes a group in the SBOM
(`cdx:group`), labelled from its path, e.g. *Application Firmware
(Third-party)*. A list under a key called **`first_party`** is your own
code. It is left out of the review, and a first-party component with no
`version` takes the product version. Every other section is treated as
third-party and gets reviewed.

### Component fields

| Field | SBOM output | Notes |
|---|---|---|
| `name` | `name` | Required |
| `version` | `version` | `unknown` if missing (warned about) |
| `type` | `type` | CycloneDX type: `library`, `framework`, `firmware`, `operating-system`, `application`, `platform`, `device`, … `toolchain` is written as `application` with `<ns>:role: toolchain` |
| `supplier`, `supplier_url` | `supplier.name`, website reference | |
| `spdx_expression` | `licenses` | A single SPDX id (`MIT`) or an expression (`MIT OR Apache-2.0`) |
| `license` | `licenses[].license.name` | Used when there is no `spdx_expression` |
| `purl`, `cpe` | `purl`, `cpe` | Also how the online checks find a component: a package purl (`pkg:pypi/…`, `pkg:npm/…`) for OSV.dev and releases, a `cpe` for the NVD |
| `upstream` | `vcs` reference (GitHub) | Where to look for newer releases; see [Online checks](#online-checks) |
| `description` | `description` | |
| `location` | `<ns>:location` property | Where it lives in your repository |
| `review` | `<ns>:review:*` properties; `review.vulnerabilities` → `vulnerabilities` (VEX) | Third-party components; see [review-process.md](review-process.md) |
| `crypto` | CBOM entries | Optional per-component crypto list (see `generate_sbom.py`) |

Other keys are kept in the file but not written to the SBOM.

`<ns>` is `metadata.property_namespace` (default `local`). Choose a short
name for your organisation or product so the SBOM's custom properties
can't clash with anyone else's. The `cdx:` namespace is reserved by
CycloneDX.

### Assemblies (`structure`)

```yaml
structure:
  - id: main-mcu
    name: "Main MCU"
    type: device
  - id: application
    name: "Application Firmware"
    type: firmware
    parent: main-mcu
    sections: [application_firmware.first_party, application_firmware.third_party]
```

Each assembly lists the sections inside it and, optionally, its
`parent`. By default the SBOM stays a flat list and records containment
as `dependsOn`, which most viewers display. With `--nested`, components
sit inside their assemblies as CycloneDX nested `components`.

### Cryptographic assets

```yaml
cryptographic_assets:
  algorithms:        # primitive, curve, mode, key_size_bits / digest_size_bits
  protocols:         # protocol_type (tls, ssh, ipsec, ...; dtls -> tls), version
  certificates:      # signature_algorithm, subject_common_name_format
  related_material:  # material_type (private-key, public-key, ...), algorithm_ref
  non_cryptographic_integrity_checks:   # e.g. CRCs: documented, not in the CBOM
```

Each entry's `usage` becomes its description and `location` its
evidence. Any other key becomes a `<ns>:<key>` property. `provided_by`
names the component (or a list of components) that implements the
asset. Entries without it are attached to the product. `used_by` (a
name or a list, optional) names the components that rely on the asset;
each gets a CycloneDX `dependsOn` on it, and the UI shows it under
"Used by". The same `used_by` key works on a component's own `crypto`
entries. Shorthand
primitive names are mapped to CycloneDX values: `key-agreement` becomes
`key-agree`, `aead` becomes `ae`, and `cipher` becomes `block-cipher`.
See [worked-example.md](worked-example.md#the-cbom) for the output.

### Release notes for a firmware version

`releases/<version>.yaml` (or `--release-notes <file>`) becomes the
product's CycloneDX `releaseNotes`. The format is in
[`examples/releases/2.4.0.yaml`](../examples/releases/2.4.0.yaml): `type`,
`title`, `description`, `tags`, `resolves` (issues fixed) and `notes`.
These are notes on **your** release. Notes on the components' upstream
releases go in each component's review log.

## Commands

### Review report

```bash
python -m sbom_tools.review_report [--manifest components.yaml] [-o review.md] [--today YYYY-MM-DD] [--strict]
       [--pdf review.pdf] [--html review.html] [--template FILE] [--reviewer NAME]
```

Writes the Markdown report (to stdout without `-o`). The report has
these sections: warnings, review status, planned upgrades, review
history, and every release assessment with its reason. Each issue is
also printed to stderr. `--strict` exits with status 1 if there are any
issues. `--today` judges due dates as at another day, for reproducible
output.

`--pdf` and `--html` also write the branded report, with your logo and
template (see [report-templates.md](report-templates.md)). `--reviewer`
is shown as *prepared by* in every format; the date and time the report
was generated are always shown.

### SBOM and CBOM

```bash
python -m sbom_tools.generate_sbom --version 2.4.0 [--manifest components.yaml] [--output output]
       [--release-notes FILE | --no-release-notes] [--sbom-only | --cbom-only]
       [--nested] [--fail-unknown-versions]
```

Writes `sbom-<version>.cdx.json` and `cbom-<version>.cdx.json`. Each is
validated against the CycloneDX 1.6 schema first, and an invalid
document is not written: the command prints the error and exits with
status 1. `--fail-unknown-versions` stops if any third-party component
has no version.

### Compare two releases

```bash
python -m sbom_tools.compare OLD NEW [--cbom] [-o changes.md] [--json] [--fail-on-change]
```

`OLD` and `NEW` are each a `components.yaml`, a CycloneDX `.cdx.json`
(an SBOM or CBOM from an earlier release), or `git:<ref>[:<path>]` for
the file as it was at a git tag or commit (`git:v2.3.0`,
`git:v2.3.0:firmware/components.yaml`). The report lists components
added, removed and changed (version, licence, supplier, purl, CPE),
and for each version change the decision, ticket and reason recorded
for the new version. A new third-party version with no decision is
called out. `--cbom` compares the crypto assets instead, field by field.
`--fail-on-change` exits 1 if anything changed.

### Online checks

Both need internet access, run only when asked, and send only each
component's upstream name, purl or CPE.

```bash
python -m sbom_tools.check_upstream [--manifest components.yaml] [--component NAME] [--write] [--json]
python -m sbom_tools.check_vulns [--manifest components.yaml] [--component NAME] [-o vulns.md] [--no-nvd] [--strict] [--json]
```

**`check_upstream`** shows, for each third-party component, the newest
upstream release, how many releases are newer than the one shipped, and
which of those the review log hasn't assessed yet. `--write` records the
newest as `review.latest_available` (comments kept). It finds a
component's releases from its `upstream` key, or failing that from a
`pkg:pypi`, `pkg:npm` or `pkg:github` purl:

```yaml
upstream:
  github: "Mbed-TLS/mbedtls"     # GitHub releases (or tags if there are none)
  tag_prefix: "mbedtls-"         # text before the version in the tag name
  track: "3.6"                   # optional: only this release line (an LTS branch)
  include_prereleases: false     # default
# or  pypi: "PyYAML"   npm: "codemirror"   url: "https://..." (a page to check by hand)
```

Set `GITHUB_TOKEN` to raise GitHub's limit of 60 lookups an hour.

**`check_vulns`** looks up known vulnerabilities in the versions
shipped: OSV.dev for package purls (PyPI, npm, Maven, Go, Cargo, NuGet
and others), and the NIST NVD for components with a `cpe`. Generic purls
are never sent. Embedded C libraries usually have no package purl, so
give them a CPE (`cpe:2.3:a:arm:mbed_tls:3.6.0:*:*:*:*:*:*:*`; search
for the right vendor and product names at nvd.nist.gov). Each finding
is checked against the review log; it counts as handled when its id (or
an alias, such as the CVE of a GitHub advisory) is in an assessed
release's `security` list or in the component's triage list:

```yaml
review:
  vulnerabilities:
    - id: "CVE-2025-27810"
      state: not_affected        # not_affected | affected | fixed | under_investigation
      justification: code_not_reachable   # optional, CycloneDX value
      note: "Only the DTLS server is affected; we are a client."
```

The SBOM carries these as CycloneDX `vulnerabilities` with an analysis
(a VEX statement), so scanners and Dependency-Track can see what was
assessed. `--strict` exits 1 if any finding isn't handled. Without an
`NVD_API_KEY` the NVD allows five requests in 30 seconds, so CPE lookups
are spaced out; `--no-nvd` skips them.

### Web UI

```bash
python -m sbom_tools.ui [--manifest components.yaml] [--port 8765] [--no-browser]
       [--host 127.0.0.1] [--allowed-hosts NAME,NAME]
       [--history] [--history-dir DIR] [--history-keep N]
```

Serves the editor on `http://127.0.0.1:8765` (this machine only) and
opens the browser. See [ui-guide.md](ui-guide.md).

`--history` keeps a copy of every saved version (in `.history/` beside
the file, or `--history-dir`; the newest 500, or `--history-keep`) and
shows them on the UI's **Changes** tab. It is off by default because a
`components.yaml` in git already has its history; the Docker image turns
it on (`SBOM_UI_HISTORY=1`).

To use it from other machines, `--host 0.0.0.0` listens on every
interface and `--allowed-hosts` lists the names or addresses people will
type into the browser (any other name is refused, see
[design.md](design.md#web-ui-security)). There is no login, so do this
only on a network you trust. Each option can also come from the
environment: `SBOM_MANIFEST`, `SBOM_UI_HOST`, `SBOM_UI_PORT`,
`SBOM_UI_ALLOWED_HOSTS`, `SBOM_UI_HISTORY`, `SBOM_UI_HISTORY_DIR`,
`SBOM_UI_HISTORY_KEEP`. The Docker image sets them; see
[docker.md](docker.md).

## Using it in CI

A typical release pipeline step:

```bash
python -m sbom_tools.review_report -o review.md --pdf review.pdf --strict   # block on review issues
python -m sbom_tools.generate_sbom --version "$VERSION" --fail-unknown-versions
```

Publish `review.md` or `review.pdf`, `sbom-$VERSION.cdx.json` and `cbom-$VERSION.cdx.json`
with the release. To publish what changed since the last release, and
any known vulnerabilities not yet assessed:

```bash
python -m sbom_tools.compare "git:$PREVIOUS_TAG" components.yaml -o changes.md
python -m sbom_tools.check_vulns -o vulnerabilities.md --strict   # needs internet access
```
 If an overdue review shouldn't block a build, drop
`--strict` and keep the report as an artifact. The issues still show in
the log.

## Troubleshooting

| Symptom | Cause |
|---|---|
| `SBOM failed CycloneDX 1.6 validation` | A field has a value CycloneDX doesn't allow, often a component `type` or a licence id that isn't on the SPDX list. Put non-SPDX licences in `license` instead of `spdx_expression`. |
| `provided_by 'X' matches no component name` | Spelling must match a component's `name` exactly. The asset falls back to the product. |
| `used_by 'X' matches no component name` | As above; that link is left out. |
| A component is missing from the review | It sits under a `first_party` key, or its section isn't a list of mappings with a `name`. |
| `PDF output needs xhtml2pdf` | `pip install -r requirements-pdf.txt` |
| `report logo not found` | `metadata.report.logo` is relative to `components.yaml`. The command line stops; the UI makes the report without the logo and says so |
| `403 unexpected Host header` in the browser | The UI was opened by a name or address not given with `--allowed-hosts` (`SBOM_ALLOWED_HOSTS` in Docker) |
| Logo upload refused | It must be a PNG, JPEG or GIF of 2 MB or less |
| `rate limited` from an online check | GitHub allows 60 lookups an hour without `GITHUB_TOKEN`; the NVD 5 in 30 seconds without `NVD_API_KEY`. Try later or set the token |
| `no upstream source` | The component has no `upstream` key and no `pkg:pypi`, `pkg:npm` or `pkg:github` purl |
| `not looked up: no … purl and no cpe` | Add a `cpe` (or a package purl) to check the component for known vulnerabilities |
| `no connection` from an online check | No internet access, or a proxy is needed: the checks honour `HTTPS_PROXY` |
| UI says the file changed on disk | Someone (or git) changed `components.yaml` since the UI loaded it. Reload, then make your edits again. |
