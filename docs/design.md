# Design

Why the kit works the way it does, and what it deliberately leaves out.

## Goals

1. **Every version decision is recorded.** For each third-party
   component you can see what it ships, what upstream released, what was
   decided about each release, and why.
2. **Reviews are periodic and their timing shows.** When a review was
   due, when it took place and who held it are all recorded.
3. **One source of truth.** The component list, review log and crypto
   inventory live in one reviewable text file in version control. The
   SBOM, CBOM and report are generated from it, never edited by hand.
4. **Standard output.** CycloneDX 1.6, validated, readable by any SBOM
   tool.
5. **Easy to adopt.** No database or account. The UI is optional; it
   runs locally, or in Docker as a small service for a team on a trusted
   network.

## Decisions

### The review log lives in `components.yaml`, next to the component

*Alternatives considered:* a separate review database or spreadsheet; a
ticket per review; storing the log in the SBOM.

A version change and the decision behind it belong together. If the log
sits beside the `version` field, one commit changes both, and code review
sees the decision with the change. Git history becomes the audit trail.
Separate tools drift apart from the code, and a ticket system isn't
available to someone reading the repository later.

The SBOM is generated once per release, so it is a snapshot. It carries
a summary of the review (see below), not the log itself.

### Releases are assessed individually, not just versions compared

*Alternative:* record only "reviewed on date X, stayed on 1.1.1".

The useful question is why each release was or wasn't taken. Skipping
1.1.2 because its fixes are for another CPU is a different decision from
skipping it because nobody looked. One entry per upstream release, each
with a required rationale, makes that difference visible. A release
taken in later counts too: adopting 1.2.0 takes in 1.1.2 and 1.1.3.

### Three decisions: adopt, skip, defer

`adopt` and `skip` close a release. `defer` is an explicit "not decided
yet" that stays an issue until a later release is adopted, so it can't
quietly become permanent. More states, such as "rejected" or
"investigating", would add little and split the reporting.

`adopted_in` separates **decided** from **shipped**. An adopt with no
`adopted_in` is a planned upgrade and appears in the report's *Planned
Upgrades* table. Once set, the check that the shipped version matches the
last adoption takes over.

### Review history records `held` and `due` separately

*Alternative:* a single `last_reviewed` date.

A single date can't show whether reviews happen on time, and it is
overwritten each time. A list of events keeps every review. `due` is
optional: it defaults to the previous `held` plus the interval, so in
the normal case you write only one date. The older single
`last_reviewed` field is still read when there is no history, so older
files keep working. If both are present and disagree, that is reported.

### Month arithmetic clamps to the end of the month

Adding 6 months to 31 August gives 28 February (29 in a leap year), not
an error and not a date in March. Reviews are monthly-ish commitments,
so staying in the right month matters more than the day.

### Due soon is 30 days

That is long enough to schedule a review meeting, and short enough that
most components are *Current* most of the time. It is a constant
(`DUE_SOON_DAYS`) if a team wants another value.

### Issues are reported, not raised

The checks return a list of plain-English issues instead of failing.
Real component lists are always slightly incomplete, and a report that
refuses to render is no use. Whether issues block a release is a policy
choice for the caller: `--strict` in CI.

### First-party code is found by a `first_party` key

*Alternative:* a flag on each component, or a configured list of
sections.

Grouping first-party and third-party code under one section is already
the natural way to write the file. A key name avoids per-component
boilerplate and needs no configuration. First-party components have no
upstream to review, and if they have no `version` they take the product
version.

### Any section name works

Different products split their components differently: firmware images,
processors, services, containers. Section discovery has one rule (see
[architecture.md](architecture.md#section-discovery-sectionspy)), so no
code or config change is needed to add a section. The UI asks the
server which sections are reviewable, rather than keeping its own list.

### SBOM: a summary of the review as namespaced properties

CycloneDX has no standard field for "review state of a component", so
the SBOM uses `properties`. They go in a configurable namespace
(`metadata.property_namespace`, default `local`) because `cdx:` is
reserved by CycloneDX, and a fixed organisation prefix would be wrong
for everyone else. What goes in is chosen for someone reading only the
SBOM: when the component was last and next reviewed, by whom, the
decision and rationale for the shipped version, and every version that
was assessed. The full history stays in the YAML and the report. The
shipped release's notes link is a standard `release-notes` external
reference, which tools already understand.

### CBOM from an inventory, linked with `provides`

Cryptography is usually listed by what the product does (sign images,
secure TLS), not by library. So the CBOM is built mainly from a
`cryptographic_assets` inventory. `provided_by` links each asset to the
component(s) that implement it, using CycloneDX `dependencies[].provides`,
which is what the standard defines for this. `used_by` gives the other
direction, the components that rely on an asset, as `dependsOn` from the
component to the asset. Unlinked assets hang off
the product so that nothing is lost. A name that doesn't match any
component is a warning, not an error. Non-cryptographic checks such as
CRCs can be listed for completeness, but they are kept out of the CBOM
so it isn't overstated.

The inventory accepts common shorthand (`key-agreement`, `aead`, `dtls`)
and maps it onto CycloneDX's enumerations. DTLS has no protocol type of
its own, so it is written as `tls` with a property recording `dtls`.

### Validate before writing

Each document is checked against the CycloneDX 1.6 JSON schema before
it is written. An invalid SBOM is worse than none: downstream tools may
silently drop parts of it. The UI shows the same validation result.

### Stable `bom-ref`s

References come from section and name (`bootloader-third-party-exampleboot`),
not random IDs. They match between the SBOM and CBOM and from one
release to the next, so documents can be compared and cross-referenced.

### Assemblies flat by default

The CycloneDX way to express containment is nested `components`, but
many viewers only show the top level. The default is a flat list, with
containment written as `dependsOn` so trees still display. `--nested`
gives the strict form.

### Editing YAML without destroying it

The file is written by people and contains comments that explain things.
A UI that reformats the whole file on save would ruin it, and every diff
would touch every line. The UI therefore:

- loads the file with ruamel.yaml's round-trip loader (comments, order,
  quoting);
- sends the browser plain JSON, so the page needs no YAML handling;
- on save, **merges** the edited JSON back into the loaded tree,
  touching only values that differ and adding or removing keys and list
  items as needed;
- moves trailing comments when keys are appended, so a section's banner
  comment stays above the section it introduces;
- writes ISO date strings as YAML dates, and quotes strings that YAML
  would otherwise read as something else (`"2.10"`, `"yes"`).

An unchanged save is byte-identical, and the tests check this.

The **YAML tab** goes the other way: it shows the document as it would
be saved (the edited JSON merged into the file's text) and parses the
text the user types with the same loader. Applied text becomes the base
for the next save, so comments typed there are kept too. A parse error
leaves the other tabs on the last good document.

### Uploads stay in the browser; outputs are made from what is on screen

An uploaded `components.yaml` is parsed by the server (so a bad file is
rejected with a clear error) but not stored: it becomes the page's
unsaved document, with its original text kept for comment-preserving
output. Reviewing it, generating its SBOM and CBOM and downloading them
touches nothing on the server. Only Save replaces the server's file,
after a confirmation, with the usual backup.

Every download (YAML, SBOM, CBOM, Markdown, PDF or ZIP) is built from
the document the page sends, including unsaved edits, so what you
download is what you are looking at. An invalid SBOM or CBOM is refused
rather than downloaded. A logo or template named in the file but
missing on the server is left out with a note (in the ZIP as
`NOTES.txt`), because an uploaded file often refers to a logo on
someone else's disk; the command line keeps treating that as an error.

### A report always says who prepared it and when

A review report is evidence, so the UI won't produce one without a
*prepared by* name, and every report (PDF, HTML and Markdown) carries
its generation date and time as well as the date the status is judged
at. The name is remembered in the browser for next time; it is not an
identity check (there is no login).

The logo can be uploaded from the same dialog. It is stored under a
fixed name (`report-logo.*`) beside `components.yaml` and checked to be
a PNG, JPEG or GIF by its first bytes. A fixed name means a request can
never choose where a file is written.

### SBOM and CBOM as a tree in the UI

The documents are flat lists with `dependencies`, which is accurate
but hard to read. The UI rebuilds the hierarchy from them: the product,
assemblies (`dependsOn`), components, and in the CBOM the assets each
component provides (`provides`) and uses (`dependsOn` on a crypto
asset). An asset with two providers appears under both. The tree is
only a view: the files are unchanged, and a filter or the **List**
button gives the flat list.

### Optimistic concurrency, plus a backup

The page sends the hash of the file as it loaded it. The server refuses
to save if the file changed since: someone else edited it, or a
`git pull` happened. The other option, last write wins, would silently
lose someone's work. Each save also keeps the previous file as
`components.yaml.bak`.

### Web UI security

The UI can write a file in your repository, so it is locked down even
when it only runs on your own machine:

- it listens on 127.0.0.1 only, unless started with `--host` (as in
  Docker), which prints a warning that there is no login;
- it writes only the manifest it was started with, its `.bak`, and the
  report logo under a fixed name beside it: no paths are accepted from
  requests;
- requests are limited to 10 MB and logos to 2 MB;
- POSTs must be `application/json`. A web form from another site can't
  send that type, and a script can't send it to another origin without
  a CORS preflight, which the server never approves;
- the `Host` header must be `127.0.0.1`, `localhost` or a name given with `--allowed-hosts`.
  This defeats DNS rebinding, where a hostile site points its own name
  at the server; the port is not compared, because Docker publishes it on another one;
- the page loads no external scripts, fonts or styles.

There is no login. Locally it is a single-user tool. Served with
`--host` or in Docker, anyone who can reach the port can read and change
the file, so it belongs on a trusted network only, or behind a reverse
proxy that does authentication. The Docker container also runs as a
non-root user with a read-only filesystem and no capabilities, so only
its data folder can be written.

### Report: an HTML template converted to PDF in Python

*Alternatives considered:* drawing the PDF in code (ReportLab), printing
from a headless browser, or WeasyPrint.

People who want their own branding know HTML and CSS far better than a
PDF drawing API. So the layout is a Jinja2 HTML template, and anyone can
copy and change it without touching Python. xhtml2pdf converts it in
pure Python. That works the same on Windows, Linux and CI, with no
browser and no GTK or Cairo libraries to install. The cost is a limited
CSS subset (tables for layout, no flexbox), which a report doesn't
really need.

The PDF library is optional (`requirements-pdf.txt`), because it pulls
in several packages that someone who only wants SBOMs doesn't need.
HTML output needs only Jinja2.

The logo is embedded as a `data:` URI, so one rendered HTML document
works both as the browser preview and as the PDF input, and paths from
the template can't reach files outside `components.yaml`'s folder.
Template output is HTML-escaped, so text in the component file can't
inject markup into the report.

A *PDF of this review* is the same template restricted to the
components completed in a guided review. That gives a per-meeting
record without a second template.

### No build step and no framework in the UI, with one bundled editor

One HTML file with vanilla JavaScript means nothing to install, nothing
to keep updated, no supply chain for a tool whose purpose is supply-chain
hygiene, and it works offline. The UI is small enough that a framework
would add more than it saves.

The one exception is the YAML tab's editor. A code editor (colouring,
line numbers, folding, search, undo) is a lot to write well, and
CodeMirror 6 is the standard one. It is bundled, not fetched:
`tools/editor/` pins the versions with a lockfile and builds one file,
`sbom_tools/static/yaml-editor.js`, which is committed with its licence
notices and served by the UI itself, so the page still loads nothing
from other sites and needs no Node.js to run. The bundle is listed and
reviewed in the kit's own `components.yaml` like any other component.
It is optional: if it is missing or fails to load, the tab falls back to
a plain text box with the same behaviour. Its URL carries the kit
version, so an upgrade isn't hidden by the browser cache.

## Limitations

- **Upstream releases are entered by hand.** The kit doesn't query
  package registries or vulnerability databases. Many embedded
  components have no feed to query, and the assessment needs a person.
  `latest_available` and the release entries are recorded by the
  reviewer.
- **No vulnerability matching.** The `security` field records what an
  upstream release fixes; it isn't checked against a CVE feed. Use a
  dedicated scanner on the generated SBOM for that.
- **Transitive dependencies** are whatever you list. Nothing is
  discovered from package manifests.
- **Single file.** One `components.yaml` per product. Several products
  sharing components each record their own reviews.
- **The UI edits the file it was started with.** It isn't a
  multi-user service. Concurrent edits are detected, not merged.
- **Saving can drop blank lines** in some layouts, such as directly
  after a folded (`>`) block, when keys are added. The content is
  unaffected.
