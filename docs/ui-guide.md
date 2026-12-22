# UI guide

The web UI edits `components.yaml`, runs the component review and shows
the SBOM and CBOM. It runs on your own machine, or as a shared service
in Docker ([docker.md](docker.md)). The page loads no external scripts.

```bash
python -m sbom_tools.ui --manifest examples/components.yaml
```

This opens `http://127.0.0.1:8765` in your browser. Options:
`--port 8765`, `--no-browser`, `--history` to keep every saved version
(see [Changes tab](#changes-tab)), and `--host` / `--allowed-hosts` to
serve it to other machines (there is no login). To run it as a service, see
[docker.md](docker.md). Stop it with Ctrl+C. The screenshots
below use the example product, as at 2026-12-18.

The header shows the kit's version and the file being edited, with
these buttons:

- **Upload…** and **Download ▾**: see [Upload and download](#upload-and-download).
- **Help** (or **F1**): how to use the page, including a step-by-step
  guide to doing a review.
- **Reload** throws away unsaved edits and re-reads the file.
- **Save** (or **Ctrl+S**) writes your edits to the file.
- **◐** (Appearance): light or dark (or as the computer is set), the
  colour and the spacing. The choice is kept in this browser.
- The **Neutralino mark** at the top right: About, with the version and
  its date, a Help button, and *More about this app*: the file open,
  what goes online and who can edit.

The page uses the Neutralino UI kit, the look shared by the author's
apps. On a phone the views are behind **☰**, Download is an icon, and
Upload and Reload are left out.

There are seven tabs: Components, Review, SBOM, CBOM, YAML, Checks and
Changes.

The UI saves nothing until you press Save. While there are unsaved
edits the header shows *Unsaved changes*, and the browser warns before
you close the tab. The Review, SBOM and CBOM tabs always use your
current edits, saved or not.

## Components tab

![Components tab, editing ExampleRTOS](images/ui-components.jpg)

**Left: the component tree.** Every section of `components.yaml` is
listed: `metadata`, `product`, each component section, and the
crypto inventory lists. The UI finds them in the file, so your own
section names work without any setup. Type in the filter box to narrow
the tree. **+ Add** adds an entry to a section. A new component starts
from a template with the usual fields.

The dot beside each third-party component shows its review status:

| Dot | Status |
|---|---|
| green | Current |
| amber | Due soon |
| red | Overdue |
| grey | Never reviewed |

Hover over a dot to see the status and how many issues the component
has.

**Right: the editor.** It shows every field of the selected entry, as
text boxes, lists or nested groups. You can add or remove fields. Use
the ↑ ↓ buttons to move the entry within its section, and **Duplicate**
or **Delete** to copy or remove it.

**The review card** shows for third-party components. It contains:

- the status badge, the last and next review dates, and any issues, as
  you edit;
- **Latest available upstream**, the **next review** date (leave it
  blank to use last review + interval) and **notes**;
- **Reviews held**: one row per review. **+ Record a review held
  today** adds a row.
- **Upstream release assessments**, oldest first. Each has a decision
  (adopt / skip / defer), a rationale, ticket, *adopted in* release,
  changes, security fixes and a release-notes link. A badge shows
  whether it shipped (*adopted in firmware 2.0.0*) or is still
  *planned*.

A component that isn't tracked yet shows **Start review tracking**. This
records the shipped version as the baseline (see
[review-process.md](review-process.md#starting-to-track-a-component)).

When you save, the UI changes only the values you edited. Comments,
blank lines, key order and quoting stay as they were, so the git diff
shows just your change. A copy of the previous file is kept as
`components.yaml.bak`. If the file changed on disk since you loaded it
(say, after a `git pull`), the save is refused rather than overwriting
those changes. Reload and make your edits again.

## Review tab

![Review tab with ExampleTLS expanded](images/ui-review-status.jpg)

The top of the tab starts a **guided review** (below), and has the
**PDF report** button (see [Review report (PDF)](#review-report-pdf)).
Under it:

- **Totals**: how many components are current, due soon, overdue or
  never reviewed, and the number of open issues.
- **Status table**: one row per third-party component, with the version
  shipped, the latest available, the last and next review, status and
  issue count. Click a row to see its issues, the reviews held and the
  release assessments, as for ExampleTLS above: the 3.6.1 upgrade is
  planned (SENS-142) and 3.7.0 is deferred.
- **Review** starts a guided review of that one component. **Edit**
  opens it in the Components tab.

The checks are the ones the review report makes
(`python -m sbom_tools.review_report`).

### Guided review: one component at a time

Enter your name or initials, choose **Components due, overdue or never
reviewed** (or all components) and press **Start review**. The UI then
takes the components one at a time:

![Guided review, steps 1 and 2](images/ui-guided-review-1.jpg)

The header shows your progress (*Reviewing 1 of 4*) and the **PDF of
this review** button. Each component in the review has a chip; click one
to jump to it. **Previous** and
**Skip** move between components. **Finish** ends the review.

The component card shows what ships and its current status and issues.
**Edit all fields** opens the full editor.

1. **Check upstream.** Enter the newest release the supplier has
   published. Previously assessed releases are listed underneath for
   context. In the screenshot, entering 2.2.0 for ExampleNet IP Stack
   and assessing it cleared the *2.2.0 has not been assessed* issue.

   **Look up upstream releases and known vulnerabilities** does the
   looking for a component with an upstream source (see
   [Checks tab](#checks-tab)). It shows the newest release with a button
   to record it, every release newer than the one shipped (each linked
   to its notes) with **+ Assess the N not yet assessed**, which adds an
   assessment for each with its release date and notes link filled in,
   and any known vulnerabilities in the shipped version.

   ![Look up in a guided review](images/ui-lookup.jpg)
2. **Assess new releases.** Press **+ Assess a release** for each new
   release, then fill in the decision and rationale. The assessed date
   and assessor are filled in for you.

![Guided review, steps 2 and 3](images/ui-guided-review-2.jpg)

3. **Complete the review.** This adds a *Reviews held* entry: held
   today, the due date it was meant to meet, your name, and the outcome.
   If you leave the outcome blank, a suggestion such as *Assessed 2.2.0
   (skip)* is used. **Complete and go to next component** moves on. If
   any release assessed today is missing a version, decision or
   rationale, you're asked to confirm first.

For a component that has never been reviewed, step 1 is **Start
tracking** instead, which records the baseline.

When you've been through the list, press **Save**. The whole review
lands in `components.yaml` as one change you can commit. Then press
**PDF of this review** to download the record of that review.

## Review report (PDF)

The Review tab has three report buttons:

| Button | Where | Covers |
|---|---|---|
| **PDF report (all components)** | Review tab | Every third-party component |
| **PDF of this review** | Guided review header | The components completed in this guided review, or the whole queue if none are completed yet |
| **Preview** | Next to either | The same report as HTML, in a new tab |

![Report details: prepared by, logo and generated time](images/ui-report-details.jpg)

Each opens **Report details** first: enter who prepared the report
(required; your name is remembered in this browser) and, if you like,
upload or remove the logo. The logo is stored on the server beside
`components.yaml`; Save to keep the link to it in the file.

The PDF is named `component-review-<product>-<date>.pdf`. It uses your
current edits, including unsaved ones. The cover shows who prepared it
and when it was generated, and every page footer repeats the generated
date and time.

![First page of the PDF report](images/report-pdf-page1.png)

The logo, title, colours, classification and footer come from
`metadata.report` in `components.yaml`, and the layout from a template
you can replace. See [report-templates.md](report-templates.md). PDF
output needs `pip install -r requirements-pdf.txt`. Without it, the UI
says so when you press the button, and Preview still works.

## SBOM tab

![SBOM tab with ExampleRTOS selected](images/ui-sbom.jpg)

- **Version** is the firmware version stamped on the document.
  **Nested assemblies** uses nested components instead of a flat list
  (see the [user guide](user-guide.md#assemblies-structure)).
- **Generate from current edits** builds the SBOM from what is in the
  editor, including unsaved edits, and validates it against CycloneDX
  1.6. The banner shows whether it's valid. If it isn't, it shows the
  schema error.
- **Open a .cdx.json file…** views any CycloneDX file, e.g. one from
  an earlier release or another tool. **Download JSON** saves the
  document you're viewing.

**Tree** (the default) shows the product, its assemblies and the
components in each, indented; **List** shows every entry flat. Typing
in the filter always gives a flat list of matches.

The summary shows the product, component count, spec version and how
many components have no known version. Click a row for its details:
identifiers, licence, links (website, and the shipped release's notes)
and every property, including the `review:` summary. *Whole document as
JSON* shows the raw document.

## CBOM tab

![CBOM tab with SHA-256 selected](images/ui-cbom.jpg)

This tab works like the SBOM tab, for the cryptography bill of
materials. In **Tree** view the product, its assemblies and the
components that provide or use crypto are shown as a hierarchy. Under
each component are the assets it provides (↳) and the assets it uses
(⇢, marked *uses*), so an asset can appear in more than one place.
**List** shows the components and then the assets. For each asset the
table shows: its type (algorithm, protocol, certificate, related crypto
material), primitive or material type, curve or parameters, mode,
functions, and **Provided by**: the component or components that
implement it, or *product* when nothing is named; and **Used by**: the
components that rely on it (`used_by` in the YAML). SHA-256 above is
provided by both the TLS library and the bootloader. Click a row for its
crypto properties and the raw JSON.

## YAML tab

The whole `components.yaml` as text, comments included, for changes
that are quicker to type than to click (or that the form editor doesn't
offer).

![YAML tab with a syntax error marked](images/ui-yaml.jpg)

The editor is [CodeMirror 6](https://codemirror.net/), bundled with the
kit: YAML colouring, line numbers, folding (the arrows in the gutter),
search and replace (Ctrl+F), undo, bracket matching and two-space
indentation. If the bundle isn't installed (`sbom_tools/static/` missing
from a custom install), the tab says *Basic editor* and uses a plain
text box with the same Apply, Revert and Save.

- **Apply** (Ctrl+Enter) checks the text and makes it the document the
  other tabs show. It is not written yet: **Save** (Ctrl+S, which
  applies first) writes the file, keeping the comments as typed.
- A mistake is reported with its line and column, marked in the editor
  (hover the marker for the message), and the other tabs keep the last
  good version. Fix it or press **Revert** before leaving the tab.
- Tab indents by two spaces (Shift+Tab outdents). Edits made in the
  other tabs show here the next time the tab is opened.

## Checks tab

Looks up, for every third-party component, the newest upstream release
and the known vulnerabilities in the version shipped, and compares them
with the review log. Nothing is looked up until you press a button, and
nothing in the file changes until you press a button under a result.

![Checks tab](images/ui-checks.jpg)

- **Check upstream releases** fills *Newest upstream* and *Not yet
  assessed* (releases newer than the shipped one with no assessment).
  A component is looked up by its `upstream` key (`github`, `pypi`,
  `npm`), or a `pkg:pypi`, `pkg:npm` or `pkg:github` purl. One with only
  `upstream: {url: …}` shows a link to check by hand; one with neither
  shows *no source*.
- **Check known vulnerabilities** asks OSV.dev about package purls and
  the NVD about CPEs. *Vulnerabilities* shows how many are known and
  how many the review log doesn't cover yet. **Skip CPE lookups** saves
  time: without an API key the NVD answers about one component every
  six seconds.
- Click a row for the details: buttons to record the newest release as
  *latest available* and to add the unassessed releases to the review
  log, and each vulnerability with its severity, the release that fixes
  it and its summary. **Record** a vulnerability as *not affected* (say
  why), *affected*, *fixed* or *under investigation*; it is kept in the
  component's `review.vulnerabilities` and written to the SBOM as VEX.
- **Download vulnerability report** saves the results as Markdown.
- **Review** starts a guided review of that component.

The server makes the requests, so it needs internet access; the page
itself still loads nothing from other sites. Only the upstream name,
purl or CPE is sent. Without internet access each row says *no
connection* and everything else works as before.

## Changes tab

![Changes tab](images/ui-changes.jpg)

**Compare two releases** shows what was added, removed or changed
between two versions of the component list: version changes with the
decision, ticket and reason recorded for the new version (*not recorded*
in red when a third-party upgrade has none), then additions, removals
and other changes (licence, supplier, purl, CPE). Each side can be this
file (with unsaved edits), a saved version, or a file from your
computer: a `components.yaml` or an SBOM (`.cdx.json`) from an earlier
release. Tick **Crypto assets (CBOM)** to compare the CBOMs instead;
crypto properties are compared field by field. **Download as Markdown**
saves the comparison.

**Saved versions** lists every save, newest first, with when, who (the
name entered for reviews and reports) and how many lines changed, when
the server keeps them (started with `--history`; the Docker image does).
**Changes** shows what that save changed, as a diff; **View** shows the
whole file as saved; **Restore…** opens it as unsaved edits, so you can
look and then **Save** to make it current, or **Reload** to go back.
The first save also keeps the file as it was before. Without
`--history` this card explains how to turn it on; when the file is in
git, git keeps its history anyway.

## Upload and download

The header has **Upload…** and **Download**, and shows the version of
the kit.

- **Upload…** opens a `components.yaml` from your computer. Nothing on
  the server changes: the file is shown as unsaved edits, so you can
  look at the review, generate the SBOM and CBOM and download the
  outputs. **Save** replaces the server's file with it (after asking,
  and keeping a `.bak`), keeping the uploaded file's comments.
  **Reload** goes back to the server's file.
- **Download** gives, from what is on screen (unsaved edits included):
  the YAML, the SBOM, the CBOM, the review report as PDF or Markdown,
  or **Everything** in one ZIP. The SBOM and CBOM use the product's
  version. If the YAML names a logo or report template the server
  doesn't have (common with an uploaded file), the report is made
  without it and a note says so; in the ZIP the note is `NOTES.txt`.
- Every report (PDF, Preview, and the PDF, Markdown and ZIP downloads)
  first asks for **Report details**: who prepared it (required, and
  remembered in the browser) and the **logo**. **Upload logo…** takes a
  PNG, JPEG or GIF of up to 2 MB, stores it beside `components.yaml` as
  `report-logo.png` (the previous one kept as `.bak`) and points
  `metadata.report.logo` at it; Save to keep that. **Remove** reports
  without a logo. The report shows who prepared it and when it was
  generated on the cover and in every page footer; the Markdown report
  has the same line under its heading.
- **Help** (or F1) is a short version of this guide, with a step-by-step
  guide to doing a review; **About** shows the
  version and the file being edited.

## Security

The server listens on 127.0.0.1 only, unless you start it with
`--host` (as the Docker image does). It writes only the file it was
started with, its backup, an uploaded report logo and (with
`--history`) its saved versions, and accepts edits
only as JSON requests, so another web page in your browser can't post
changes to it. It has no login: when it is served to other machines,
anyone who can reach it can change the file, so keep it on a trusted
network. The only requests it makes to other sites are the online
checks, when someone presses their buttons. See
[design.md](design.md#web-ui-security).
