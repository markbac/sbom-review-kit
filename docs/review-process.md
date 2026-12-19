# Component review process

Third-party components go out of date quietly. A product can ship the
same RTOS for years while upstream fixes bugs and security issues, and
nobody can later say whether those fixes were looked at. This process
makes that a recorded decision. Every third-party component is reviewed
on a fixed cycle, and each upstream release gets an assessment.

The aim is that, for any component, you can answer:

- *Which version do we ship, and since which firmware release?*
- *What has upstream released since, and what did we decide about each
  release, and why?*
- *When was it last reviewed, by whom, and was that on time?*
- *When is the next review due?*

## The cycle

Every third-party component is reviewed every
`metadata.review_interval_months` (default **6**). A review takes place
even when nothing new was released. "We checked, and nothing changed" is
worth recording too.

```mermaid
flowchart LR
    A[Review due] --> B[1. Check upstream:<br/>newest release available]
    B --> C{New releases since<br/>last assessed?}
    C -- yes --> D[2. Assess each release:<br/>adopt / skip / defer + why]
    C -- no --> E
    D --> E[3. Record the review:<br/>held date, who, outcome]
    E --> F[Next review =<br/>held + interval]
    D -- adopt --> G[Upgrade ticket;<br/>set adopted_in when it ships]
```

### 1. Check upstream

Look at the supplier's releases and record the newest one in
`latest_available`. Every release newer than the last one assessed
needs an assessment in step 2, including ones that were released and
superseded between reviews.

When the component has an `upstream` source (a GitHub repository, PyPI
or npm package; see the [user guide](user-guide.md#online-checks)),
the UI's **Look up** button, the **Checks** tab or
`python -m sbom_tools.check_upstream` find the releases for you: the
newest, every one newer than the version shipped, and which of those
have no assessment yet. They suggest; you still read the notes and
decide.

Check for **known vulnerabilities** in the shipped version at the same
time (`check_vulns`, or the same **Look up**). A vulnerability fixed in
a newer release belongs in that release's `security` list, and is part
of the reason to adopt it, or to say why skipping is safe. One that
doesn't apply to how you use the component is recorded in
`review.vulnerabilities` with `state: not_affected` and why; that
record goes into the SBOM as a VEX statement.

### 2. Assess each new release

Add one `upstream_releases` entry per release, oldest first:

| Field | Meaning |
|---|---|
| `version`, `released` | The upstream release and its date |
| `assessed`, `assessed_by` | When it was assessed and by whom |
| `release_notes`, `changes` | Link to the upstream notes, and a summary of what changed |
| `security` | Advisories or CVEs fixed in it. The vulnerability check counts these as handled |
| `decision` | **adopt**, **skip** or **defer** |
| `rationale` | **Why**: required for every decision |
| `ticket` | For adopt, the ticket that tracks the upgrade |
| `adopted_in` | For adopt, the firmware release that shipped it. Leave it empty while the upgrade is planned |

The three decisions:

- **adopt**: take it. Raise a ticket. Until a firmware release ships
  it, the release shows as a *planned upgrade*. When it ships, set
  `adopted_in` and change the component's `version`.
- **skip**: not needed, e.g. the fixes are in code you don't use.
  Skipping is fine and normal. The rationale is what makes it auditable.
- **defer**: decide later, e.g. it needs porting work or you're waiting
  for a patch release. A defer stays an open issue until a later release
  is adopted.

Adopting a release takes in everything before it. So once 1.2.0 is
adopted, the earlier skips of 1.1.2 and 1.1.3 need no further action.

### 3. Record the review

Add a `history` entry for the review itself:

```yaml
history:
  - held: 2026-11-09        # when it actually took place
    due: 2026-11-20         # optional: default is previous held + interval
    reviewed_by: "B. Reviewer"
    outcome: "Assessed 1.2.0, adopt (SENS-118)."
```

The next review falls due `review_interval_months` after the last `held`
date, unless `next_review` sets a date. Because each entry records both
`held` and `due`, the report can show whether each review was on time.

### Starting to track a component

The first time, record what ships now as the **baseline**: an
`upstream_releases` entry for the current version with decision adopt,
`adopted_in` set to the firmware release that shipped it, and the
rationale *Baseline at start of review tracking*. Add a history entry
for that first review too. The UI's *Start review tracking* button does
all of this.

## A worked example

ExampleRTOS in [`examples/components.yaml`](../examples/components.yaml):

| Review held | Due | Found upstream | Decision |
|---|---|---|---|
| 2025-11-10 | – | nothing newer than 1.1.1 | baseline: ships 1.1.1 since firmware 2.0.0 |
| 2026-05-20 | 2026-05-10 (10 days late) | 1.1.2, 1.1.3 | **skip** both: Cortex-M33 timer fix and SPI driver don't apply to us; 1.1.3 is build fixes only |
| 2026-11-09 | 2026-11-20 (on time) | 1.2.0 | **adopt** (SENS-118): fixes queue memory corruption in queues we use. Shipped in firmware 2.4.0 |

The release log answers "why did we stay on 1.1.1 through 1.1.2 and
1.1.3, and why did we move to 1.2.0". The history answers "did we review
it, and on time".

## Status

Each component gets one status, worked out for a given day:

| Status | Rule |
|---|---|
| **Current** | Next review is more than 30 days away |
| **Due soon** | Next review is within 30 days |
| **Overdue** | Next review date has passed |
| **Never reviewed** | No review recorded |
| **Not scheduled** | Reviewed, but no next review date can be worked out |

## Checks

The report and the UI raise an issue for each of these:

| Issue | What it usually means |
|---|---|
| review overdue since *date* | Hold the review |
| has never been reviewed | Start tracking the component |
| latest available release *X* has not been assessed | Assess the releases up to *X* |
| *X* was deferred and is still undecided | A defer with no later adopt: decide |
| ships *X*, but that release is recorded as 'skip' | The shipped version doesn't match the decisions |
| ships *X*: set adopted_in on its entry | The upgrade shipped, but the log wasn't updated |
| ships *X*, but the last release recorded as adopted is *Y* | The version changed without an assessment |
| upstream release *X* has no decision / an invalid decision / no rationale | Incomplete assessment |
| … has adopted_in set but its decision is not adopt | Contradictory entry |
| review history entry has no held date, or a date isn't YYYY-MM-DD | Malformed entry |

Run `python -m sbom_tools.review_report --strict` in CI to stop a
release while any of these are open.

Two more checks need internet access, so they are separate commands:
`check_upstream` (releases upstream that the log hasn't assessed, even
when `latest_available` is out of date) and `check_vulns --strict`
(known vulnerabilities in the shipped versions that the log doesn't
cover).

At release time, `python -m sbom_tools.compare git:<previous tag>
components.yaml` lists what changed since the last release, with the
decision behind each new version, and flags any version change with no
decision recorded.

## Where the results go

- **The review report** (`sbom_tools.review_report`) holds the full
  record: status, planned upgrades, every review held, and every release
  decision with its reason. See
  [`examples/output/review-2026-12-18.md`](../examples/output/review-2026-12-18.md).
- **The PDF report** has the same content with your logo and template,
  for filing or sending, and records who prepared it and when it was
  generated (the UI won't make one without a name). It can also cover a
  single review: the UI's *PDF of this review*. See
  [report-templates.md](report-templates.md). The UI's **Download** menu
  gives the report, SBOM and CBOM together as a ZIP.
- **The SBOM** has a summary per component as `<ns>:review:*`
  properties: last reviewed, next review, reviewer, the dates of all
  reviews held, the latest available release, the shipped release's
  decision, rationale and ticket, and a `version=decision` list of every
  assessed release. The shipped release's notes link is added as a
  `release-notes` external reference. Assessed vulnerabilities
  (`review.vulnerabilities`) are written as CycloneDX `vulnerabilities`
  with their analysis (VEX).
- **`components.yaml`** itself, kept in version control, so every review
  is a commit. When the UI runs as a shared service (Docker), it also
  keeps every saved version, with who saved it, on its **Changes** tab.

## Roles and good practice

- One owner per review. Anyone can assess a release, but
  `reviewed_by` names whoever is accountable.
- Write the rationale for someone reading it in two years.
  "Not needed" doesn't help them. "Fixes the Cortex-M33 port; we're on
  M4" does.
- Use `security` for every advisory a release fixes, even ones you
  skip. A skip of a security fix with a clear rationale is exactly what
  an auditor wants to see.
- Review components together if you like (the UI's guided review steps
  through everything due), but record each component's review
  separately.
- The UI's **Help** (F1) has a short version of this process to hand
  while reviewing.
