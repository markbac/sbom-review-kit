"""
sbom_tools.component_review
~~~~~~~~~~~~~~~~~~~~~~~~~~~

Reads the per-component ``review:`` blocks in components.yaml, checks
them, and builds the "Component Review" Markdown report (see
sbom_tools.review_report for the command line).

Each third-party component carries a log of the upstream releases that
have been assessed since tracking began, and the decision made for each
one (adopt, skip or defer) with the reason. That log is what answers
"why did we stay on 1.1.1 through 1.1.2 and 1.1.3, and why did we then
move to 1.2.0". The review is periodic (every review_interval_months,
default 6): at each review every new upstream release is assessed, and
the review itself is logged in ``history`` - when it was actually held,
when it was due, who held it and the outcome - even when nothing new
was released. That gives a record of every review that took place and
whether it happened on time.

components.yaml layout, on any component::

    review:
      history:                         # one entry per review actually held
        - held: 2026-05-04             # date the review took place
          due: 2026-05-02              # optional, default previous held
                                       # + metadata.review_interval_months
          reviewed_by: "A. Engineer"
          outcome: "1.1.2 and 1.1.3 assessed, both skipped"
        - held: 2026-11-02
          reviewed_by: "A. Engineer"
          outcome: "1.2.0 assessed, adopt (SENS-118)"
      next_review: 2027-05-02          # optional, default last held
                                       # + metadata.review_interval_months
      latest_available: "1.2.0"        # newest upstream release seen at
                                       # the last review
      notes: "free text"
      upstream_releases:               # oldest first
        - version: "1.1.2"
          released: 2026-02-14
          assessed: 2026-05-04
          assessed_by: "A. Engineer"
          release_notes: "https://..."
          changes: "what changed upstream"
          security: [EXAMPLE-ADVISORY-0001]
          decision: skip               # adopt | skip | defer
          rationale: "why"
          ticket: "SENS-118"            # for adopt, the change ticket
          adopted_in: "2.4.0"          # adopt only: firmware release that
                                       # shipped it; leave empty while the
                                       # upgrade is still planned

The older single ``last_reviewed: <date>`` (with ``reviewed_by``) is
still read when there is no ``history``.

First-party components (any list under a ``first_party`` key, see
sbom_tools/sections.py) are not reviewed this way and are left out.
"""

import calendar
import datetime as dt
from dataclasses import dataclass, field

from sbom_tools.sections import (
    DEFAULT_REVIEW_INTERVAL_MONTHS as DEFAULT_INTERVAL_MONTHS,
    iter_sections,
    review_interval_months,
)

DECISIONS = {"adopt", "skip", "defer"}
DUE_SOON_DAYS = 30


@dataclass
class ReleaseAssessment:
    """One upstream release and the decision made about it."""

    version: str
    released: "dt.date | None"
    assessed: "dt.date | None"
    assessed_by: str
    release_notes: str
    changes: str
    security: list[str]
    decision: str
    rationale: str
    ticket: str
    adopted_in: str

    @property
    def planned(self) -> bool:
        """True for an adopt decision that hasn't shipped yet."""
        return self.decision == "adopt" and not self.adopted_in


@dataclass
class ReviewEvent:
    """One periodic review that actually took place."""

    held: "dt.date | None"
    due: "dt.date | None"
    reviewed_by: str
    outcome: str

    @property
    def days_late(self) -> int:
        """Days after the due date it was held (0 if on time or no due date)."""
        if self.held and self.due and self.held > self.due:
            return (self.held - self.due).days
        return 0


@dataclass
class ComponentReview:
    """Review state of one component, with any problems found."""

    name: str
    group: str
    shipped_version: str
    last_reviewed: "dt.date | None" = None
    next_review: "dt.date | None" = None
    reviewed_by: str = ""
    latest_available: str = ""
    notes: str = ""
    releases: list[ReleaseAssessment] = field(default_factory=list)
    history: list[ReviewEvent] = field(default_factory=list)
    status: str = "Never reviewed"
    issues: list[str] = field(default_factory=list)


def _text(value) -> str:
    """YAML value to a stripped string; None becomes ""."""
    return "" if value is None else str(value).strip()


def _to_date(value, what: str, issues: list[str]) -> "dt.date | None":
    """Accept a YAML date, a datetime or an ISO "YYYY-MM-DD" string."""
    if value in (None, ""):
        return None
    if isinstance(value, dt.datetime):
        return value.date()
    if isinstance(value, dt.date):
        return value
    try:
        return dt.date.fromisoformat(str(value).strip())
    except ValueError:
        issues.append(f"{what} '{value}' is not a YYYY-MM-DD date")
        return None


def add_months(day: dt.date, months: int) -> dt.date:
    """Same day of the month, ``months`` later (clamped to month end)."""
    month_index = day.month - 1 + months
    year, month = day.year + month_index // 12, month_index % 12 + 1
    return dt.date(year, month, min(day.day, calendar.monthrange(year, month)[1]))


def table_with_caption(rows, headers, caption: str) -> str:
    """A Markdown pipe table followed by a pandoc-style ': caption' line."""
    lines = ["| " + " | ".join(headers) + " |",
             "|" + "---|" * len(headers)]
    lines += ["| " + " | ".join(str(cell) for cell in row) + " |" for row in rows]
    return "\n".join(lines) + f"\n\n: {caption}"


def _parse_release(raw: dict, index: int, issues: list[str]) -> ReleaseAssessment:
    version = _text(raw.get("version"))
    label = f"upstream release {version or f'#{index + 1}'}"
    security = raw.get("security") or []
    if isinstance(security, str):
        security = [security]
    release = ReleaseAssessment(
        version=version,
        released=_to_date(raw.get("released"), f"{label}: released", issues),
        assessed=_to_date(raw.get("assessed"), f"{label}: assessed", issues),
        assessed_by=_text(raw.get("assessed_by")),
        release_notes=_text(raw.get("release_notes")),
        changes=_text(raw.get("changes")),
        security=[_text(s) for s in security if _text(s)],
        decision=_text(raw.get("decision")).lower(),
        rationale=_text(raw.get("rationale")),
        ticket=_text(raw.get("ticket")),
        adopted_in=_text(raw.get("adopted_in")),
    )
    if not version:
        issues.append(f"{label} has no version")
    if not release.decision:
        issues.append(f"{label} has no decision (adopt, skip or defer)")
    elif release.decision not in DECISIONS:
        issues.append(
            f"{label} has decision '{release.decision}' "
            "(expected adopt, skip or defer)"
        )
    if release.decision and not release.rationale:
        issues.append(f"{label} ({release.decision}) has no rationale")
    if release.adopted_in and release.decision != "adopt":
        issues.append(
            f"{label} has adopted_in set but its decision is "
            f"'{release.decision}', not adopt"
        )
    return release


def _parse_history(
    raw_history: list, interval: int, issues: list[str]
) -> list[ReviewEvent]:
    """Parse review.history, oldest first, filling in default due dates.

    An entry's due date defaults to the previous review's held date plus
    the review interval; the first entry has no due date unless given.
    """
    events = []
    for index, raw in enumerate(raw_history or []):
        raw = raw or {}
        label = f"review history entry #{index + 1}"
        held = _to_date(raw.get("held"), f"{label}: held", issues)
        if held is None:
            issues.append(f"{label} has no held date")
            continue
        events.append(ReviewEvent(
            held=held,
            due=_to_date(raw.get("due"), f"{label}: due", issues),
            reviewed_by=_text(raw.get("reviewed_by")),
            outcome=_text(raw.get("outcome")),
        ))
    events.sort(key=lambda e: e.held)
    for previous, event in zip(events, events[1:]):
        if event.due is None:
            event.due = add_months(previous.held, interval)
    return events


def _check_versions(review: ComponentReview) -> None:
    """Cross-check the release log against what the product ships."""
    shipped = review.shipped_version
    by_version = {r.version: r for r in review.releases if r.version}

    shipped_entry = by_version.get(shipped)
    if shipped_entry:
        if shipped_entry.decision != "adopt":
            review.issues.append(
                f"ships {shipped}, but that release is recorded as "
                f"'{shipped_entry.decision}', not adopt"
            )
        elif not shipped_entry.adopted_in:
            review.issues.append(
                f"ships {shipped}: set adopted_in on its entry to the "
                "firmware release that took it"
            )

    shipped_adoptions = [
        r for r in review.releases if r.decision == "adopt" and r.adopted_in
    ]
    if shipped_adoptions and shipped_adoptions[-1].version != shipped:
        last = shipped_adoptions[-1]
        review.issues.append(
            f"ships {shipped}, but the last release recorded as adopted is "
            f"{last.version} (firmware {last.adopted_in}) - was the "
            "component changed without an assessment?"
        )

    latest = review.latest_available
    if latest and latest != shipped and latest not in by_version:
        review.issues.append(
            f"latest available release {latest} has not been assessed"
        )

    for index, release in enumerate(review.releases):
        if release.decision != "defer":
            continue
        later_adopt = any(
            r.decision == "adopt" for r in review.releases[index + 1:]
        )
        if not later_adopt:
            review.issues.append(
                f"{release.version} was deferred and is still undecided"
            )


def _set_status(review: ComponentReview, today: dt.date) -> None:
    if review.last_reviewed is None:
        review.status = "Never reviewed"
        review.issues.insert(0, "has never been reviewed")
    elif review.next_review is None:
        review.status = "Not scheduled"
    elif review.next_review < today:
        review.status = "Overdue"
        review.issues.insert(
            0, f"review overdue since {review.next_review.isoformat()}"
        )
    elif (review.next_review - today).days <= DUE_SOON_DAYS:
        review.status = "Due soon"
    else:
        review.status = "Current"


def load_component_reviews(
    manifest: dict, today: "dt.date | None" = None
) -> list[ComponentReview]:
    """Build the review state of every third-party component.

    Args:
        manifest: Parsed components.yaml.
        today: Date to judge overdue/due-soon against (default: today).

    Returns:
        One ComponentReview per non-first-party component, in
        components.yaml order, with status and issues filled in.
    """
    today = today or dt.date.today()
    interval = review_interval_months(manifest)

    reviews = []
    for section, items in iter_sections(manifest):
        if section.first_party:
            continue
        for comp in items:
            reviews.append(_load_one(comp, section.label, interval, today))
    return reviews


def _load_one(comp: dict, group: str, interval: int, today: dt.date) -> ComponentReview:
    """Review state of one component, with status and issues filled in."""
    review = ComponentReview(
        name=_text(comp.get("name")) or "(unnamed)",
        group=group,
        shipped_version=_text(comp.get("version")) or "unknown",
    )
    block = comp.get("review") or {}
    if block:
        issues = review.issues
        review.history = _parse_history(
            block.get("history"), interval, issues
        )
        legacy_last = _to_date(
            block.get("last_reviewed"), "last_reviewed", issues
        )
        if review.history:
            latest = review.history[-1]
            review.last_reviewed = latest.held
            review.reviewed_by = latest.reviewed_by
            if legacy_last and legacy_last != latest.held:
                issues.append(
                    f"last_reviewed {legacy_last.isoformat()} doesn't "
                    f"match the latest review in history "
                    f"({latest.held.isoformat()}) - remove last_reviewed, "
                    "history is used"
                )
        else:
            review.last_reviewed = legacy_last
            review.reviewed_by = _text(block.get("reviewed_by"))
        review.next_review = _to_date(
            block.get("next_review"), "next_review", issues
        )
        if review.next_review is None and review.last_reviewed:
            review.next_review = add_months(review.last_reviewed, interval)
        review.latest_available = _text(block.get("latest_available"))
        review.notes = _text(block.get("notes"))
        review.releases = [
            _parse_release(raw or {}, i, issues)
            for i, raw in enumerate(block.get("upstream_releases") or [])
        ]
        _check_versions(review)
    _set_status(review, today)
    return review


def review_issue_lines(reviews: list[ComponentReview]) -> list[str]:
    """Every issue found, each prefixed with its component's name."""
    return [f"{r.name}: {issue}" for r in reviews for issue in r.issues]


def _cell(value) -> str:
    """Make a value safe for a single Markdown table cell."""
    text = " ".join(_text(value).split())
    return text.replace("|", "\\|") or "-"


def _date(value: "dt.date | None") -> str:
    return value.isoformat() if value else "-"


def _decision_label(release: ReleaseAssessment) -> str:
    if release.decision == "adopt":
        if release.adopted_in:
            return f"Adopt (firmware {release.adopted_in})"
        return "Adopt (planned)"
    return release.decision.capitalize() or "-"


def build_component_review_report(
    reviews: list[ComponentReview],
    interval_months: int = DEFAULT_INTERVAL_MONTHS,
    today: "dt.date | None" = None,
    prepared_by: str = "",
    generated: str = "",
) -> str:
    """Build the "Component Review" Markdown section.

    Args:
        reviews: Output of load_component_reviews.
        interval_months: Review interval, for the introduction text.
        today: Date the status is judged at (default: today).
        prepared_by: Who produced the report (shown under the heading).
        generated: When the report was made, e.g. "2026-12-19 14:05".

    Returns:
        The section as Markdown, starting with a "# Component Review"
        heading.
    """
    today = today or dt.date.today()
    lines = ["# Component Review", ""]
    stamp = [f"Prepared by {prepared_by}" if prepared_by else "",
             f"generated {generated}" if generated else ""]
    stamp = " · ".join(s for s in stamp if s)
    if stamp:
        lines += [f"*{stamp[0].upper() + stamp[1:]}.*", ""]
    lines += [
        f"Third-party components are reviewed every {interval_months} "
        "months. At each review, every upstream release published since "
        "the previous review is assessed and the decision (adopt, skip "
        "or defer) is recorded with its reason in components.yaml. "
        f"Status is as at {today.isoformat()}. First-party components "
        "are not listed.",
        "",
    ]

    issues = review_issue_lines(reviews)
    if issues:
        lines.append(
            f"> **Warning:** {len(issues)} component review issue(s) "
            "need attention:"
        )
        lines.append(">")
        lines += [f"> - {issue}" for issue in issues]
        lines.append("")

    lines += [
        "## Review Status",
        "",
        table_with_caption(
            [
                (
                    _cell(r.name),
                    _cell(r.shipped_version),
                    _cell(r.latest_available),
                    _date(r.last_reviewed),
                    _date(r.next_review),
                    r.status,
                )
                for r in reviews
            ],
            ("Component", "Ships", "Latest available", "Last reviewed",
             "Next review", "Status"),
            "Component Review Status",
        ),
        "",
    ]

    planned = [(r, rel) for r in reviews for rel in r.releases if rel.planned]
    if planned:
        lines += [
            "## Planned Upgrades",
            "",
            "Releases assessed and accepted for adoption that are not in "
            "this firmware yet.",
            "",
            table_with_caption(
                [
                    (_cell(r.name), _cell(r.shipped_version), _cell(rel.version),
                     _cell(rel.ticket), _cell(rel.rationale))
                    for r, rel in planned
                ],
                ("Component", "Ships", "Upgrade to", "Ticket", "Reason"),
                "Planned Upgrades",
            ),
            "",
        ]

    held = [(r, e) for r in reviews for e in r.history]
    if held:
        def timing(event: ReviewEvent) -> str:
            if not event.due:
                return "-"
            late = event.days_late
            return f"{late} day(s) late" if late else "On time"

        lines += [
            "## Review History",
            "",
            "Every periodic review that has taken place: when it was due, "
            "when it was actually held, and its outcome.",
            "",
            table_with_caption(
                [
                    (_cell(r.name), _date(e.due), _date(e.held), timing(e),
                     _cell(e.reviewed_by), _cell(e.outcome))
                    for r, e in held
                ],
                ("Component", "Due", "Held", "Timing", "Reviewed by", "Outcome"),
                "Review History",
            ),
            "",
        ]

    lines += ["## Release Assessments", ""]
    with_history = [r for r in reviews if r.releases]
    if not with_history:
        lines += ["No upstream release assessments have been recorded yet.", ""]
    for r in with_history:
        lines += [f"### {r.name}", ""]
        summary = f"Ships **{r.shipped_version}**."
        if r.latest_available:
            summary += f" Latest available at last review: {r.latest_available}."
        if r.notes:
            summary += f" {' '.join(r.notes.split())}"
        lines += [summary, ""]
        lines += [
            table_with_caption(
                [
                    (_cell(rel.version), _date(rel.released), _date(rel.assessed),
                     _decision_label(rel), _cell(rel.ticket))
                    for rel in r.releases
                ],
                ("Version", "Released", "Assessed", "Decision", "Ticket"),
                f"{r.name} Release Assessments",
            ),
            "",
        ]
        for rel in r.releases:
            lines.append(
                f"**{rel.version} - {_decision_label(rel)}.** "
                f"{' '.join(rel.rationale.split()) or 'No rationale recorded.'}"
            )
            lines.append("")
            details = []
            if rel.changes:
                details.append(f"- Changes: {' '.join(rel.changes.split())}")
            if rel.security:
                details.append(f"- Security: {', '.join(rel.security)}")
            if rel.assessed_by:
                details.append(f"- Assessed by: {rel.assessed_by}")
            if rel.release_notes:
                details.append(f"- Release notes: <{rel.release_notes}>")
            if details:
                lines += details + [""]

    return "\n".join(lines).rstrip() + "\n"
