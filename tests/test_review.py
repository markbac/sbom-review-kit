import datetime as dt

from sbom_tools.component_review import (
    add_months,
    build_component_review_report,
    load_component_reviews,
    review_issue_lines,
)
from sbom_tools.sections import iter_sections

from conftest import TODAY


def by_name(manifest, today=TODAY):
    return {r.name: r for r in load_component_reviews(manifest, today)}


def find(manifest, name):
    for _, items in iter_sections(manifest):
        for comp in items:
            if comp["name"] == name:
                return comp
    raise KeyError(name)


def test_sections_found_and_first_party_flagged(manifest):
    sections = {s.path: s.first_party for s, _ in iter_sections(manifest)}
    assert sections == {
        "application_firmware.first_party": True,
        "application_firmware.third_party": False,
        "bootloader.first_party": True,
        "bootloader.third_party": False,
        "radio_firmware": False,
    }


def test_first_party_components_are_not_reviewed(manifest):
    names = set(by_name(manifest))
    assert "Sensor Application" not in names
    assert "Bootloader Customisations" not in names
    assert len(names) == 7


def test_component_reviewed_on_schedule_has_no_issues(manifest):
    rtos = by_name(manifest)["ExampleRTOS"]
    assert rtos.status == "Current"
    assert rtos.issues == []
    assert rtos.last_reviewed == dt.date(2026, 11, 9)
    assert rtos.reviewed_by == "B. Reviewer"
    assert rtos.next_review == dt.date(2027, 5, 9)
    assert [r.decision for r in rtos.releases] == ["adopt", "skip", "skip", "adopt"]


def test_review_history_timing(manifest):
    history = by_name(manifest)["ExampleRTOS"].history
    assert history[0].due is None                       # first review: nothing due
    assert history[1].due == dt.date(2026, 5, 10)       # given explicitly
    assert history[1].days_late == 10
    assert history[2].due == dt.date(2026, 11, 20)      # previous held + 6 months
    assert history[2].days_late == 0


def test_planned_upgrade_and_open_deferral(manifest):
    tls = by_name(manifest)["ExampleTLS"]
    planned = [r.version for r in tls.releases if r.planned]
    assert planned == ["3.6.1"]
    assert tls.issues == ["3.7.0 was deferred and is still undecided"]


def test_overdue_and_unassessed_latest(manifest):
    net = by_name(manifest)["ExampleNet IP Stack"]
    assert net.status == "Overdue"
    assert "review overdue since 2026-09-02" in net.issues
    assert "latest available release 2.2.0 has not been assessed" in net.issues


def test_never_reviewed(manifest):
    assert by_name(manifest)["Example MCU HAL SDK"].status == "Never reviewed"


def test_due_soon(manifest):
    assert by_name(manifest, dt.date(2027, 4, 20))["ExampleRTOS"].status == "Due soon"


def test_version_changed_without_assessment(manifest):
    find(manifest, "ExampleRTOS")["version"] = "1.3.0"
    issues = by_name(manifest)["ExampleRTOS"].issues
    assert any("last release recorded as adopted is 1.2.0" in i for i in issues)


def test_shipped_version_recorded_as_skip(manifest):
    find(manifest, "ExampleRTOS")["version"] = "1.1.2"
    issues = by_name(manifest)["ExampleRTOS"].issues
    assert any("that release is recorded as 'skip'" in i for i in issues)


def test_bad_entries_reported(manifest):
    review = find(manifest, "ExampleRTOS")["review"]
    review["upstream_releases"].append({"version": "1.2.1", "decision": "maybe"})
    review["history"].append({"reviewed_by": "x"})
    issues = by_name(manifest)["ExampleRTOS"].issues
    assert any("decision 'maybe'" in i for i in issues)
    assert any("has no rationale" in i for i in issues)
    assert any("has no held date" in i for i in issues)


def test_add_months_clamps_to_month_end():
    assert add_months(dt.date(2026, 11, 2), 6) == dt.date(2027, 5, 2)
    assert add_months(dt.date(2026, 8, 31), 6) == dt.date(2027, 2, 28)
    assert add_months(dt.date(2027, 8, 31), 6) == dt.date(2028, 2, 29)


def test_report_sections(manifest):
    reviews = load_component_reviews(manifest, TODAY)
    report = build_component_review_report(reviews, 6, TODAY)
    for heading in ("# Component Review", "## Review Status", "## Planned Upgrades",
                    "## Review History", "## Release Assessments", "### ExampleRTOS"):
        assert heading in report
    assert "10 day(s) late" in report
    assert len(review_issue_lines(reviews)) == 6


def test_markdown_report_stamp():
    from sbom_tools.component_review import build_component_review_report
    md = build_component_review_report([], 6, prepared_by="B. Reviewer", generated="2026-12-19 14:05")
    assert md.splitlines()[2] == "*Prepared by B. Reviewer · generated 2026-12-19 14:05.*"
    assert "Prepared by" not in build_component_review_report([], 6)
