"""
sbom_tools.review_report - write the Component Review report as Markdown.

Usage:
    python -m sbom_tools.review_report --manifest components.yaml
    python -m sbom_tools.review_report --manifest components.yaml -o review.md
    python -m sbom_tools.review_report --manifest components.yaml --strict
    python -m sbom_tools.review_report --pdf review.pdf --reviewer "A. Engineer"
    python -m sbom_tools.review_report --html review.html --template my-report.html

Prints each review issue (overdue review, unassessed release, shipped
version not matching the release log, ...) to stderr. With --strict the
exit status is 1 when there are issues, so it can gate a CI pipeline or a
release.

--pdf and --html write the branded report (logo, template and colours from
metadata.report in components.yaml - see docs/report-templates.md).
"""

import argparse
import datetime as dt
import sys
from pathlib import Path

import yaml

from sbom_tools.component_review import (
    build_component_review_report,
    load_component_reviews,
    review_issue_lines,
)
from sbom_tools.review_pdf import ReportError, build_report
from sbom_tools.sections import review_interval_months


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Write the component review report")
    parser.add_argument("--manifest", default="components.yaml",
                        help="Path to components.yaml (default: ./components.yaml)")
    parser.add_argument("-o", "--output", help="Markdown file to write (default: stdout)")
    parser.add_argument("--today", help="Judge due dates as at this YYYY-MM-DD (default: today)")
    parser.add_argument("--pdf", help="Also write the branded report as a PDF to this file")
    parser.add_argument("--html", help="Also write the branded report as HTML to this file")
    parser.add_argument("--template", help="Report template (default: metadata.report.template, else built in)")
    parser.add_argument("--reviewer", default="", help="Who prepared the report, shown in every report format")
    parser.add_argument("--strict", action="store_true",
                        help="Exit with status 1 if there are any review issues")
    args = parser.parse_args(argv)

    manifest = yaml.safe_load(Path(args.manifest).read_text(encoding="utf-8")) or {}
    today = dt.date.fromisoformat(args.today) if args.today else dt.date.today()
    reviews = load_component_reviews(manifest, today)
    report = build_component_review_report(
        reviews, review_interval_months(manifest), today, prepared_by=args.reviewer,
        generated=dt.datetime.now().strftime("%Y-%m-%d %H:%M"))

    if args.output:
        Path(args.output).write_text(report, encoding="utf-8")
        print(f"Wrote {args.output}", file=sys.stderr)
    else:
        sys.stdout.write(report)

    for fmt, target in (("pdf", args.pdf), ("html", args.html)):
        if not target:
            continue
        try:
            out = build_report(manifest, Path(args.manifest), fmt, today=today,
                               reviewer=args.reviewer,
                               template=Path(args.template) if args.template else None)
        except ReportError as exc:
            print(f"[error] {exc}", file=sys.stderr)
            return 2
        if isinstance(out, str):
            Path(target).write_text(out, encoding="utf-8")
        else:
            Path(target).write_bytes(out)
        print(f"Wrote {target}", file=sys.stderr)

    issues = review_issue_lines(reviews)
    for line in issues:
        print(f"[review] {line}", file=sys.stderr)
    print(f"{len(reviews)} component(s), {len(issues)} issue(s)", file=sys.stderr)
    return 1 if args.strict and issues else 0


if __name__ == "__main__":
    sys.exit(main())
