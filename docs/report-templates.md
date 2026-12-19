# Review report: PDF, logo and templates

The component review can be produced as a **branded document** with your
logo, colours, title and classification. It comes as a PDF, or as HTML
to preview or publish. It holds the same content as the Markdown report
(see [review-process.md](review-process.md)), laid out for reading and
filing:

- a cover block with the logo;
- a summary with status counts and open issues;
- the review status table and planned upgrades;
- a section per component with its review history and every release
  decision and reason;
- a running header and footer with page numbers.

| Page 1 | Page 2 |
|---|---|
| ![First page of the example PDF report](images/report-pdf-page1.png) | ![Second page of the example PDF report](images/report-pdf-page2.png) |

The full example is
[`examples/output/review-2026-12-18.pdf`](../examples/output/review-2026-12-18.pdf).

## Producing it

PDF output needs xhtml2pdf, a pure-Python library with nothing else to
install:

```bash
pip install -r requirements-pdf.txt          # or: pip install .[pdf]
```

**From the UI** (see [ui-guide.md](ui-guide.md#review-report-pdf)),
every report first opens **Report details**: who prepared it (required)
and the logo, which you can upload (PNG, JPEG or GIF, up to 2 MB) or
remove there. On the Review tab:

- **PDF report (all components)** covers every third-party component.
- **PDF of this review**, during a guided review, covers only the
  components you have completed in that session, or the whole queue if
  none are completed yet. That makes it the record of one review
  meeting.
- **Preview** opens the same report as HTML in a new tab, which is quick
  while you're adjusting a template.

The **Download** menu in the header also gives the PDF, the Markdown
report, or both with the SBOM, CBOM and YAML in one ZIP.

The report uses your current edits, saved or not. Save as well, so that
`components.yaml` matches the PDF you file.

**From the command line:**

```bash
python -m sbom_tools.review_report --pdf review.pdf --reviewer "A. Engineer"
python -m sbom_tools.review_report --html review.html
python -m sbom_tools.review_report --pdf review.pdf --template my-report.html
```

`--reviewer` appears as *prepared by* on the cover (and under the Markdown heading); the generation date and time are always shown. `--today` sets the
date the report is as at. HTML output needs only the core requirements.

## Branding: `metadata.report`

```yaml
metadata:
  report:
    title: "Component Review"            # default "Component Review"
    organisation: "Example Devices Ltd"  # default metadata.supplier
    logo: "logo.png"                     # PNG, JPEG or GIF
    accent_colour: "#1f4e79"             # headings, table headers
    classification: "Internal"           # bold, in the footer
    footer: "Example Devices Ltd - illustrative data"
    template: "my-report.html"           # your own template (optional)
```

`logo` and `template` paths are relative to `components.yaml`. A logo
uploaded in the UI is stored beside `components.yaml` as
`report-logo.png` (or `.jpg`, `.gif`; the previous one is kept as
`.bak`) and `logo` is set to that name: Save to keep it. In the UI, a
logo or template that can't be found is left out with a note rather than
stopping the report (handy for an uploaded `components.yaml`); the
command line reports it as an error. The logo
is embedded in the document, so the PDF and the HTML preview are both
self-contained. A wide logo, roughly 3.5 : 1, suits the default layout,
where it is drawn 150 pt wide.

## Writing a template

The default template is
[`sbom_tools/templates/review_report.html`](../sbom_tools/templates/review_report.html).
To make your own, copy it next to `components.yaml`, edit it, and set
`metadata.report.template`. Templates are
[Jinja2](https://jinja.palletsprojects.com/en/stable/templates/) HTML.
Values are HTML-escaped automatically.

### Variables

| Variable | Contents |
|---|---|
| `report` | The `metadata.report` settings with defaults: `title`, `organisation`, `accent_colour`, `classification`, `footer`, and any other keys you add |
| `logo` | The logo as a `data:` URI (empty if none), for `<img src="{{ logo }}">` |
| `product` | `name`, `version`, `supplier`, `description` |
| `today` | Date the report is as at (`YYYY-MM-DD`) |
| `generated` | When it was generated (`YYYY-MM-DD HH:MM`) |
| `reviewer` | *Prepared by* name (always set from the UI; may be empty from the command line) |
| `interval_months` | Review interval |
| `scope` | `"all"`, or `"selected"` for a single review's PDF |
| `components` | List of components, see below |
| `counts` | Number of components per status: `counts["Overdue"]` etc. |
| `issue_count`, `issues` | Number of issues, and each as `"Component: issue"` |
| `reviewed_today` | Names of components with a review held on `today` |
| `planned` | Planned upgrades: `component`, `ships`, `version`, `ticket`, `rationale` |

Each item in `components` has:

| Field | Contents |
|---|---|
| `name`, `group`, `ships`, `latest_available`, `notes` | As in `components.yaml` |
| `status` | `Current`, `Due soon`, `Overdue`, `Never reviewed` or `Not scheduled` |
| `last_reviewed`, `next_review`, `reviewed_by` | From the latest review |
| `issues` | List of issue strings |
| `history` | Reviews held: `held`, `due`, `days_late`, `reviewed_by`, `outcome` |
| `releases` | Assessments: `version`, `released`, `assessed`, `assessed_by`, `decision`, `planned`, `adopted_in`, `rationale`, `ticket`, `changes`, `security` (list), `release_notes` |

Dates are `YYYY-MM-DD` strings, or empty.

### A minimal template

```html
<html><head><style>
  @page { size: a4; margin: 2cm; }
  body { font-family: Helvetica; font-size: 10pt; }
</style></head><body>
  {% if logo %}<img src="{{ logo }}" style="width: 120pt;">{% endif %}
  <h1>{{ report.title }}: {{ product.name }} {{ product.version }}</h1>
  <p>As at {{ today }}. {{ issue_count }} open issue(s).</p>
  <table>
    {% for c in components %}
    <tr><td>{{ c.name }}</td><td>{{ c.ships }}</td><td>{{ c.status }}</td></tr>
    {% endfor %}
  </table>
</body></html>
```

### What the PDF converter supports

xhtml2pdf renders a subset of HTML and CSS. The default template sticks
to what works:

- **Layout with tables.** Flexbox, grid and floats are not supported.
  Give columns widths with `style="width: 30%"`.
- **Running header and footer:** `@page` with `@frame` blocks whose
  `-pdf-frame-content` names an element id, as in the default template.
  Page numbers are `<pdf:pagenumber>` and `<pdf:pagecount>`.
- **Page breaks:** `-pdf-keep-with-next: true` keeps a heading with what
  follows it, `<pdf:nextpage>` forces a new page, and `repeat="1"` on a
  table repeats its header row on each page.
- **Fonts:** the built-in PDF fonts (Helvetica, Times, Courier). Others
  need a `@font-face` pointing at a TTF file.
- **Colours, borders, backgrounds and padding** work on block elements
  and table cells.

Use **Preview** in the UI, or `--html`, while you work. Then check the
PDF itself, since the browser renders more CSS than the converter does.
