# Running in Docker

The image runs the web UI, and has the command-line tools and PDF
support built in. The UI edits `components.yaml` in a `data/` folder
mounted into the container.

## Start it

```bash
cp .env.example .env          # optional: port, host names, uid
docker compose up -d --build
```

Open `http://<host>:8765`. On first start with an empty `data/`, the
example product (and its logo) is copied in so there is something to
look at. Replace `data/components.yaml` with your own, and put your logo
and any report template beside it. `metadata.report.logo` and
`template` paths are relative to that file.

Everything the UI writes goes in `data/`: `components.yaml`, its
`.bak`, a logo uploaded from the report dialog (`report-logo.png`), and
every saved version in `data/.history/` (shown on the UI's **Changes**
tab; the newest 500 are kept).
Uploading a `components.yaml` in the browser changes nothing there
until you press Save.

`data/` must be writable by the container user (uid 1000 by default; set
`SBOM_UID`/`SBOM_GID` in `.env` to match the folder's owner). Saves also
write `components.yaml.bak` there.

## Settings (`.env`)

| Setting | Default | Meaning |
|---|---|---|
| `SBOM_PORT` | `8765` | Port published on the host |
| `SBOM_ALLOWED_HOSTS` | *(none)* | Comma-separated names or addresses you open the UI with, e.g. `sbom.example.lan,192.168.1.20` |
| `SBOM_UID`, `SBOM_GID` | `1000` | User the container runs as; must own `data/` |

These can be set under `environment:` in `docker-compose.yml`:

| Variable | Default in the image | Meaning |
|---|---|---|
| `SBOM_UI_HISTORY` | `1` | Keep every saved version; `0` keeps only the `.bak` |
| `SBOM_UI_HISTORY_KEEP` | `500` | How many saved versions to keep |
| `GITHUB_TOKEN` | *(none)* | Optional: raises GitHub's limit for upstream lookups from 60 an hour |
| `NVD_API_KEY` | *(none)* | Optional: faster CPE lookups in the NVD |
| `HTTPS_PROXY` | *(none)* | Proxy for the online checks, if the host needs one |

**`SBOM_ALLOWED_HOSTS` matters.** The server only answers requests
whose `Host` header is `localhost`, `127.0.0.1` or one of these names.
That blocks DNS-rebinding attacks from other websites. If you open the
UI by a name or address that isn't listed, you get
`403 unexpected Host header`. The port isn't compared.

## Security

There is **no login**. Anyone who can reach the port can read and change
`components.yaml`. Publish it only on a network you trust, or put it
behind a reverse proxy that does authentication. The container runs as a
non-root user, with a read-only filesystem, all capabilities dropped and
`no-new-privileges`. Only `data/` is writable.

The container only connects out for the **Checks** tab and the guided
review's **Look up** (GitHub, PyPI, npm, OSV.dev and the NVD), when
someone presses those buttons. Without internet access they report *no
connection* and everything else works.

## Command-line tools in the container

```bash
docker compose run --rm sbom-review python -m sbom_tools.review_report --pdf review.pdf
docker compose run --rm sbom-review python -m sbom_tools.generate_sbom --version 2.4.0 --output out
docker compose run --rm sbom-review python -m sbom_tools.check_vulns -o vulnerabilities.md
```

They run in `/data`, so outputs land in `data/`.

## Updating

```bash
git pull
docker compose up -d --build
```

`data/` is left alone.

## Without Compose

```bash
docker build -t sbom-review-kit .
docker run -d --name sbom-review -p 8765:8765 \
  -e SBOM_UI_ALLOWED_HOSTS=sbom.example.lan \
  -v "$PWD/data:/data" --read-only --tmpfs /tmp sbom-review-kit
```
