# sbom-review-kit web UI (and the command-line tools) in a container.
#   docker compose up -d --build        (see docker-compose.yml and docs/docker.md)
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app
COPY requirements.txt requirements-pdf.txt ./
RUN pip install -r requirements-pdf.txt

COPY sbom_tools ./sbom_tools
COPY examples ./examples
COPY docker/entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod 0755 /usr/local/bin/entrypoint.sh

# /data holds components.yaml (and its logo, template, .bak) and, in
# /data/.history, every saved version; the example product is copied there
# on first start if it is empty.
ENV SBOM_MANIFEST=/data/components.yaml \
    SBOM_UI_HOST=0.0.0.0 \
    SBOM_UI_PORT=8765 \
    SBOM_UI_HISTORY=1 \
    PYTHONPATH=/app
VOLUME /data
WORKDIR /data
USER 1000:1000
EXPOSE 8765

HEALTHCHECK --interval=60s --timeout=5s --start-period=10s \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8765/', timeout=4)" || exit 1

ENTRYPOINT ["entrypoint.sh"]
CMD ["python", "-m", "sbom_tools.ui", "--no-browser"]
