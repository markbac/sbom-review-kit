#!/bin/sh
# First start with an empty /data: copy in the example product so the UI
# has something to show. Replace it with your own components.yaml.
set -e
if [ ! -f "$SBOM_MANIFEST" ]; then
    echo "[setup] $SBOM_MANIFEST not found - copying in the example product"
    cp /app/examples/components.yaml "$SBOM_MANIFEST"
    [ -f "$(dirname "$SBOM_MANIFEST")/logo.png" ] || cp /app/examples/logo.png "$(dirname "$SBOM_MANIFEST")/"
fi
exec "$@"
