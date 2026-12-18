"""
sbom_tools.sections
~~~~~~~~~~~~~~~~~~~

Finds the component lists in a components.yaml, so the generator, the
review checks and the UI all see the same components.

Every top-level key except the reserved ones below is a component section:

* a list of components (``radio_firmware: [...]``) is one section, or
* a mapping of lists (``application_firmware: {first_party: [...],
  third_party: [...]}``) is one section per list.

A list under a key named ``first_party`` holds first-party components:
they are not given periodic upstream reviews, and one without a version
takes the product's version. Everything else is treated as third-party.
"""

from dataclasses import dataclass

# Top-level keys that are not component sections.
RESERVED_KEYS = {"metadata", "product", "structure", "cryptographic_assets"}
FIRST_PARTY_KEY = "first_party"
DEFAULT_REVIEW_INTERVAL_MONTHS = 6
DEFAULT_PROPERTY_NAMESPACE = "local"


@dataclass(frozen=True)
class Section:
    path: str            # e.g. "application_firmware.third_party"
    label: str           # e.g. "Application Firmware (Third-party)"
    first_party: bool


def _label(key: str) -> str:
    special = {"first_party": "First-party", "third_party": "Third-party"}
    return special.get(key, key.replace("_", " ").strip().title())


def _is_component_list(value) -> bool:
    return isinstance(value, list) and all(isinstance(v, dict) for v in value)


def iter_sections(manifest: dict):
    """Yield (Section, list_of_component_dicts) in file order."""
    for key, value in (manifest or {}).items():
        if key in RESERVED_KEYS:
            continue
        if _is_component_list(value):
            yield Section(key, _label(key), False), value
        elif isinstance(value, dict):
            for sub_key, items in value.items():
                if _is_component_list(items):
                    yield (
                        Section(f"{key}.{sub_key}",
                                f"{_label(key)} ({_label(sub_key)})",
                                sub_key == FIRST_PARTY_KEY),
                        items,
                    )


def review_interval_months(manifest: dict) -> int:
    """metadata.review_interval_months, default 6."""
    value = ((manifest or {}).get("metadata") or {}).get("review_interval_months")
    return int(value or DEFAULT_REVIEW_INTERVAL_MONTHS)


def property_namespace(manifest: dict) -> str:
    """metadata.property_namespace: prefix for the CycloneDX property names
    this tool writes (``<namespace>:location``, ``<namespace>:review:...``).
    Use your organisation's own short name; 'cdx' is reserved by CycloneDX."""
    value = ((manifest or {}).get("metadata") or {}).get("property_namespace")
    return str(value or DEFAULT_PROPERTY_NAMESPACE).strip().rstrip(":")
