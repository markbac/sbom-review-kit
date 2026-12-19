#!/usr/bin/env python3
"""
sbom_tools.generate_sbom - Generate a CycloneDX 1.6 SBOM and CBOM from components.yaml.

Usage:
    python -m sbom_tools.generate_sbom --version 1.1.1
    python -m sbom_tools.generate_sbom --version 1.1.1 --manifest examples/components.yaml
    python -m sbom_tools.generate_sbom --version 1.1.1 --output output/
    python -m sbom_tools.generate_sbom --version 1.1.1 --release-notes releases/1.1.1.yaml
    python -m sbom_tools.generate_sbom --version 1.1.1 --sbom-only
    python -m sbom_tools.generate_sbom --version 1.1.1 --cbom-only

Both documents are written by default: sbom-<version>.cdx.json and
cbom-<version>.cdx.json. The CBOM is built from the optional 'crypto' list on
any component (see CRYPTO ENTRIES below) and from the cryptographic_assets
inventory section (see CRYPTOGRAPHIC_ASSETS below).

CRYPTO ENTRIES (optional, on any component):
    crypto:
      - name: "ECDSA P-256 verify"        # required
        asset_type: algorithm              # algorithm (default) | related-crypto-material
        # algorithm:
        primitive: signature               # signature, hash, block-cipher, mac, kdf, ...
        parameter_set: "256"               # parameterSetIdentifier
        curve: secp256r1
        mode: ctr                          # cbc, ecb, ccm, gcm, cfb, ofb, ctr
        functions: [verify]                # sign, verify, encrypt, decrypt, digest, ...
        execution_environment: hardware    # software-plain-ram, hardware, ...
        platform: armv7-m
        # related-crypto-material:
        key_type: public-key               # public-key, private-key, secret-key, ...
        size: 256                          # bits
        algorithm_ref: "ECDSA P-256 verify"  # name of an algorithm entry
        secured_by: "none"
        # either:
        source: "src/crypto/ecdsa_verify.c"
        implementation: "free text"
        notes: "free text"

CRYPTOGRAPHIC_ASSETS (optional top-level inventory section):
    cryptographic_assets:
      algorithms:        -> assetType algorithm (primitive, key_size_bits or
                            digest_size_bits as parameterSetIdentifier, curve,
                            mode)
      protocols:         -> assetType protocol (protocol_type, version;
                            dtls is recorded as tls, with <ns>:protocol: dtls)
      certificates:      -> assetType certificate (signature_algorithm names an
                            algorithm entry; subject_common_name_format)
      related_material:  -> assetType related-crypto-material (material_type,
                            key_size_bits or size_bytes, algorithm_ref)
      non_cryptographic_integrity_checks:   not included (CRCs aren't crypto)
    usage becomes the description, location the evidence, and every other
    key a <ns>:<key> property. Optional provided_by: a component name (or a
    list) links the asset to the component(s) that implement it; without it
    the asset is attached to the product. Optional used_by (a name or a
    list, also allowed on a component's crypto entries) names the
    components that rely on the asset: each gets a dependsOn on it.

components.yaml structure (see examples/components.yaml):
    metadata:             document metadata; property_namespace sets the
                          prefix <ns> of the properties written (default
                          "local"); review_interval_months (default 6)
    product:              top-level product (metadata.component in CycloneDX)
    structure:            optional assemblies (see build_tree)
    cryptographic_assets: optional crypto inventory (see above)
    <any other key>:      a component section - either a list of
                          components, or a mapping of lists such as
                          first_party/third_party (see sbom_tools/sections.py).
                          First-party components without a version take
                          the product version.

REVIEW ENTRIES (optional, on any component):
    The component's 'review' block (history of reviews held, next_review,
    latest_available, upstream_releases with an adopt/skip/defer decision
    per release - see sbom_tools/component_review.py for the full
    layout) is summarised as <ns>:review:* properties, and the shipped
    release's release_notes URL as a release-notes external reference.
    The full history is reported by sbom_tools.review_report, not the SBOM.
"""

import calendar
import yaml
import json
import uuid
import argparse
import sys
from datetime import date, datetime, timezone
from pathlib import Path

from sbom_tools.sections import iter_sections, property_namespace, review_interval_months
from sbom_tools import __version__

# The tool credited in each document's metadata.tools.
TOOLS = [{'name': 'sbom-review-kit', 'version': __version__}]

try:
    from cyclonedx.schema import SchemaVersion
    from cyclonedx.validation.json import JsonStrictValidator
except ImportError:
    sys.exit("[error] cyclonedx-python-lib[json-validation] is required: "
             "pip install -r requirements.txt")


def flatten_components(manifest: dict) -> list[dict]:
    """
    Walk all component sections (see sbom_tools/sections.py) and return a
    flat list of component dicts. Attaches '_group', '_section',
    '_first_party' and '_review_interval' keys to each.
    """
    components = []
    interval = review_interval_months(manifest)
    for section, items in iter_sections(manifest):
        for item in items:
            item = dict(item)           # copy - don't mutate the source dict
            item['_group'] = section.label
            item['_section'] = section.path
            item['_first_party'] = section.first_party
            item['_review_interval'] = interval
            components.append(item)
    return components


# Prefix for the properties this tool writes; set per document by
# configure() from metadata.property_namespace.
NS = 'local'


def configure(manifest: dict) -> None:
    global NS
    NS = property_namespace(manifest)


# Set from --nested in main(); False = flat list plus dependsOn (default)
args_nested = False

# components.yaml types that are not CycloneDX component types
TYPE_ALIASES = {'toolchain': 'application'}


def write_validated(bom: dict, path: Path) -> bool:
    """Validate against the CycloneDX 1.6 JSON schema, then write. An invalid
    BOM is never written. Returns False if validation fails."""
    text = json.dumps(bom, indent=2)
    err = JsonStrictValidator(SchemaVersion.V1_6).validate_str(text)
    if err is not None:
        print(f"[error] {path.name} is NOT valid CycloneDX 1.6, not written:\n{err}", file=sys.stderr)
        return False
    path.write_text(text, encoding='utf-8')
    return True


def slug(text: str) -> str:
    """Lower-case, hyphen-separated identifier for use in bom-ref values."""
    out = ''.join(ch.lower() if ch.isalnum() else '-' for ch in str(text))
    while '--' in out:
        out = out.replace('--', '-')
    return out.strip('-')


def component_ref(c: dict) -> str:
    return f"{slug(c['_group'])}-{slug(c['name'])}"


def _iso_date(value) -> str:
    """YAML date/datetime/str to 'YYYY-MM-DD' ('' if empty or unparseable)."""
    if isinstance(value, datetime):
        return value.date().isoformat()
    if isinstance(value, date):
        return value.isoformat()
    try:
        return date.fromisoformat(str(value).strip()).isoformat() if value else ''
    except ValueError:
        return ''


def _add_months(day: date, months: int) -> date:
    """Same day of the month, months later (clamped to month end)."""
    idx = day.month - 1 + months
    year, month = day.year + idx // 12, idx % 12 + 1
    return date(year, month, min(day.day, calendar.monthrange(year, month)[1]))


def review_properties(c: dict, shipped_version: str) -> tuple[list[dict], str]:
    """Summarise a component's 'review' block for the SBOM.

    Returns (properties, release_notes_url). The properties give the
    review dates, the newest upstream release seen, the decision recorded
    for the shipped version, and a one-line history of every assessed
    release ("1.1.2=skip, 1.1.3=skip, 1.2.0=adopt"). release_notes_url is
    the shipped release's release_notes link, or ''.
    """
    review = c.get('review') or {}
    if not review:
        return [], ''
    props = []

    def add(name, value):
        if value not in (None, ''):
            props.append({'name': f'{NS}:review:{name}', 'value': str(value).strip()})

    # history (one entry per review actually held) wins over the older
    # single last_reviewed/reviewed_by pair
    held = sorted(
        (h for h in (review.get('history') or []) if h and _iso_date(h.get('held'))),
        key=lambda h: _iso_date(h.get('held')))
    if held:
        last, reviewed_by = _iso_date(held[-1].get('held')), held[-1].get('reviewed_by')
    else:
        last, reviewed_by = _iso_date(review.get('last_reviewed')), review.get('reviewed_by')
    nxt = _iso_date(review.get('next_review'))
    if not nxt and last:
        nxt = _add_months(date.fromisoformat(last), c.get('_review_interval', 6)).isoformat()
    add('lastReviewed', last)
    add('nextReview', nxt)
    add('reviewedBy', reviewed_by)
    if held:
        add('reviewsHeld', ', '.join(_iso_date(h.get('held')) for h in held))
    add('latestAvailable', review.get('latest_available'))

    releases = [r for r in (review.get('upstream_releases') or []) if r]
    shipped = next((r for r in releases if str(r.get('version', '')).strip() == shipped_version), None)
    if shipped:
        add('decision', shipped.get('decision'))
        add('rationale', ' '.join(str(shipped.get('rationale') or '').split()))
        add('ticket', shipped.get('ticket'))
    if releases:
        add('assessedReleases', ', '.join(
            f"{str(r.get('version', '?')).strip()}={str(r.get('decision') or 'undecided').strip()}"
            for r in releases))

    notes_url = str((shipped or {}).get('release_notes') or '').strip()
    if not notes_url.lower().startswith(('http://', 'https://')):
        notes_url = ''
    return props, notes_url


def build_component(c: dict, firmware_version: str) -> dict:
    """Convert a component dict from YAML to a CycloneDX component object."""
    ctype = c.get('type', 'library')
    entry = {
        'type': TYPE_ALIASES.get(ctype, ctype),
        'bom-ref': component_ref(c),
        'name': c['name'],
    }

    # Version: a first-party component without its own version is built
    # with the product, so it takes the product (firmware) version
    if c.get('_first_party') and not str(c.get('version') or '').strip():
        entry['version'] = firmware_version
    else:
        entry['version'] = str(c.get('version') or 'unknown')

    if c.get('supplier'):
        entry['supplier'] = {'name': c['supplier']}

    if c.get('description'):
        entry['description'] = str(c['description']).strip()

    # PURL
    if c.get('purl'):
        entry['purl'] = c['purl']

    # Licence — prefer SPDX expression, fall back to name string
    spdx = str(c.get('spdx_expression') or '').strip()
    if spdx and any(op in f' {spdx} ' for op in (' AND ', ' OR ', ' WITH ', '(')):
        entry['licenses'] = [{'expression': spdx}]       # compound expression
    elif spdx:
        entry['licenses'] = [{'license': {'id': spdx}}]  # single SPDX id
    elif c.get('license'):
        entry['licenses'] = [{'license': {'name': c['license']}}]

    # CPE
    if c.get('cpe'):
        entry['cpe'] = c['cpe']

    # External references from supplier_url
    if c.get('supplier_url'):
        entry['externalReferences'] = [
            {'type': 'website', 'url': c['supplier_url']}
        ]

    # Properties: store group tag and any compliance actions summary
    properties = [
        {'name': 'cdx:group', 'value': c.get('_group', '')},
    ]
    if ctype in TYPE_ALIASES:
        properties.append({'name': f'{NS}:role', 'value': ctype})
    if c.get('location'):
        properties.append({'name': f'{NS}:location', 'value': str(c['location'])})
    if c.get('cve_checked'):
        properties.append({'name': f'{NS}:cve_checked', 'value': str(c['cve_checked'])})
    up = c.get('upstream') if isinstance(c.get('upstream'), dict) else {}
    if up.get('github'):
        entry.setdefault('externalReferences', []).append(
            {'type': 'vcs', 'url': f"https://github.com/{str(up['github']).strip()}"})
    review_props, release_notes_url = review_properties(c, str(entry['version']).strip())
    properties += review_props
    entry['properties'] = properties
    if release_notes_url:
        entry.setdefault('externalReferences', []).append(
            {'type': 'release-notes', 'url': release_notes_url})

    return entry


def load_release_notes(release_notes_path: str | None, version: str) -> dict | None:
    """
    Load a releases/X.Y.Z.yaml file and convert to a CycloneDX releaseNotes dict.
    Returns None if no file is provided or found.
    """
    if not release_notes_path:
        # Try conventional location automatically
        auto_path = Path('releases') / f'{version}.yaml'
        if auto_path.exists():
            release_notes_path = str(auto_path)
        else:
            return None

    path = Path(release_notes_path)
    if not path.exists():
        print(f"[warning] Release notes file not found: {path}", file=sys.stderr)
        return None

    rn = yaml.safe_load(path.read_text(encoding='utf-8'))
    cdx_rn = {
        'type': rn.get('type', 'patch'),
        'title': rn.get('title', f'v{version}'),
        'description': str(rn.get('description', '')).strip(),
        'timestamp': datetime.now(timezone.utc).isoformat(),
    }

    for key in ('aliases', 'tags'):
        if rn.get(key):
            cdx_rn[key] = rn[key]

    if rn.get('resolves'):
        cdx_rn['resolves'] = []
        for issue in rn['resolves']:
            entry = {
                'type': issue.get('type', 'other'),
                'id': str(issue.get('id', '')),
                'name': issue.get('name', ''),
                'description': str(issue.get('description', '')).strip(),
            }
            if issue.get('source'):
                entry['source'] = issue['source']
            if issue.get('references'):
                entry['references'] = issue['references']
            cdx_rn['resolves'].append(entry)

    if rn.get('notes'):
        cdx_rn['notes'] = rn['notes']

    if rn.get('properties'):
        cdx_rn['properties'] = [
            {'name': k, 'value': str(v)}
            for k, v in rn['properties'].items()
        ]

    return cdx_rn


def build_tree(manifest: dict, flat: list[dict], version: str, include=None, nested=False):
    """Arrange components under the assemblies defined in the manifest 'structure'
    list. Returns (top_level_components, dependencies, root_refs).

    structure entries: id, name, type, parent (id or empty), sections (list of
    YAML section paths such as application_bootloader.third_party), description.
    Components whose section is not listed, and every component when there is
    no 'structure', stay at the top level. Assemblies with nothing under them
    are dropped.

    By default (nested=False) the list is flat and containment is approximated
    with dependsOn entries, which most viewers read. With nested=True components
    are nested inside their assemblies. That is the CycloneDX way to express
    containment (system -> subsystem -> part) and adds no dependency entries,
    because an assembly does not imply a dependency.
    """
    structure = manifest.get('structure') or []
    nodes = {}
    section_to_node = {}
    for n in structure:
        nodes[n['id']] = {
            'def': n,
            'entry': {'type': n.get('type', 'device'), 'bom-ref': f"assembly-{slug(n['id'])}", 'name': n['name']},
            'children': [],     # child component dicts (built)
            'child_nodes': [],
        }
        if n.get('description'):
            nodes[n['id']]['entry']['description'] = str(n['description']).strip()
        for sec in n.get('sections', []):
            section_to_node[sec] = n['id']

    top, dependencies = [], []
    for c in flat:
        if include is not None and component_ref(c) not in include:
            continue
        built = build_component(c, version)
        node_id = section_to_node.get(c.get('_section'))
        if node_id:
            nodes[node_id]['children'].append(built)
        else:
            top.append(built)

    for nid, n in nodes.items():
        parent = n['def'].get('parent')
        if parent:
            if parent not in nodes:
                raise SystemExit(f"[error] structure: parent '{parent}' of '{nid}' is not defined")
            nodes[parent]['child_nodes'].append(nid)

    def render(nid):
        n = nodes[nid]
        kids = list(n['children'])
        for cid in n['child_nodes']:
            r = render(cid)
            if r:
                kids.append(r)
        if not kids:
            return None
        entry = dict(n['entry'])
        entry['components'] = kids
        dependencies.append({'ref': entry['bom-ref'], 'dependsOn': [k['bom-ref'] for k in kids]})
        return entry

    roots = []
    for nid, n in nodes.items():
        if not n['def'].get('parent'):
            r = render(nid)
            if r:
                roots.append(r)
    top = roots + top
    root_refs = [t['bom-ref'] for t in top]
    if nested:
        dependencies = []
        root_refs = []
    else:
        flat_out = []

        def walk(entry):
            kids = entry.pop('components', [])
            flat_out.append(entry)
            for k in kids:
                walk(k)

        for t in top:
            walk(t)
        top = flat_out
    return top, dependencies, root_refs


def build_cyclonedx(manifest: dict, version: str, release_notes: dict | None) -> dict:
    """Build a complete CycloneDX 1.6 BOM document."""
    configure(manifest)
    product = manifest.get('product', {})
    meta = manifest.get('metadata', {})
    now = datetime.now(timezone.utc).isoformat()

    # Top-level product component (metadata.component)
    metadata_component = {
        'type': product.get('type', 'firmware'),
        'bom-ref': 'product',
        'name': product.get('name', meta.get('project', 'Unknown Product')),
        'version': version,
        'supplier': {'name': product.get('supplier', meta.get('supplier', 'Unknown'))},
    }
    if product.get('description'):
        metadata_component['description'] = str(product['description']).strip()
    if product.get('cpe'):
        metadata_component['cpe'] = product['cpe']
    if product.get('copyright'):
        metadata_component['copyright'] = product['copyright']

    # Embed release notes on the top-level product component if provided
    if release_notes:
        metadata_component['releaseNotes'] = release_notes

    bom = {
        'bomFormat': 'CycloneDX',
        'specVersion': '1.6',
        'serialNumber': f'urn:uuid:{uuid.uuid4()}',
        'version': 1,
        'metadata': {
            'timestamp': now,
            'tools': TOOLS,
            'component': metadata_component,
        },
        'components': [],
    }

    # Build component list from all sections
    all_components = flatten_components(manifest)
    top, deps, root_refs = build_tree(manifest, all_components, version, nested=args_nested)
    bom['components'] = top
    bom['dependencies'] = ([{'ref': 'product', 'dependsOn': root_refs}] if root_refs else []) + deps
    vex = vulnerability_entries(all_components)
    if vex:
        bom['vulnerabilities'] = vex

    return bom


# review.vulnerabilities state -> CycloneDX analysis state
VEX_STATES = {'not_affected': 'not_affected', 'affected': 'exploitable',
              'fixed': 'resolved', 'under_investigation': 'in_triage'}

VEX_JUSTIFICATIONS = ('code_not_present', 'code_not_reachable', 'requires_configuration',
                      'requires_dependency', 'requires_environment', 'protected_by_compiler',
                      'protected_at_runtime', 'protected_at_perimeter', 'protected_by_mitigating_control')


def vulnerability_entries(components: list[dict]) -> list[dict]:
    """Triaged vulnerabilities (review.vulnerabilities) as CycloneDX
    vulnerabilities with an analysis - a VEX statement for each, so
    scanners reading the SBOM know which findings were assessed."""
    out = {}
    for c in components:
        for v in (c.get('review') or {}).get('vulnerabilities') or []:
            if not isinstance(v, dict) or not str(v.get('id') or '').strip():
                continue
            vid = str(v['id']).strip()
            state = str(v.get('state') or '').strip()
            if state and state not in VEX_STATES:
                print(f"[warning] {c.get('name')}: vulnerability {vid} has unknown state "
                      f"'{state}' (use {', '.join(VEX_STATES)})", file=sys.stderr)
            entry = out.get(vid)
            if entry is None:
                entry = out[vid] = {'bom-ref': f'vuln-{slug(vid)}', 'id': vid, 'affects': []}
                if vid.upper().startswith('CVE-'):
                    entry['source'] = {'name': 'NVD', 'url': f'https://nvd.nist.gov/vuln/detail/{vid}'}
                elif vid.upper().startswith('GHSA-'):
                    entry['source'] = {'name': 'GitHub', 'url': f'https://github.com/advisories/{vid}'}
                analysis = {}
                if state in VEX_STATES:
                    analysis['state'] = VEX_STATES[state]
                just = str(v.get('justification') or '').strip()
                if just in VEX_JUSTIFICATIONS:
                    analysis['justification'] = just
                elif just:
                    print(f"[warning] {c.get('name')}: vulnerability {vid} justification '{just}' "
                          f"is not one of {', '.join(VEX_JUSTIFICATIONS)} - left out", file=sys.stderr)
                if v.get('note'):
                    analysis['detail'] = ' '.join(str(v['note']).split())
                if analysis:
                    entry['analysis'] = analysis
            entry['affects'].append({'ref': component_ref(c)})
    return list(out.values())


# ---------------------------------------------------------------------------
# CBOM
# ---------------------------------------------------------------------------

PRIMITIVES = {'drbg', 'mac', 'block-cipher', 'stream-cipher', 'signature', 'hash',
              'pke', 'xof', 'kdf', 'key-agree', 'kem', 'ae', 'combiner', 'other', 'unknown'}
EXEC_ENVS = {'software-plain-ram', 'software-encrypted-ram', 'software-tee',
             'hardware', 'other', 'unknown'}
PLATFORMS = {'generic', 'x86_32', 'x86_64', 'armv7-a', 'armv7-m', 'armv8-a', 'armv8-m',
             'armv9-a', 'armv9-m', 's390x', 'ppc64', 'ppc64le', 'other', 'unknown'}
MODES = {'cbc', 'ecb', 'ccm', 'gcm', 'cfb', 'ofb', 'ctr', 'other', 'unknown'}
FUNCTIONS = {'generate', 'keygen', 'encrypt', 'decrypt', 'digest', 'tag', 'keyderive',
             'sign', 'verify', 'encapsulate', 'decapsulate', 'other', 'unknown'}
MATERIAL_TYPES = {'private-key', 'public-key', 'secret-key', 'key', 'ciphertext', 'signature',
                  'digest', 'initialization-vector', 'nonce', 'seed', 'salt', 'shared-secret',
                  'tag', 'additional-data', 'password', 'credential', 'token', 'other', 'unknown'}


def _check(value, allowed, what, owner, warnings):
    if value not in allowed:
        warnings.append(f"{owner}: '{value}' is not a valid CycloneDX {what}")
    return value


def build_crypto_asset(comp: dict, item: dict, ref: str, alg_refs: dict, warnings: list) -> dict:
    """Convert one 'crypto' entry to a CycloneDX cryptographic-asset component."""
    owner = f"{comp['name']} / {item.get('name', '?')}"
    asset_type = item.get('asset_type', 'algorithm')
    asset = {'type': 'cryptographic-asset', 'bom-ref': ref, 'name': item['name']}

    if asset_type == 'algorithm':
        alg = {}
        if item.get('primitive'):
            alg['primitive'] = _check(item['primitive'], PRIMITIVES, 'primitive', owner, warnings)
        else:
            alg['primitive'] = 'unknown'
        if item.get('parameter_set'):
            alg['parameterSetIdentifier'] = str(item['parameter_set'])
        if item.get('curve'):
            alg['curve'] = str(item['curve'])
        if item.get('execution_environment'):
            alg['executionEnvironment'] = _check(
                item['execution_environment'], EXEC_ENVS, 'executionEnvironment', owner, warnings)
        if item.get('platform'):
            alg['implementationPlatform'] = _check(
                item['platform'], PLATFORMS, 'implementationPlatform', owner, warnings)
        if item.get('mode'):
            alg['mode'] = _check(item['mode'], MODES, 'mode', owner, warnings)
        if item.get('functions'):
            alg['cryptoFunctions'] = [
                _check(f, FUNCTIONS, 'cryptoFunction', owner, warnings) for f in item['functions']]
        if item.get('classical_security_level') is not None:
            alg['classicalSecurityLevel'] = int(item['classical_security_level'])
        if item.get('quantum_security_level') is not None:
            alg['nistQuantumSecurityLevel'] = int(item['quantum_security_level'])
        asset['cryptoProperties'] = {'assetType': 'algorithm', 'algorithmProperties': alg}
        if item.get('oid'):
            asset['cryptoProperties']['oid'] = str(item['oid'])

    elif asset_type == 'related-crypto-material':
        mat = {}
        mat['type'] = _check(item.get('key_type', 'unknown'), MATERIAL_TYPES,
                             'related material type', owner, warnings)
        if item.get('size') is not None:
            mat['size'] = int(item['size'])
        if item.get('format'):
            mat['format'] = str(item['format'])
        if item.get('algorithm_ref'):
            target = alg_refs.get(item['algorithm_ref'])
            if target:
                mat['algorithmRef'] = target
            else:
                warnings.append(f"{owner}: algorithm_ref '{item['algorithm_ref']}' matches no algorithm entry")
        if item.get('secured_by'):
            mat['securedBy'] = {'mechanism': str(item['secured_by'])}
        asset['cryptoProperties'] = {
            'assetType': 'related-crypto-material',
            'relatedCryptoMaterialProperties': mat,
        }
    else:
        warnings.append(f"{owner}: unsupported asset_type '{asset_type}', skipped")
        return None

    if item.get('description'):
        asset['description'] = str(item['description']).strip()
    if item.get('source'):
        asset['evidence'] = {'occurrences': [{'location': str(item['source'])}]}

    props = []
    if item.get('implementation'):
        props.append({'name': f'{NS}:implementation', 'value': str(item['implementation']).strip()})
    if item.get('location'):
        props.append({'name': f'{NS}:location', 'value': str(item['location']).strip()})
    if item.get('notes'):
        props.append({'name': f'{NS}:notes', 'value': str(item['notes']).strip()})
    if props:
        asset['properties'] = props
    return asset


# ---------------------------------------------------------------------------
# CBOM from the cryptographic_assets inventory section
# ---------------------------------------------------------------------------

# cryptographic_assets sub-section -> default CycloneDX assetType.
# non_cryptographic_integrity_checks (CRCs) is deliberately not listed: a
# CRC is an integrity check, not a cryptographic asset.
INVENTORY_SECTIONS = {
    'algorithms': 'algorithm',
    'protocols': 'protocol',
    'certificates': 'certificate',
    'related_material': 'related-crypto-material',
}
# components.yaml spellings -> CycloneDX enum values
PRIMITIVE_ALIASES = {'key-agreement': 'key-agree', 'cipher': 'block-cipher', 'aead': 'ae'}
PROTOCOL_TYPES = {'tls', 'ssh', 'ipsec', 'ike', 'sstp', 'wpa', 'other', 'unknown'}
# DTLS has no type of its own in CycloneDX 1.6; it is TLS over datagrams
PROTOCOL_ALIASES = {'dtls': 'tls'}
# Inventory keys that map onto CycloneDX fields. Every other key is kept
# as a <ns>:<key> property so nothing in the inventory is lost.
INVENTORY_MAPPED = {
    'name', 'type', 'asset_type', 'usage', 'location', 'provided_by', 'used_by',
    'primitive', 'key_size_bits', 'digest_size_bits', 'parameter_set', 'curve',
    'mode', 'functions', 'execution_environment', 'platform', 'oid',
    'protocol_type', 'version',
    'subject_common_name_format', 'signature_algorithm', 'format',
    'material_type', 'size_bytes', 'algorithm_ref',
}


def _flat_text(value) -> str:
    """List or scalar -> one line of text ('; ' between list items)."""
    if isinstance(value, list):
        return '; '.join(_flat_text(v) for v in value)
    return ' '.join(str(value).split())


def inventory_items(manifest: dict) -> list[tuple[str, dict]]:
    """(sub-section, item) for every cryptographic_assets entry turned into
    a CBOM asset, in file order."""
    inventory = manifest.get('cryptographic_assets') or {}
    return [(section, item)
            for section in INVENTORY_SECTIONS
            for item in (inventory.get(section) or [])
            if isinstance(item, dict) and item.get('name')]


def build_inventory_asset(section: str, item: dict, ref: str, alg_refs: dict,
                          warnings: list) -> dict | None:
    """Convert one cryptographic_assets entry to a CycloneDX
    cryptographic-asset component."""
    owner = f"cryptographic_assets.{section} / {item['name']}"
    asset_type = item.get('asset_type') or INVENTORY_SECTIONS[section]
    asset = {'type': 'cryptographic-asset', 'bom-ref': ref, 'name': str(item['name'])}
    props = []

    def alg_ref(name, field):
        target = alg_refs.get(str(name))
        if not target:
            warnings.append(f"{owner}: {field} '{name}' matches no algorithm entry")
        return target

    if asset_type == 'algorithm':
        alg = {}
        primitive = str(item.get('primitive') or 'unknown')
        alg['primitive'] = _check(PRIMITIVE_ALIASES.get(primitive, primitive), PRIMITIVES,
                                  'primitive', owner, warnings)
        param = item.get('parameter_set') or item.get('key_size_bits') or item.get('digest_size_bits')
        if param:
            alg['parameterSetIdentifier'] = str(param)
        if item.get('curve'):
            alg['curve'] = str(item['curve'])
        if item.get('mode'):
            alg['mode'] = _check(item['mode'], MODES, 'mode', owner, warnings)
        if item.get('functions'):
            alg['cryptoFunctions'] = [_check(f, FUNCTIONS, 'cryptoFunction', owner, warnings)
                                      for f in item['functions']]
        if item.get('execution_environment'):
            alg['executionEnvironment'] = _check(item['execution_environment'], EXEC_ENVS,
                                                 'executionEnvironment', owner, warnings)
        if item.get('platform'):
            alg['implementationPlatform'] = _check(item['platform'], PLATFORMS,
                                                   'implementationPlatform', owner, warnings)
        asset['cryptoProperties'] = {'assetType': 'algorithm', 'algorithmProperties': alg}
        if item.get('oid'):
            asset['cryptoProperties']['oid'] = str(item['oid'])

    elif asset_type == 'protocol':
        raw = str(item.get('protocol_type') or 'unknown').lower()
        proto = {'type': _check(PROTOCOL_ALIASES.get(raw, raw), PROTOCOL_TYPES,
                                'protocol type', owner, warnings)}
        if raw in PROTOCOL_ALIASES:
            props.append({'name': f'{NS}:protocol', 'value': raw})
        if item.get('version'):
            proto['version'] = str(item['version'])
        asset['cryptoProperties'] = {'assetType': 'protocol', 'protocolProperties': proto}

    elif asset_type == 'certificate':
        cert = {'certificateFormat': str(item.get('format') or 'X.509')}
        if item.get('subject_common_name_format'):
            cert['subjectName'] = str(item['subject_common_name_format'])
        if item.get('signature_algorithm'):
            target = alg_ref(item['signature_algorithm'], 'signature_algorithm')
            if target:
                cert['signatureAlgorithmRef'] = target
        asset['cryptoProperties'] = {'assetType': 'certificate', 'certificateProperties': cert}

    elif asset_type == 'related-crypto-material':
        mat = {}
        types = [t.strip() for t in str(item.get('material_type') or 'unknown').split(',') if t.strip()]
        bad = [t for t in types if t not in MATERIAL_TYPES]
        if bad:
            warnings.append(f"{owner}: material_type '{', '.join(bad)}' is not a valid CycloneDX related material type")
        if len(types) == 1:
            mat['type'] = types[0] if not bad else 'unknown'
        else:
            # e.g. "private-key, public-key": CycloneDX takes one type, so
            # use the generic 'key' and keep the full list as a property
            mat['type'] = 'key'
            props.append({'name': f'{NS}:material_types', 'value': ', '.join(types)})
        if isinstance(item.get('key_size_bits'), int):
            mat['size'] = item['key_size_bits']
        elif isinstance(item.get('size_bytes'), int):
            mat['size'] = item['size_bytes'] * 8
        elif item.get('size_bytes'):
            props.append({'name': f'{NS}:size_bytes', 'value': _flat_text(item['size_bytes'])})
        if item.get('algorithm_ref'):
            target = alg_ref(item['algorithm_ref'], 'algorithm_ref')
            if target:
                mat['algorithmRef'] = target
        if item.get('curve'):
            props.append({'name': f'{NS}:curve', 'value': str(item['curve'])})
        asset['cryptoProperties'] = {'assetType': 'related-crypto-material',
                                     'relatedCryptoMaterialProperties': mat}
    else:
        warnings.append(f"{owner}: unsupported asset_type '{asset_type}', skipped")
        return None

    if item.get('usage'):
        asset['description'] = _flat_text(item['usage'])
    if item.get('location'):
        asset['evidence'] = {'occurrences': [{'location': _flat_text(item['location'])}]}
    for key, value in item.items():
        if key in INVENTORY_MAPPED or value in (None, '', []):
            continue
        props.append({'name': f'{NS}:{key}', 'value': _flat_text(value)})
    if props:
        asset['properties'] = props
    return asset


def build_cbom(manifest: dict, version: str, components: list[dict]):
    """Build a CycloneDX 1.6 CBOM from components.yaml.

    Two sources, both optional and used together:
      * the 'crypto' list on any component (see CRYPTO ENTRIES above) -
        those assets are provided by that component;
      * the cryptographic_assets inventory section (algorithms, protocols,
        certificates, related_material). An entry's optional provided_by
        (a component name, or a list of them) links it to the component(s)
        that implement it; entries without one are attached to the product.

    Returns (bom, number_of_providing_components, number_of_assets, warnings).
    """
    configure(manifest)
    product = manifest.get('product', {})
    meta = manifest.get('metadata', {})
    warnings: list[str] = []

    carriers = [c for c in components if c.get('crypto')]
    inventory = inventory_items(manifest)
    assets = []
    provides: dict[str, list[str]] = {}       # provider bom-ref -> asset refs
    uses: dict[str, list[str]] = {}           # user bom-ref -> asset refs
    used_refs: set[str] = set()

    def unique_ref(base: str) -> str:
        ref, n = base, 2
        while ref in used_refs:
            ref, n = f"{base}-{n}", n + 1
        used_refs.add(ref)
        return ref

    # Refs first, so a key or certificate can point at an algorithm defined
    # anywhere - in another component's crypto list or in the inventory.
    alg_refs = {}
    planned = []
    for comp in carriers:
        for item in comp['crypto']:
            ref = unique_ref(f"crypto-{slug(comp['name'])}-{slug(item['name'])}")
            planned.append(('component', comp, item, ref))
            if item.get('asset_type', 'algorithm') == 'algorithm':
                alg_refs.setdefault(item['name'], ref)
    for section, item in inventory:
        ref = unique_ref(f"crypto-{slug(item['name'])}")
        planned.append(('inventory', section, item, ref))
        if (item.get('asset_type') or INVENTORY_SECTIONS[section]) == 'algorithm':
            alg_refs.setdefault(str(item['name']), ref)

    by_name = {c['name']: c for c in components}
    linked_components = {component_ref(c): c for c in carriers}
    for kind, owner, item, ref in planned:
        if kind == 'component':
            asset = build_crypto_asset(owner, item, ref, alg_refs, warnings)
            providers = [component_ref(owner)]
        else:
            asset = build_inventory_asset(owner, item, ref, alg_refs, warnings)
            names = item.get('provided_by') or []
            names = [names] if isinstance(names, str) else names
            providers = []
            for name in names:
                comp = by_name.get(name)
                if comp is None:
                    warnings.append(f"cryptographic_assets.{owner} / {item['name']}: "
                                    f"provided_by '{name}' matches no component name")
                    continue
                linked_components[component_ref(comp)] = comp
                providers.append(component_ref(comp))
            providers = providers or ['product']
        if asset:
            assets.append(asset)
            for p in providers:
                provides.setdefault(p, []).append(ref)
            where = (f"{owner['name']} crypto" if kind == 'component'
                     else f"cryptographic_assets.{owner}")
            names = item.get('used_by') or []
            for name in [names] if isinstance(names, str) else names:
                comp = by_name.get(name)
                if comp is None:
                    warnings.append(f"{where} / {item['name']}: used_by '{name}' matches no component name")
                    continue
                linked_components[component_ref(comp)] = comp
                if ref not in uses.setdefault(component_ref(comp), []):
                    uses[component_ref(comp)].append(ref)

    metadata_component = {
        'type': product.get('type', 'device'),
        'bom-ref': 'product',
        'name': product.get('name', meta.get('project', 'Unknown Product')),
        'version': version,
        'supplier': {'name': product.get('supplier', meta.get('supplier', 'Unknown'))},
    }

    bom = {
        'bomFormat': 'CycloneDX',
        'specVersion': '1.6',
        'serialNumber': f'urn:uuid:{uuid.uuid4()}',
        'version': 1,
        'metadata': {
            'timestamp': datetime.now(timezone.utc).isoformat(),
            'tools': TOOLS,
            'component': metadata_component,
        },
        'components': [],
        'dependencies': [],
    }
    top, tree_deps, root_refs = build_tree(
        manifest, components, version, include=set(linked_components), nested=args_nested)
    bom['components'] = top + assets

    # one dependency entry per ref: merge containment (dependsOn) with
    # what each ref provides
    deps: dict[str, dict] = {}
    if root_refs:
        deps['product'] = {'ref': 'product', 'dependsOn': root_refs}
    for d in tree_deps:
        deps.setdefault(d['ref'], {'ref': d['ref']}).update(d)
    for ref, refs in provides.items():
        deps.setdefault(ref, {'ref': ref})['provides'] = refs
    # what each component uses: dependsOn the asset (CycloneDX CBOM practice)
    for ref, refs in uses.items():
        d = deps.setdefault(ref, {'ref': ref})
        d['dependsOn'] = d.get('dependsOn', []) + [r for r in refs if r not in d.get('dependsOn', [])]
    bom['dependencies'] = list(deps.values())
    return bom, len([p for p in provides if p != 'product']), len(assets), warnings


def count_by_group(components: list[dict]) -> dict:
    """Return a count of components by group for reporting."""
    counts: dict[str, int] = {}
    for c in components:
        g = c.get('_group', 'unknown')
        counts[g] = counts.get(g, 0) + 1
    return counts


def check_unknown_versions(components: list[dict]) -> list[str]:
    """Return names of components with unknown or empty versions."""
    issues = []
    for c in components:
        v = c.get('version', '')
        if not v or str(v).strip().lower() in ('unknown', ''):
            # First-party without a version takes the product version
            if not c.get('_first_party'):
                issues.append(c['name'])
    return issues


def main():
    parser = argparse.ArgumentParser(
        description='Generate a CycloneDX 1.6 SBOM and CBOM from components.yaml'
    )
    parser.add_argument(
        '--version', required=True,
        help='Firmware version string, e.g. 1.1.1'
    )
    parser.add_argument(
        '--manifest', default='components.yaml',
        help='Path to components.yaml (default: ./components.yaml)'
    )
    parser.add_argument(
        '--output', default='output',
        help='Output directory (default: output/)'
    )
    parser.add_argument(
        '--release-notes', default=None,
        dest='release_notes',
        help='Path to releases/X.Y.Z.yaml (auto-detected if releases/<version>.yaml exists)'
    )
    parser.add_argument(
        '--no-release-notes', action='store_true',
        help='Suppress automatic release notes detection'
    )
    parser.add_argument(
        '--warn-unknown-versions', action='store_true',
        help='Warn (but do not fail) if any components have unknown versions'
    )
    parser.add_argument(
        '--fail-unknown-versions', action='store_true',
        help='Exit with error if any components have unknown versions'
    )
    parser.add_argument('--sbom-only', action='store_true', help='Write the SBOM only')
    parser.add_argument('--cbom-only', action='store_true', help='Write the CBOM only')
    parser.add_argument('--nested', action='store_true',
                        help='Nest components inside their assemblies (CycloneDX assemblies, no containment dependsOn). Default: flat list with containment as dependsOn')
    args = parser.parse_args()
    global args_nested
    args_nested = args.nested
    if args.sbom_only and args.cbom_only:
        parser.error('--sbom-only and --cbom-only are mutually exclusive')

    # Load manifest
    manifest_path = Path(args.manifest)
    if not manifest_path.exists():
        print(f"Error: manifest not found: {manifest_path}", file=sys.stderr)
        sys.exit(1)

    manifest = yaml.safe_load(manifest_path.read_text(encoding='utf-8'))

    # Load release notes
    release_notes = None
    if not args.no_release_notes:
        release_notes = load_release_notes(args.release_notes, args.version)
        if release_notes:
            print(f"Release notes loaded: {len(release_notes.get('resolves', []))} resolved issues")
        else:
            print("[info] No release notes found - SBOM will be generated without releaseNotes block")
            print(f"       Create releases/{args.version}.yaml to add release notes")

    # Flatten and validate
    components = flatten_components(manifest)

    unknown = check_unknown_versions(components)
    if unknown:
        msg = f"[warning] Components with unknown versions: {', '.join(unknown)}"
        if args.fail_unknown_versions:
            print(f"[error] {msg}", file=sys.stderr)
            print("        Resolve all versions before release. Use --warn-unknown-versions to warn only.")
            sys.exit(1)
        elif args.warn_unknown_versions or True:   # always warn
            print(msg, file=sys.stderr)

    out_dir = Path(args.output)
    out_dir.mkdir(parents=True, exist_ok=True)
    counts = count_by_group(components)

    if not args.cbom_only:
        bom = build_cyclonedx(manifest, args.version, release_notes)
        out_path = out_dir / f'sbom-{args.version}.cdx.json'
        if not write_validated(bom, out_path):
            sys.exit(1)
        print(f"\nSBOM written and validated against CycloneDX 1.6: {out_path}")
        print(f"  Firmware version : {args.version}")
        print(f"  Total components : {len(components)}")
        for group, count in counts.items():
            print(f"    {group:<45} {count:>2} component(s)")
        if unknown:
            print(f"\n  [!] {len(unknown)} component(s) have unknown versions (see warning above)")
            print(f"      These must be resolved before a CRA-compliant release SBOM is valid.")

    if not args.sbom_only:
        cbom, n_carriers, n_assets, cbom_warnings = build_cbom(manifest, args.version, components)
        for w in cbom_warnings:
            print(f"[warning] CBOM: {w}", file=sys.stderr)
        if n_assets == 0:
            print("\n[info] No 'crypto' entries or cryptographic_assets found in the manifest - CBOM not written")
        else:
            cbom_path = out_dir / f'cbom-{args.version}.cdx.json'
            if not write_validated(cbom, cbom_path):
                sys.exit(1)
            print(f"\nCBOM written and validated against CycloneDX 1.6: {cbom_path}")
            print(f"  Components providing crypto : {n_carriers}")
            print(f"  Cryptographic assets   : {n_assets}")


if __name__ == '__main__':
    main()