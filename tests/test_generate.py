import json

from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator

from sbom_tools import generate_sbom as gs

from conftest import ROOT

EXAMPLES = ROOT / "examples"


def valid(bom) -> bool:
    return JsonStrictValidator(SchemaVersion.V1_6).validate_str(json.dumps(bom)) is None


def components(bom):
    return {c["name"]: c for c in bom["components"]}


def props(component):
    return {p["name"]: p["value"] for p in component.get("properties", [])}


def test_sbom_is_valid_cyclonedx(manifest):
    bom = gs.build_cyclonedx(manifest, "2.4.0", None)
    assert valid(bom)
    assert len(bom["components"]) == 13            # 9 components + 4 assemblies
    assert bom["metadata"]["component"]["name"] == "Example Smart Sensor"
    assert bom["metadata"]["tools"][0]["name"] == "sbom-review-kit"


def test_assemblies_flat_and_nested(manifest):
    flat = gs.build_cyclonedx(manifest, "2.4.0", None)
    deps = {d["ref"]: d.get("dependsOn", []) for d in flat["dependencies"]}
    assert deps["product"] == ["assembly-main-mcu", "assembly-radio"]
    assert deps["assembly-main-mcu"] == ["assembly-application", "assembly-bootloader"]
    assert "application-firmware-third-party-examplertos" in deps["assembly-application"]

    gs.args_nested = True
    try:
        nested = gs.build_cyclonedx(manifest, "2.4.0", None)
    finally:
        gs.args_nested = False
    assert valid(nested)
    assert [c["name"] for c in nested["components"]] == ["Main MCU", "LTE-M Radio Module"]
    mcu = nested["components"][0]
    assert [c["name"] for c in mcu["components"]] == ["Application Firmware", "Bootloader"]


def test_release_notes_file():
    notes = gs.load_release_notes(str(EXAMPLES / "releases" / "2.4.0.yaml"), "2.4.0")
    assert notes["type"] == "minor"
    assert [r["id"] for r in notes["resolves"]] == ["EXAMPLE-ADVISORY-0001", "SENS-131"]


def test_first_party_takes_product_version(manifest):
    bom = gs.build_cyclonedx(manifest, "2.4.0", None)
    assert components(bom)["Sensor Application"]["version"] == "2.4.0"
    assert components(bom)["ExampleRTOS"]["version"] == "1.2.0"


def test_properties_use_the_configured_namespace(manifest):
    rtos = props(components(gs.build_cyclonedx(manifest, "2.4.0", None))["ExampleRTOS"])
    assert rtos["example:location"] == "lib/rtos/"
    assert rtos["example:review:lastReviewed"] == "2026-11-09"
    assert rtos["example:review:nextReview"] == "2027-05-09"
    assert rtos["example:review:decision"] == "adopt"
    assert rtos["example:review:assessedReleases"] == "1.1.1=adopt, 1.1.2=skip, 1.1.3=skip, 1.2.0=adopt"
    assert rtos["example:review:reviewsHeld"] == "2025-11-10, 2026-05-20, 2026-11-09"


def test_default_namespace(manifest):
    del manifest["metadata"]["property_namespace"]
    rtos = props(components(gs.build_cyclonedx(manifest, "2.4.0", None))["ExampleRTOS"])
    assert "local:location" in rtos


def test_release_notes_link_for_shipped_release(manifest):
    rtos = components(gs.build_cyclonedx(manifest, "2.4.0", None))["ExampleRTOS"]
    refs = {r["type"]: r["url"] for r in rtos["externalReferences"]}
    assert refs["release-notes"] == "https://example.com/rtos/releases/1.2.0"


def test_cbom_from_inventory(manifest):
    bom, providers, n_assets, warnings = gs.build_cbom(manifest, "2.4.0", gs.flatten_components(manifest))
    assert valid(bom)
    assert warnings == []
    assert n_assets == 9                       # CRC entry is not included
    assert providers == 2
    names = components(bom)
    assert "CRC32 (image integrity)" not in names
    cert = names["Device Certificate"]["cryptoProperties"]["certificateProperties"]
    assert cert["signatureAlgorithmRef"] == "crypto-ecdsa-p256-sha256"
    ecdh = names["ECDH-P256"]["cryptoProperties"]["algorithmProperties"]
    assert ecdh["primitive"] == "key-agree"    # key-agreement mapped


def test_cbom_provided_by_links(manifest):
    bom, *_ = gs.build_cbom(manifest, "2.4.0", gs.flatten_components(manifest))
    refs = {c["bom-ref"]: c["name"] for c in bom["components"]}
    provides = {refs.get(d["ref"], d["ref"]): sorted(refs[r] for r in d.get("provides", []))
                for d in bom["dependencies"]}
    assert "SHA-256" in provides["ExampleTLS"]
    assert "SHA-256" in provides["ExampleBoot"]
    assert provides["product"] == ["Device Certificate", "Device Private Key", "Firmware Signing Public Key"]


def test_cbom_warnings(manifest):
    inv = manifest["cryptographic_assets"]
    inv["algorithms"][0]["provided_by"] = "No Such Component"
    inv["protocols"][0]["protocol_type"] = "dtls"
    inv["related_material"][0]["algorithm_ref"] = "Missing"
    bom, _, _, warnings = gs.build_cbom(manifest, "2.4.0", gs.flatten_components(manifest))
    assert valid(bom)
    assert any("matches no component name" in w for w in warnings)
    assert any("matches no algorithm entry" in w for w in warnings)
    tls = components(bom)["TLS 1.3"]
    assert tls["cryptoProperties"]["protocolProperties"]["type"] == "tls"
    assert props(tls)["example:protocol"] == "dtls"


def test_compound_licence_expression(manifest):
    manifest["application_firmware"]["third_party"][0]["spdx_expression"] = "MIT OR Apache-2.0"
    bom = gs.build_cyclonedx(manifest, "2.4.0", None)
    assert valid(bom)
    assert components(bom)["ExampleRTOS"]["licenses"] == [{"expression": "MIT OR Apache-2.0"}]


def test_project_manifest_generates_valid_boms():
    import yaml
    own = yaml.safe_load((ROOT / "components.yaml").read_text(encoding="utf-8"))
    assert valid(gs.build_cyclonedx(own, "1.0.0", None))
    bom, providers, n_assets, warnings = gs.build_cbom(own, "1.0.0", gs.flatten_components(own))
    assert valid(bom) and warnings == [] and n_assets == 1



def test_cbom_used_by_links_users_to_assets(manifest):
    bom, *_ = gs.build_cbom(manifest, "2.4.0", gs.flatten_components(manifest))
    assert valid(bom)
    refs = {c["bom-ref"]: c["name"] for c in bom["components"]}
    deps = {refs.get(d["ref"], d["ref"]): [refs.get(r, r) for r in d.get("dependsOn", [])]
            for d in bom["dependencies"]}
    assert "TLS 1.3" in deps["Sensor Application"]
    assert "ECDSA-P256 (image verification)" in deps["Bootloader Customisations"]


def test_cbom_used_by_unknown_warns(manifest):
    manifest["cryptographic_assets"]["protocols"][0]["used_by"] = ["Sensor Application", "Nobody"]
    _, _, _, warnings = gs.build_cbom(manifest, "2.4.0", gs.flatten_components(manifest))
    assert any("used_by 'Nobody' matches no component name" in w for w in warnings)
