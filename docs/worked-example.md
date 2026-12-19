# Worked example

This walks through the fictional product in
[`examples/components.yaml`](../examples/components.yaml): first its
component list, then the review report, SBOM and CBOM the kit generates
from it. Everything about the product is made up: its supplier,
components, versions, people, tickets and advisories.

The outputs quoted here are in [`examples/output/`](../examples/output/),
generated with:

```bash
python -m sbom_tools.review_report --manifest examples/components.yaml \
    --today 2026-12-18 -o examples/output/review-2026-12-18.md \
    --pdf examples/output/review-2026-12-18.pdf --reviewer "B. Reviewer"
python -m sbom_tools.generate_sbom --version 2.4.0 --manifest examples/components.yaml \
    --release-notes examples/releases/2.4.0.yaml --output examples/output
```

## The product

*Example Smart Sensor* is a battery-powered sensor from *Example Devices
Ltd*. It reports over LTE-M and is at firmware **2.4.0**. It has a main
microcontroller running a bootloader and the application, plus a
separate radio module.

```yaml
metadata:
  project: "Example Smart Sensor"
  supplier: "Example Devices Ltd"
  property_namespace: "example"   # SBOM properties are example:...
  review_interval_months: 6

product:
  name: "Example Smart Sensor"
  version: "2.4.0"
  type: device
```

## The components

| Section | Component | Ships | Review situation |
|---|---|---|---|
| `application_firmware.first_party` | Sensor Application | (product version) | first party, not reviewed |
| `application_firmware.third_party` | ExampleRTOS | 1.2.0 | reviewed on schedule: skipped 1.1.2 and 1.1.3, adopted 1.2.0 |
| | ExampleTLS | 3.6.0 | 3.6.1 adopted but not shipped yet; 3.7.0 deferred |
| | ExampleNet IP Stack | 2.1.0 | review overdue; 2.2.0 released and not assessed |
| | Example MCU HAL SDK | 4.3.0 | never reviewed |
| | Example C Compiler | 12.2 | never reviewed (toolchain) |
| `bootloader.first_party` | Bootloader Customisations | (product version) | first party |
| `bootloader.third_party` | ExampleBoot | 2.0.1 | reviewed, current |
| `radio_firmware` | Example LTE-M Module Firmware | R1.4 | never reviewed (binary from the module vendor) |

The sections are grouped into assemblies by `structure`: *Main MCU*,
containing *Application Firmware* and *Bootloader*, and the *LTE-M Radio
Module*.

### One component in full

ExampleRTOS shows the whole review log: the three reviews held and the
four upstream releases assessed.

```yaml
- name: "ExampleRTOS"
  version: "1.2.0"
  type: operating-system
  supplier: "Example RTOS Project"
  supplier_url: "https://example.com/rtos"
  license: "MIT"
  spdx_expression: "MIT"
  purl: "pkg:generic/example-rtos@1.2.0"
  location: "lib/rtos/"
  review:
    latest_available: "1.2.0"
    history:
      - held: 2025-11-10
        reviewed_by: "A. Engineer"
        outcome: "Tracking started; ships 1.1.1, nothing newer upstream."
      - held: 2026-05-20
        due: 2026-05-10
        reviewed_by: "A. Engineer"
        outcome: "Assessed 1.1.2 and 1.1.3, both skipped."
      - held: 2026-11-09
        reviewed_by: "B. Reviewer"
        outcome: "Assessed 1.2.0, adopt (SENS-118)."
    upstream_releases:
      - version: "1.1.1"
        assessed: 2025-11-10
        decision: adopt
        adopted_in: "2.0.0"
        rationale: "Baseline at start of review tracking."
      - version: "1.1.2"
        released: 2026-02-14
        assessed: 2026-05-20
        changes: "Timer drift fix for Cortex-M33 ports; new SPI DMA driver."
        decision: skip
        rationale: "We run on Cortex-M4 and use our own SPI driver; nothing applies."
      - version: "1.1.3"
        # ... build fixes only: skip
      - version: "1.2.0"
        released: 2026-09-20
        assessed: 2026-11-09
        changes: "Fixes queue overflow memory corruption; includes 1.1.2 and 1.1.3."
        security: ["EXAMPLE-ADVISORY-0001"]
        decision: adopt
        rationale: "The queue fix affects the message queues our comms task uses."
        ticket: "SENS-118"
        adopted_in: "2.4.0"
```

Reading it: the product shipped 1.1.1 from firmware 2.0.0. In May 2026,
releases 1.1.2 and 1.1.3 were looked at and skipped, with the reasons
recorded. In November 2026, 1.2.0 fixed a bug in code the product uses,
so it was adopted and shipped in firmware 2.4.0. The May review was held
10 days after it was due.

### The crypto inventory

```yaml
cryptographic_assets:
  algorithms:
    - name: "ECDSA-P256-SHA256"     # provided_by: ExampleTLS
    - name: "ECDH-P256"             # primitive: key-agreement -> key-agree
    - name: "AES-128-GCM"
    - name: "SHA-256"
      provided_by: ["ExampleTLS", "ExampleBoot"]
    - name: "ECDSA-P256 (image verification)"   # provided_by: ExampleBoot
                                                # used_by: Bootloader Customisations
  protocols:
    - name: "TLS 1.3"               # provided_by: ExampleTLS, used_by: Sensor Application
  certificates:
    - name: "Device Certificate"    # signature_algorithm: ECDSA-P256-SHA256
  related_material:
    - name: "Device Private Key"
    - name: "Firmware Signing Public Key"
  non_cryptographic_integrity_checks:
    - name: "CRC32 (image integrity)"           # documented, not in the CBOM
```

## The review report

As at 2026-12-18 the report
([full file](../examples/output/review-2026-12-18.md)) opens with the
open issues:

> **Warning:** 6 component review issue(s) need attention:
>
> - ExampleTLS: 3.7.0 was deferred and is still undecided
> - ExampleNet IP Stack: review overdue since 2026-09-02
> - ExampleNet IP Stack: latest available release 2.2.0 has not been assessed
> - Example MCU HAL SDK: has never been reviewed
> - Example C Compiler: has never been reviewed
> - Example LTE-M Module Firmware: has never been reviewed

Then the status of every third-party component:

| Component | Ships | Latest available | Last reviewed | Next review | Status |
|---|---|---|---|---|---|
| ExampleRTOS | 1.2.0 | 1.2.0 | 2026-11-09 | 2027-05-09 | Current |
| ExampleTLS | 3.6.0 | 3.7.0 | 2026-11-12 | 2027-05-12 | Current |
| ExampleNet IP Stack | 2.1.0 | 2.2.0 | 2026-03-02 | 2026-09-02 | Overdue |
| Example MCU HAL SDK | 4.3.0 | - | - | - | Never reviewed |
| Example C Compiler | 12.2 | - | - | - | Never reviewed |
| ExampleBoot | 2.0.1 | 2.0.1 | 2026-10-15 | 2027-04-15 | Current |
| Example LTE-M Module Firmware | R1.4 | - | - | - | Never reviewed |

Next come the **planned upgrades**: releases adopted but not shipped
yet.

| Component | Ships | Upgrade to | Ticket | Reason |
|---|---|---|---|---|
| ExampleTLS | 3.6.0 | 3.6.1 | SENS-142 | We validate server certificate chains on every connection. |

Then the **review history**, which shows whether each review was on
time:

| Component | Due | Held | Timing | Reviewed by | Outcome |
|---|---|---|---|---|---|
| ExampleRTOS | - | 2025-11-10 | - | A. Engineer | Tracking started; ships 1.1.1, nothing newer upstream. |
| ExampleRTOS | 2026-05-10 | 2026-05-20 | 10 day(s) late | A. Engineer | Assessed 1.1.2 and 1.1.3, both skipped. |
| ExampleRTOS | 2026-11-20 | 2026-11-09 | On time | B. Reviewer | Assessed 1.2.0, adopt (SENS-118). |

The November review had no `due` date in the file. It was worked out as
the previous review (2026-05-20) plus 6 months.

Last, the **release assessments** per component, each decision with its
reason:

> **1.1.2 - Skip.** We run on Cortex-M4 and use our own SPI driver; nothing applies.
>
> - Changes: Timer drift fix for Cortex-M33 ports; new SPI DMA driver.
> - Assessed by: A. Engineer
> - Release notes: <https://example.com/rtos/releases/1.1.2>

The same content as a branded PDF, with the example's logo,
classification and footer from `metadata.report`, is
[`review-2026-12-18.pdf`](../examples/output/review-2026-12-18.pdf). See
[report-templates.md](report-templates.md).

## The SBOM

[`sbom-2.4.0.cdx.json`](../examples/output/sbom-2.4.0.cdx.json) is
CycloneDX 1.6 and validated against the schema. It contains the
product as `metadata.component`, with the 2.4.0 release notes from
`examples/releases/2.4.0.yaml`, plus 9 components and 4 assemblies.

ExampleRTOS becomes:

```json
{
  "type": "operating-system",
  "bom-ref": "application-firmware-third-party-examplertos",
  "name": "ExampleRTOS",
  "version": "1.2.0",
  "supplier": { "name": "Example RTOS Project" },
  "purl": "pkg:generic/example-rtos@1.2.0",
  "licenses": [ { "license": { "id": "MIT" } } ],
  "externalReferences": [
    { "type": "website", "url": "https://example.com/rtos" },
    { "type": "release-notes", "url": "https://example.com/rtos/releases/1.2.0" }
  ],
  "properties": [
    { "name": "cdx:group", "value": "Application Firmware (Third-party)" },
    { "name": "example:location", "value": "lib/rtos/" },
    { "name": "example:review:lastReviewed", "value": "2026-11-09" },
    { "name": "example:review:nextReview", "value": "2027-05-09" },
    { "name": "example:review:reviewedBy", "value": "B. Reviewer" },
    { "name": "example:review:reviewsHeld", "value": "2025-11-10, 2026-05-20, 2026-11-09" },
    { "name": "example:review:latestAvailable", "value": "1.2.0" },
    { "name": "example:review:decision", "value": "adopt" },
    { "name": "example:review:rationale", "value": "The queue fix affects the message queues our comms task uses." },
    { "name": "example:review:ticket", "value": "SENS-118" },
    { "name": "example:review:assessedReleases", "value": "1.1.1=adopt, 1.1.2=skip, 1.1.3=skip, 1.2.0=adopt" }
  ]
}
```

Things to notice:

- The **`release-notes` reference** is the notes link of the release
  that ships (1.2.0), taken from the review log.
- **`decision`, `rationale` and `ticket`** belong to the shipped
  release, so anyone reading the SBOM can see why this version is in
  the product.
- **`assessedReleases`** lists every release looked at, so the SBOM
  shows that 1.1.2 and 1.1.3 were considered.
- The first-party *Sensor Application* has no version in the YAML, so
  it takes the product version, 2.4.0.

The assemblies come out as `dependsOn` entries, which most SBOM viewers
show as a tree:

```json
{ "ref": "product",           "dependsOn": ["assembly-main-mcu", "assembly-radio"] },
{ "ref": "assembly-main-mcu", "dependsOn": ["assembly-application", "assembly-bootloader"] },
{ "ref": "assembly-bootloader",
  "dependsOn": ["bootloader-first-party-bootloader-customisations",
                "bootloader-third-party-exampleboot"] }
```

ExampleTLS records one vulnerability as assessed and not applicable
(`review.vulnerabilities`), so the SBOM carries a VEX statement for it.
A scanner reading the SBOM sees that the finding was looked at and why
it doesn't apply:

```json
"vulnerabilities": [
  {
    "bom-ref": "vuln-example-advisory-0003",
    "id": "EXAMPLE-ADVISORY-0003",
    "affects": [ { "ref": "application-firmware-third-party-exampletls" } ],
    "analysis": {
      "state": "not_affected",
      "justification": "code_not_reachable",
      "detail": "Only the DTLS server is affected; the sensor is a TLS client."
    }
  }
]
```

## The CBOM

[`cbom-2.4.0.cdx.json`](../examples/output/cbom-2.4.0.cdx.json) lists
9 cryptographic assets, the 2 components that provide them, and the
assemblies those components sit in. The CRC32 entry is left out: a CRC
is not cryptography.

An algorithm, with `digest_size_bits` written as the parameter set:

```json
{
  "type": "cryptographic-asset",
  "bom-ref": "crypto-sha-256",
  "name": "SHA-256",
  "cryptoProperties": {
    "assetType": "algorithm",
    "algorithmProperties": { "primitive": "hash", "parameterSetIdentifier": "256" }
  },
  "description": "Certificate signatures, and the bootloader's image hash."
}
```

A key, linked to the algorithm it is used with (`algorithm_ref`), with
`location` written as evidence:

```json
{
  "type": "cryptographic-asset",
  "bom-ref": "crypto-device-private-key",
  "name": "Device Private Key",
  "cryptoProperties": {
    "assetType": "related-crypto-material",
    "relatedCryptoMaterialProperties": {
      "type": "private-key", "size": 256, "algorithmRef": "crypto-ecdsa-p256-sha256"
    }
  },
  "description": "Generated on the device at manufacture; never leaves it.",
  "evidence": { "occurrences": [ { "location": "Secure storage" } ] }
}
```

`provided_by` becomes CycloneDX `provides` dependencies. SHA-256 appears
under both the TLS library and the bootloader. Assets with no provider
(the certificate and keys) hang off the product:

```json
{ "ref": "application-firmware-third-party-exampletls",
  "provides": ["crypto-ecdsa-p256-sha256", "crypto-ecdh-p256", "crypto-aes-128-gcm",
               "crypto-sha-256", "crypto-tls-1-3"] },
{ "ref": "bootloader-third-party-exampleboot",
  "provides": ["crypto-sha-256", "crypto-ecdsa-p256-image-verification"] },
{ "ref": "product",
  "provides": ["crypto-device-certificate", "crypto-device-private-key",
               "crypto-firmware-signing-public-key"] }
```

`used_by` records the other side: the components that rely on an asset.
Each becomes a `dependsOn` from that component to the asset, the usual
way a CBOM says "this uses that". In the example the sensor application
uses TLS 1.3, and the bootloader customisations use the image-verification
signature:

```json
{ "ref": "application-firmware-first-party-sensor-application",
  "dependsOn": ["crypto-tls-1-3"] },
{ "ref": "bootloader-first-party-bootloader-customisations",
  "dependsOn": ["crypto-ecdsa-p256-image-verification"] }
```

That link lets the two documents be read together. If the review of
ExampleTLS adopts a release with a crypto fix, the CBOM shows which
algorithms and protocols that component provides.

## What changed between releases

Say firmware 2.5.0 takes ExampleTLS 3.6.1 (adopted, ticket SENS-142)
and ExampleNet IP Stack 2.2.0, but nobody assessed 2.2.0. With 2.4.0
tagged in git:

```bash
python -m sbom_tools.compare git:v2.4.0:examples/components.yaml examples/components.yaml
```

```markdown
## Version changes

| Component | From | To | Decision | Ticket | Reason |
|---|---|---|---|---|---|
| ExampleNet IP Stack | 2.1.0 | 2.2.0 | not recorded | - | - |
| ExampleTLS | 3.6.0 | 3.6.1 | adopt | SENS-142 | We validate server certificate chains on every connection. |

> **No review decision recorded for the new version of:** ExampleNet IP Stack.
```

The UI's **Changes** tab shows the same, and can compare against a
saved version or an SBOM from an earlier release.

## Seeing it in the UI

```bash
python -m sbom_tools.ui --manifest examples/components.yaml
```

The [UI guide](ui-guide.md) uses this same example for every
screenshot. The CBOM tab shows the links above as a tree: under each
component, the assets it provides (↳) and the assets it uses (⇢).
