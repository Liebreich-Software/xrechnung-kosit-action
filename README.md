# Liebreich XRechnung / ZUGFeRD / Peppol KoSIT CI Gate (`xrechnung-kosit-action` · `v1.1.2`)

[![CI](https://github.com/Liebreich-Software/xrechnung-kosit-action/actions/workflows/ci.yml/badge.svg)](https://github.com/Liebreich-Software/xrechnung-kosit-action/actions/workflows/ci.yml)
[![Release v1.1.2](https://img.shields.io/badge/release-v1.1.2-16a34a.svg)](https://github.com/Liebreich-Software/xrechnung-kosit-action/releases/tag/v1.1.2)

Zero-dependency GitHub Action (`node20`) that runs **real KoSIT Validator v1.6.3** (`itplr-kosit/validator` + `validator-configuration-xrechnung` `2026-08-31`) **directly inside your CI runner** — with **SHA-256 pinning**, **single-JVM batching**, **0 invoice bytes uploaded**, **SARIF 2.1.0**, and **sticky PR comments**.

> **Honesty notice (`v1.1.0`):** In `v1.0.0`, the default mode only ran a local JS heuristic unless `kosit-url` was set. As of **`v1.1.0`**, **`engine: "kosit"` is the default** and fails closed (exit `2`) if Java is missing or a SHA-256 digest fails — **never** silently downgrading to a heuristic.

## 15-Second Live XRechnung / ZUGFeRD & KoSIT Walkthrough

![XRechnung & ZUGFeRD 15s Live KoSIT Validator Walkthrough](https://liebreichsoftware.com/assets/demos/demo_01_xrechnung_kosit_pdf.webp)

> **Enterprise Procurement & Security Review:** [1-Page Zero-Egress Security & GDPR AVV (PDF, 97 KB)](https://liebreichsoftware.com/assets/docs/liebreich-zero-egress-security-avv-2027.pdf) · [2-Page CAIQ-Lite v4.0.3 (PDF, 125 KB)](https://liebreichsoftware.com/assets/docs/liebreich-enterprise-caiq-lite-2027.pdf) · [CycloneDX 1.5 SBOM Index (JSON)](https://liebreichsoftware.com/assets/docs/liebreich-sbom-index-2027.json) · [15s Live KoSIT Demo MP4 (234 KB)](https://liebreichsoftware.com/assets/demos/demo_01_xrechnung_kosit_pdf.mp4) · [Try Live RAM-Only Validator](https://liebreichsoftware.com/tools/de/xrechnung-zugferd-pruefen/?lang=en) · [SECURITY.md](SECURITY.md).

## Validation Modes (Explicit & Separated)

| `engine` | What actually executes | Network egress | When to use |
| :--- | :--- | :--- | :--- |
| **`kosit` (default)** | **Real KoSIT Validator v1.6.3** (XSD + EN 16931 + XRechnung 3.0.2 Schematron) in one local JVM batch + optional clearly tagged `liebreich-supplemental` checks (Leitweg-ID Mod-97-10 `BR-DE-15-CHECKSUM`, IBAN Mod-97) | Downloads **only** public SHA-256-pinned JAR (`10.2 MiB` / `10.6 MB`) & config ZIP (`0.5 MB`) once into `$RUNNER_TEMP`; **0 invoice bytes leave the runner** (or pass `kosit-jar-path` + `kosit-config-dir` for 100% air-gapped runners) | Authoritative PR/CI validation |
| **`kosit-http`** | Sends XML to your self-hosted KoSIT v1.6.3 HTTP daemon (`kosit-url`) and parses the returned VARL XML report (`rep:report`) | Only to your configured `kosit-url` | Shared internal KoSIT server / `liebreich-selfhost-kit` |
| **`quick-offline`** | Zero-JVM JS pre-check heuristic (**NOT KoSIT Schematron** — emits loud warning & disclaimer in stdout, JSON, SARIF, PR comment, and Step Summary) | **0 bytes** | Optional `< 1s` pre-commit / Java-less runners |

## Pinned Upstream Artifacts (SHA-256 Verified)

- `validator-1.6.3-standalone.jar` (`itplr-kosit/validator` `v1.6.3`)
  `sha256: 799e64befca97d4080e03608c80b85dd5a5ecc5f4ae4f35d1116ec2855b9a7c9`
- `xrechnung-3.0.2-validator-configuration-2026-08-31.zip` (`itplr-kosit/validator-configuration-xrechnung` `v2026-08-31`)
  `sha256: 2530cd107c414511c5d0462ec10f886910395abfca820db82e83d70bf01221a8`

Pure-Node ZIP extraction blocks Zip-Slip traversal, symlinks, and decompression bombs. Every invoice is passed to `java` via `execFileSync(..., { shell: false })` under sanitized temp filenames after XXE/null-byte pre-guards.

## Why Supplemental Checks Matter (`BR-DE-15` vs `BR-DE-15-CHECKSUM`)

- Missing `BT-10` (`BuyerReference`) triggers real **KoSIT `BR-DE-15`** (`source: "kosit-v1.6.3"`, tested red in CI via `fixtures/invalid-br-de-15-ubl.xml`).
- An invalid Leitweg-ID ISO 7064 Mod-97-10 check digit (e.g. `991-12345-67` instead of `991-12345-73`) is **accepted by KoSIT Schematron** — our optional supplemental check (`supplemental-checks: "true"`) catches it as `BR-DE-15-CHECKSUM` (`source: "liebreich-supplemental"`, tested red in CI via `fixtures/invalid-leitweg-checksum-ubl.xml`) without ever conflating it with KoSIT findings.

## Quickstart (`@v1` -> `v1.1.2`)

Local zero-JVM developer companions: `brew install liebreich-software/tap/xrechnung-cli` · `uvx liebreich xrechnung ./invoice.xml` · `npx -y liebreich-mcp-compliance xrechnung-local ./invoice.xml`.

```yaml
- uses: actions/setup-java@v4
  with:
    distribution: temurin
    java-version: "21"

- uses: Liebreich-Software/xrechnung-kosit-action@v1
  with:
    files: "invoices"
    engine: "kosit"
    supplemental-checks: "true"
    fail-on-error: "true"
    comment-pr: "true"
    github-token: ${{ github.token }}
```

### Air-Gapped Runner (0 Downloads)

```yaml
- uses: Liebreich-Software/xrechnung-kosit-action@v1
  with:
    files: "invoices"
    kosit-jar-path: "/opt/kosit/validator-1.6.3-standalone.jar"
    kosit-config-dir: "/opt/kosit/config"
```

## Links, Benchmark Study & Self-Host Kit

- **Empirical Benchmark Study (DE):** [KoSIT v1.6.3 E-Rechnung 2027 Validator Benchmark (`XPTY0004` & Blindspots)](https://liebreichsoftware.com/studien/kosit-xrechnung-2027-validator-benchmark/) — reproduces **7/7** repeated EN 16931 singleton nodes where Saxon throws `XPTY0004` while KoSIT `varl/1` still emits `valid="true"` with `0` Schematron messages (`validator#214` / `#148`), plus [EN 2027 XRechnung Fix Overview](https://liebreichsoftware.com/en/germany-einvoicing-2027-xrechnung-fix/).

- Online check & rule guides: [liebreichsoftware.com/tools/de/xrechnung-zugferd-pruefen/?lang=en](https://liebreichsoftware.com/tools/de/xrechnung-zugferd-pruefen/?lang=en) · [Error code docs](https://liebreichsoftware.com/tools/de/xrechnung-fehler/) · [1-Page Zero-Egress Security & GDPR AVV Dossier (PDF)](https://liebreichsoftware.com/assets/docs/liebreich-zero-egress-security-avv-2027.pdf)
- Air-gapped Docker Self-Host Kit (RAM-only KoSIT v1.6.3, `€490/yr` Company · `€1,490/yr` Agency, Steuerbefreiung für Kleinunternehmer gemäß § 19 UStG.): [DE](https://liebreichsoftware.com/de/kosit-selfhost-kanzlei/) · [Buy €490](https://liebreichsoftware.com/pricing/?plan=selfhost-company-490#instant-checkout) · [Buy €1,490](https://liebreichsoftware.com/pricing/?plan=selfhost-agency-1490#instant-checkout) · [Quote PDF (EN)](https://liebreichsoftware.com/api/v1/checkout/quote-pdf?product_id=selfhost-company-490&lang=en)
- 48h Export Fix Pack (`€390`, § 19 UStG): [liebreichsoftware.com/de/e-rechnung-48h-fix/](https://liebreichsoftware.com/de/e-rechnung-48h-fix/)

## Legal Notice

Technical validation output only; no legal or tax advice (§ 2 RDG). Independent project — not affiliated with or endorsed by KoSIT / Xeinkauf. Steuerbefreiung für Kleinunternehmer gemäß § 19 UStG.
