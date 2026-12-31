# Liebreich XRechnung / ZUGFeRD / Peppol CI Gate (`xrechnung-kosit-action`)

Zero-dependency GitHub Action (`node20`) validating **XRechnung 3.0.2**, **ZUGFeRD 2.3 / Factur-X PDF/A-3**, and **Peppol EN 16931** XML invoices directly inside Pull Requests — **100% offline zero-egress by default** (no invoice bytes ever leave your runner).

## Why Teams Add This Before `01.01.2027`

Germany's B2B e-invoicing mandate requires structured EN 16931 reception & rollout without silent arithmetic (`BR-CO-10`, `BR-S-08`, `BR-CO-15`, `BR-CO-17`), contact (`BR-DE-2`), payment (`BR-DE-1`), Leitweg-ID Mod-97 (`BR-DE-15`), or Peppol (`PEPPOL-EN16931-R008`, `R054`) rejections. Catch broken ERP templates on every PR before customers reject them.

## Features

- **Zero npm dependencies · 100% offline by default** (`zeroEgress: true`)
- **UBL 2.1, UN/CEFACT CII & ZUGFeRD/Factur-X PDF/A-3** extraction with zip-bomb `maxOutputLength` protection
- **UTF-8 / UTF-16 LE/BE BOM / ISO-8859-1 / cp1252** decoding for real DATEV/Sage/.NET exports
- **Exact BigInt cent arithmetic** (`0` floating-point rounding bugs)
- **XXE / DOCTYPE / ENTITY & null-byte rejection** + `fs.realpathSync` workspace jail
- **Optional KoSIT v1.6.3 HTTP mode** (`kosit-url` input) for self-hosted Docker KoSIT runners
- **SARIF 2.1.0 + JSON + `$GITHUB_STEP_SUMMARY` + sticky PR comment** linking straight to exact error guides under [`liebreichsoftware.com/tools/de/xrechnung-fehler/`](https://liebreichsoftware.com/tools/de/xrechnung-fehler/)

## Quickstart

```yaml
- uses: Liebreich-Software/xrechnung-kosit-action@v1
  with:
    files: "invoices"
    profile: "xrechnung-3.0"
    fail-on-error: "true"
    comment-pr: "true"
    github-token: ${{ github.token }}
```

## Full KoSIT v1.6.3 Air-Gapped Self-Host Kit

Need full Schematron KoSIT v1.6.3 validation inside your private network / ERP pipeline?
- Live validator & single-error diagnosis: [liebreichsoftware.com/tools/de/xrechnung-zugferd-pruefen/](https://liebreichsoftware.com/tools/de/xrechnung-zugferd-pruefen/)
- Air-gapped RAM-only Docker Self-Host Kit (`€490/yr` Single Company · `€1,490/yr` Agency/System House, final prices § 19 UStG, zero phone-home): [liebreichsoftware.com/de/kosit-selfhost-kanzlei/](https://liebreichsoftware.com/de/kosit-selfhost-kanzlei/)
- 48h Export Fix Pack (`€390`, § 19 UStG): [liebreichsoftware.com/de/e-rechnung-48h-fix/](https://liebreichsoftware.com/de/e-rechnung-48h-fix/)

## Legal Notice

Technical validation output only; no legal or tax advice (§ 2 RDG). Final prices per § 19 UStG (no VAT charged).
