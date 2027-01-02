/**
 * Zero-dependency sticky PR comment formatter & poster for GitHub Pull Requests.
 * Escapes untrusted XML/filename values to block Markdown/HTML injection.
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { KOSIT_VALIDATOR_URL, RULE_DOCS_URL, SELFHOST_KIT_URL, FIX_PACK_URL } from "./xrechnung-engine.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PKG_VERSION = JSON.parse(fs.readFileSync(path.join(__dirname, "..", "package.json"), "utf8")).version || "1.1.0";

export const COMMENT_MARKER = "<!-- xrechnung-kosit-action -->";

export function escapeMd(val) {
  return String(val ?? "")
    .replaceAll("\r", " ")
    .replaceAll("\n", " ")
    .replaceAll("|", "\\|")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll("`", "'")
    .slice(0, 220);
}

export function buildPrCommentBody(report) {
  const badge = report.valid ? "PASS" : "FAIL";
  const engineLabel =
    report.engineMode === "kosit-local"
      ? `KoSIT Validator v${report.kositVersion || "1.6.3"} (local JVM, XRechnung 3.0.2)`
      : report.engineMode === "kosit-http"
      ? "KoSIT HTTP Daemon"
      : "quick-offline-heuristic (NOT KoSIT Schematron)";

  const lines = [
    COMMENT_MARKER,
    `## Liebreich XRechnung / ZUGFeRD / Peppol CI Gate — **${badge}**`,
    "",
  ];

  if (report.engineMode === "quick-offline-heuristic") {
    lines.push(
      "> **Warning:** `engine: quick-offline` ran a fast JS heuristic pre-check only — **NOT** KoSIT XSD/Schematron validation. Use default `engine: kosit` (real KoSIT v1.6.3) for authoritative checks.",
      ""
    );
  }

  lines.push(
    `| Metric | Value |`,
    `| :--- | :--- |`,
    `| Engine | \`${escapeMd(engineLabel)}\` |`,
    `| Files Checked | ${report.filesChecked} |`,
    `| Files Failed | ${report.filesFailed} |`,
    `| Errors | ${report.errorsCount} |`,
    `| Warnings | ${report.warningsCount} |`,
    ""
  );

  const allFindings = [];
  for (const r of report.files || []) {
    for (const f of r.findings || []) {
      allFindings.push({ file: r.file, ...f });
    }
  }

  if (allFindings.length) {
    lines.push("### Findings (showing up to 20)", "");
    lines.push("| Severity | Source | File | Rule | Message | Guide |");
    lines.push("| :--- | :--- | :--- | :--- | :--- | :--- |");
    for (const f of allFindings.slice(0, 20)) {
      const docUrl = /^https:\/\/liebreichsoftware\.com\//.test(f.doc_url || "") ? f.doc_url : RULE_DOCS_URL;
      const srcLabel = f.source || f.bt || "EN16931";
      lines.push(
        `| ${escapeMd(f.severity)} | \`${escapeMd(srcLabel)}\` | \`${escapeMd(f.file)}\` | \`${escapeMd(f.rule_id)}\` | ${escapeMd(f.message)} | [Docs](${docUrl}) |`
      );
    }
    if (allFindings.length > 20) {
      lines.push("", `_${allFindings.length - 20} additional findings omitted; inspect uploaded JSON/SARIF artifact._`);
    }
    lines.push("");
  } else {
    lines.push("All checked invoices passed with `0` blocking errors and `0` warnings.", "");
  }

  lines.push(
    "---",
    `- Error code guides (DE/EN): [${RULE_DOCS_URL}](${RULE_DOCS_URL})`,
    `- Live KoSIT v1.6.3 report (incl. fail-closed **XPTY0004_SILENT_CRASH_GUARD** for \`validator#214\`), Batch-25 Cross-Device GoBD ZIP (€19) & 48h fix (€390): [Validator](${KOSIT_VALIDATOR_URL}) · [Batch-25 GoBD ZIP](https://liebreichsoftware.com/tools/de/xrechnung-zugferd-pruefen/?paket=erechnung-batch25-19#batch25-root) · [48h Fix](${FIX_PACK_URL})`,
    `- Air-gapped Docker Self-Host Kit (100% RAM-only KoSIT v1.6.3, €490/yr Company · €1,490/yr Agency, final § 19 UStG): [${SELFHOST_KIT_URL}](${SELFHOST_KIT_URL}) · [No card? Ed25519 Quote PDF](https://liebreichsoftware.com/api/v1/checkout/quote-pdf?product_id=selfhost-company-490&lang=en)`
  );
  return lines.join("\n");
}

export async function upsertPrComment({
  token,
  repo,
  prNumber,
  body,
  fetchFn = globalThis.fetch,
  apiBase = "https://api.github.com",
}) {
  if (!token || !repo || !prNumber || !/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(repo)) {
    return { posted: false, reason: "missing_context" };
  }
  const headers = {
    Accept: "application/vnd.github+json",
    Authorization: `Bearer ${token}`,
    "User-Agent": `xrechnung-kosit-action/${PKG_VERSION}`,
    "Content-Type": "application/json",
  };
  const listUrl = `${apiBase}/repos/${repo}/issues/${Number(prNumber)}/comments?per_page=100`;
  const listResp = await fetchFn(listUrl, { method: "GET", headers });
  if (!listResp.ok) {
    return { posted: false, reason: `list_http_${listResp.status}` };
  }
  const comments = await listResp.json();
  const existing = Array.isArray(comments)
    ? comments.find((c) => typeof c?.body === "string" && c.body.includes(COMMENT_MARKER))
    : null;

  if (existing && existing.id) {
    const patchResp = await fetchFn(`${apiBase}/repos/${repo}/issues/comments/${existing.id}`, {
      method: "PATCH",
      headers,
      body: JSON.stringify({ body }),
    });
    return { posted: patchResp.ok, updated: true, status: patchResp.status };
  }
  const postResp = await fetchFn(`${apiBase}/repos/${repo}/issues/${Number(prNumber)}/comments`, {
    method: "POST",
    headers,
    body: JSON.stringify({ body }),
  });
  return { posted: postResp.ok, updated: false, status: postResp.status };
}
