#!/usr/bin/env node
/**
 * GitHub Action entrypoint for `xrechnung-kosit-action`.
 * Enforces fs.realpathSync workspace jail, zero runtime deps, safe annotation escaping,
 * optional live KoSIT HTTP validation, SARIF 2.1.0 export, and optional sticky PR comment.
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  extractXmlFromPdfBuffer,
  validateXmlBuffer,
  resolveRuleDocUrl,
  RULE_DOCS_URL,
  SELFHOST_KIT_URL,
} from "./xrechnung-engine.mjs";
import { buildPrCommentBody, upsertPrComment } from "./pr-comment.mjs";

const ALLOWED_EXTS = new Set([".xml", ".pdf"]);

export function escapeWorkflowCmd(val) {
  return String(val ?? "").replaceAll("%", "%25").replaceAll("\r", "%0D").replaceAll("\n", "%0A");
}

export function resolveInsideWorkspace(workspaceRootReal, relOrAbs) {
  if (!relOrAbs || typeof relOrAbs !== "string" || relOrAbs.includes("\0")) {
    throw new Error(`Invalid workspace path: ${String(relOrAbs)}`);
  }
  const candidate = path.resolve(workspaceRootReal, relOrAbs);
  let targetReal;
  if (fs.existsSync(candidate)) {
    targetReal = fs.realpathSync(candidate);
  } else {
    // Walk up to nearest existing ancestor so nested output dirs (e.g. out/report.json) work safely.
    const missingParts = [];
    let probe = candidate;
    while (!fs.existsSync(probe)) {
      const parent = path.dirname(probe);
      if (parent === probe) {
        throw new Error(`No existing ancestor for path: ${relOrAbs}`);
      }
      missingParts.unshift(path.basename(probe));
      probe = parent;
    }
    targetReal = path.join(fs.realpathSync(probe), ...missingParts);
  }
  const rel = path.relative(workspaceRootReal, targetReal);
  if (rel.startsWith("..") || path.isAbsolute(rel)) {
    throw new Error(`Path escapes workspace jail: ${relOrAbs}`);
  }
  return { abs: targetReal, rel: rel.split(path.sep).join("/") || "." };
}

export function collectInvoiceFiles(workspaceRootReal, rawPaths) {
  const entries = String(rawPaths || "")
    .split(/[\n,]+/)
    .map((s) => s.trim())
    .filter(Boolean);
  const out = [];
  const seen = new Set();

  const walk = (dirReal) => {
    const dirents = fs.readdirSync(dirReal, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
    for (const d of dirents) {
      if (d.name === ".git" || d.name === "node_modules") continue;
      const full = path.join(dirReal, d.name);
      const checked = resolveInsideWorkspace(workspaceRootReal, full);
      const st = fs.statSync(checked.abs);
      if (st.isDirectory()) walk(checked.abs);
      else if (st.isFile() && ALLOWED_EXTS.has(path.extname(d.name).toLowerCase()) && !seen.has(checked.abs)) {
        seen.add(checked.abs);
        out.push(checked);
      }
    }
  };

  for (const entry of entries) {
    const checked = resolveInsideWorkspace(workspaceRootReal, entry);
    if (!fs.existsSync(checked.abs)) {
      throw new Error(`Invoice path not found: ${entry}`);
    }
    const st = fs.statSync(checked.abs);
    if (st.isDirectory()) walk(checked.abs);
    else if (st.isFile() && !seen.has(checked.abs)) {
      seen.add(checked.abs);
      out.push(checked);
    }
  }
  return out;
}

export function buildSarif(report) {
  const results = [];
  const rulesMap = new Map();
  for (const fileRes of report.files || []) {
    for (const f of fileRes.findings || []) {
      if (!rulesMap.has(f.rule_id)) {
        rulesMap.set(f.rule_id, {
          id: f.rule_id,
          shortDescription: { text: f.title || f.rule_id },
          helpUri: f.doc_url || resolveRuleDocUrl(f.rule_id, f.message),
        });
      }
      results.push({
        ruleId: f.rule_id,
        level: f.severity === "ERROR" ? "error" : "warning",
        message: { text: `[${f.bt || "EN16931"}] ${f.message}` },
        locations: [
          {
            physicalLocation: {
              artifactLocation: { uri: String(fileRes.file || "").replaceAll("\\", "/") },
              region: { startLine: 1 },
            },
          },
        ],
      });
    }
  }
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "Liebreich XRechnung / ZUGFeRD / Peppol Validator",
            informationUri: RULE_DOCS_URL,
            version: "1.0.0",
            rules: [...rulesMap.values()],
          },
        },
        results,
      },
    ],
  };
}

async function validateWithOptionalKosit(xmlBuf, kositUrl, apiKey, fetchFn = globalThis.fetch) {
  const parsedUrl = new URL(kositUrl);
  if (parsedUrl.protocol !== "http:" && parsedUrl.protocol !== "https:") {
    throw new Error(`Unsupported kosit-url protocol: ${parsedUrl.protocol}`);
  }
  const headers = { "Content-Type": "application/xml; charset=utf-8" };
  if (apiKey) headers.Authorization = `Bearer ${apiKey}`;
  const resp = await fetchFn(parsedUrl.toString(), {
    method: "POST",
    headers,
    body: xmlBuf,
  });
  if (resp.status !== 200 && resp.status !== 406) {
    throw new Error(`KoSIT endpoint returned HTTP ${resp.status}`);
  }
  const body = await resp.text();
  const valid = resp.status === 200 && /valid="true"/.test(body) && /<[^>]*accept\b/.test(body);
  return { kositHttpStatus: resp.status, kositAccepted: valid, kositReportLength: body.length };
}

function setOutput(outputFile, name, val) {
  if (!outputFile) return;
  fs.appendFileSync(outputFile, `${name}=${String(val ?? "").replaceAll("\r", "").replaceAll("\n", " ")}\n`, "utf8");
}

function readInput(env, key, fallback = "") {
  const envKey = `INPUT_${key.toUpperCase()}`;
  return env[envKey] !== undefined ? String(env[envKey]).trim() : fallback;
}

export async function runAction(env = process.env, { fetchFn = globalThis.fetch } = {}) {
  const workspaceRoot = env.GITHUB_WORKSPACE || process.cwd();
  let workspaceRootReal;
  try {
    workspaceRootReal = fs.realpathSync(workspaceRoot);
  } catch (err) {
    console.error(`::error::Invalid workspace root: ${escapeWorkflowCmd(err.message)}`);
    return 2;
  }

  const rawFiles = readInput(env, "files", "invoices");
  const profile = readInput(env, "profile", "auto");
  const failOnError = readInput(env, "fail-on-error", "true").toLowerCase() !== "false";
  const failOnWarning = readInput(env, "fail-on-warning", "false").toLowerCase() === "true";
  const reportPathIn = readInput(env, "report-path", "xrechnung-report.json");
  const sarifPathIn = readInput(env, "sarif-path", "xrechnung-report.sarif");
  const kositUrl = readInput(env, "kosit-url", "");
  const apiKey = readInput(env, "api-key", "");
  const commentPr = readInput(env, "comment-pr", "false").toLowerCase() === "true";
  const githubToken = readInput(env, "github-token", "");

  let targets;
  try {
    targets = collectInvoiceFiles(workspaceRootReal, rawFiles);
  } catch (err) {
    console.error(`::error::${escapeWorkflowCmd(err.message)}`);
    return 2;
  }

  if (!targets.length) {
    console.error(`::error::No .xml or .pdf invoice files found for input '${escapeWorkflowCmd(rawFiles)}'.`);
    return 2;
  }

  const results = [];
  const engineMode = kositUrl ? "kosit-http" : "offline-zero-egress";

  for (const t of targets) {
    const buf = fs.readFileSync(t.abs);
    const isPdf = buf.subarray(0, 5).toString("latin1") === "%PDF-" || t.rel.toLowerCase().endsWith(".pdf");
    let xmlBuf = buf;
    let res;
    if (isPdf) {
      const ext = extractXmlFromPdfBuffer(buf);
      if (ext.errorCode) {
        res = {
          file: t.rel,
          valid: false,
          status: "FAIL",
          zeroEgress: !kositUrl,
          syntax: "PDF (unsafe/oversize)",
          profile,
          errorCount: 1,
          warningCount: 0,
          findings: [{ rule_id: ext.errorCode, severity: "ERROR", bt: "PDF/A-3", title: ext.errorCode, message: ext.errorMsg, doc_url: resolveRuleDocUrl("ZUGFERD-NO-XML") }],
        };
      } else if (!ext.xml) {
        res = {
          file: t.rel,
          valid: false,
          status: "FAIL",
          zeroEgress: !kositUrl,
          syntax: "PDF (no embedded XML)",
          profile,
          errorCount: 1,
          warningCount: 0,
          findings: [{ rule_id: "ZUGFERD-NO-XML", severity: "ERROR", bt: "PDF/A-3", title: "No embedded EN 16931 XML", message: "PDF lacks embedded ZUGFeRD/Factur-X XML.", doc_url: resolveRuleDocUrl("ZUGFERD-NO-XML") }],
        };
      } else {
        xmlBuf = ext.xml;
        res = validateXmlBuffer(xmlBuf, { fileLabel: t.rel, profile });
        res.syntax = `ZUGFeRD/Factur-X PDF (${res.syntax})`;
      }
    } else {
      res = validateXmlBuffer(buf, { fileLabel: t.rel, profile });
    }

    if (kositUrl && xmlBuf && res.syntax !== "PDF (no embedded XML)" && res.syntax !== "PDF (unsafe/oversize)") {
      try {
        const kositRes = await validateWithOptionalKosit(xmlBuf, kositUrl, apiKey, fetchFn);
        res.zeroEgress = false;
        res.kosit = kositRes;
        if (!kositRes.kositAccepted) {
          res.valid = false;
          res.status = "FAIL";
          res.errorCount += 1;
          res.findings.push({
            rule_id: "KOSIT-REJECTED",
            severity: "ERROR",
            bt: "KoSIT",
            title: "Rejected by KoSIT Validator",
            message: `KoSIT endpoint returned HTTP ${kositRes.kositHttpStatus} (not accepted).`,
            doc_url: RULE_DOCS_URL,
          });
        }
      } catch (err) {
        console.error(`::error::KoSIT validation failed for ${escapeWorkflowCmd(t.rel)}: ${escapeWorkflowCmd(err.message)}`);
        return 2;
      }
    }

    for (const f of res.findings || []) {
      const level = f.severity === "ERROR" ? "error" : "warning";
      console.log(`::${level} file=${escapeWorkflowCmd(t.rel)},line=1::[${escapeWorkflowCmd(f.rule_id)}] ${escapeWorkflowCmd(f.message)}`);
    }
    results.push(res);
  }

  const errorsCount = results.reduce((s, r) => s + (r.errorCount || 0), 0);
  const warningsCount = results.reduce((s, r) => s + (r.warningCount || 0), 0);
  const filesFailed = results.filter((r) => !r.valid).length;
  const allValid = filesFailed === 0;

  const report = {
    schema: "liebreich-xrechnung-report/v1",
    valid: allValid,
    engineMode,
    filesChecked: results.length,
    filesFailed,
    errorsCount,
    warningsCount,
    files: results,
    ruleDocsUrl: RULE_DOCS_URL,
    selfHostKitUrl: SELFHOST_KIT_URL,
  };

  let outReport = "";
  let outSarif = "";
  try {
    if (reportPathIn) {
      const dst = resolveInsideWorkspace(workspaceRootReal, reportPathIn);
      fs.mkdirSync(path.dirname(dst.abs), { recursive: true });
      fs.writeFileSync(dst.abs, JSON.stringify(report, null, 2), "utf8");
      outReport = dst.rel;
    }
    if (sarifPathIn) {
      const dst = resolveInsideWorkspace(workspaceRootReal, sarifPathIn);
      fs.mkdirSync(path.dirname(dst.abs), { recursive: true });
      fs.writeFileSync(dst.abs, JSON.stringify(buildSarif(report), null, 2), "utf8");
      outSarif = dst.rel;
    }
  } catch (err) {
    console.error(`::error::Failed writing report outside workspace: ${escapeWorkflowCmd(err.message)}`);
    return 2;
  }

  const prBody = buildPrCommentBody(report);
  if (env.GITHUB_STEP_SUMMARY) {
    fs.appendFileSync(env.GITHUB_STEP_SUMMARY, prBody + "\n", "utf8");
  }

  if (commentPr && githubToken && env.GITHUB_REPOSITORY && env.GITHUB_EVENT_PATH && fs.existsSync(env.GITHUB_EVENT_PATH)) {
    try {
      const evt = JSON.parse(fs.readFileSync(env.GITHUB_EVENT_PATH, "utf8"));
      const prNumber = evt?.pull_request?.number || evt?.number;
      if (prNumber) {
        const resCmt = await upsertPrComment({
          token: githubToken,
          repo: env.GITHUB_REPOSITORY,
          prNumber,
          body: prBody,
          fetchFn,
        });
        if (!resCmt.posted) {
          console.log(`::notice::PR comment skipped (${escapeWorkflowCmd(resCmt.reason || resCmt.status)}).`);
        }
      }
    } catch (err) {
      console.log(`::notice::PR comment failed gracefully: ${escapeWorkflowCmd(err.message)}`);
    }
  }

  setOutput(env.GITHUB_OUTPUT, "valid", allValid ? "true" : "false");
  setOutput(env.GITHUB_OUTPUT, "files_checked", results.length);
  setOutput(env.GITHUB_OUTPUT, "files_failed", filesFailed);
  setOutput(env.GITHUB_OUTPUT, "errors_count", errorsCount);
  setOutput(env.GITHUB_OUTPUT, "warnings_count", warningsCount);
  setOutput(env.GITHUB_OUTPUT, "engine_mode", engineMode);
  setOutput(env.GITHUB_OUTPUT, "report_path", outReport);
  setOutput(env.GITHUB_OUTPUT, "sarif_path", outSarif);

  if ((failOnError && !allValid) || (failOnWarning && warningsCount > 0)) {
    return 1;
  }
  return 0;
}

let isDirect = false;
if (process.argv[1]) {
  try {
    isDirect = fs.realpathSync(process.argv[1]) === fs.realpathSync(fileURLToPath(import.meta.url));
  } catch {
    isDirect = false;
  }
}
if (isDirect) {
  runAction().then((code) => process.exit(code));
}
