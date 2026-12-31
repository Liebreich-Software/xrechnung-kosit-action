#!/usr/bin/env node
/**
 * GitHub Action entrypoint for `xrechnung-kosit-action` v1.1.0.
 *
 * Default engine (`kosit`):
 *   - Downloads & caches SHA-256-pinned `itplr-kosit/validator` v1.6.3 and
 *     `validator-configuration-xrechnung` 2026-08-31 (or uses pre-installed air-gapped paths).
 *   - Runs REAL Java KoSIT XSD + EN 16931 + XRechnung 3.0.2 Schematron locally (0 invoice bytes uploaded).
 *   - Fails closed (exit 2) if Java is missing or SHA-256 verification fails — NO silent fallback.
 *   - Optionally appends clearly tagged supplemental checks (`liebreich-supplemental`) that KoSIT
 *     Schematron omits (Leitweg-ID Mod-97-10 BR-DE-15-CHECKSUM, IBAN Mod-97).
 *
 * Alternative engines:
 *   - `kosit-http`: POSTs XML to a self-hosted KoSIT v1.6.3 HTTP daemon and parses VARL XML report.
 *   - `quick-offline`: Explicit opt-in JS heuristic pre-check (loudly marked NOT KoSIT Schematron).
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
import {
  KOSIT_VERSION,
  KOSIT_CONFIG_VERSION,
  checkJavaAvailable,
  ensureKositRuntime,
  parseKositReportXml,
  runKositBatch,
} from "./kosit-runner.mjs";
import { buildPrCommentBody, upsertPrComment } from "./pr-comment.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PKG_VERSION = JSON.parse(fs.readFileSync(path.join(__dirname, "..", "package.json"), "utf8")).version || "1.1.0";
const ALLOWED_EXTS = new Set([".xml", ".pdf"]);
const SUPPLEMENTAL_RULE_IDS = new Set(["BR-DE-15-CHECKSUM", "IBAN-MOD97"]);
const QUICK_OFFLINE_DISCLAIMER =
  "quick-offline mode runs a zero-JVM JS heuristic pre-check only — NOT KoSIT XSD/Schematron validation. Set engine: 'kosit' (default) for KoSIT v1.6.3 validation.";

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
      if (f.severity === "INFO") continue;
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
        message: { text: `[${f.source || f.bt || "EN16931"}] ${f.message}` },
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
            name:
              report.engineMode === "kosit-local"
                ? `Liebreich XRechnung Gate (KoSIT Validator ${report.kositVersion || KOSIT_VERSION})`
                : report.engineMode === "kosit-http"
                ? "Liebreich XRechnung Gate (KoSIT HTTP)"
                : "Liebreich XRechnung Gate (quick-offline heuristic — NOT KoSIT)",
            informationUri: RULE_DOCS_URL,
            version: PKG_VERSION,
            rules: [...rulesMap.values()],
          },
        },
        results,
      },
    ],
  };
}

function mapKositReportToFindings(kositRes) {
  const findings = [];
  if (kositRes.noScenarioMatched) {
    findings.push({
      rule_id: "KOSIT-NO-SCENARIO",
      severity: "ERROR",
      bt: "BT-24",
      source: "kosit-v1.6.3",
      title: "No KoSIT validation scenario matched",
      message: "KoSIT Validator could not match the XML CustomizationID / root element to any XRechnung 3.0.2 or EN 16931 scenario.",
      doc_url: resolveRuleDocUrl("BR-DE-21", "NOSCENARIOMATCHED"),
    });
  }
  for (const m of kositRes.messages || []) {
    findings.push({
      rule_id: m.code,
      severity: m.severity,
      bt: m.location || "KoSIT",
      source: "kosit-v1.6.3",
      title: m.code,
      message: m.text,
      location: m.location || "",
      doc_url: resolveRuleDocUrl(m.code, m.text),
    });
  }
  if (!kositRes.accepted && !findings.some((f) => f.severity === "ERROR")) {
    findings.push({
      rule_id: "KOSIT-REJECTED",
      severity: "ERROR",
      bt: "KoSIT",
      source: "kosit-v1.6.3",
      title: "Rejected by KoSIT Validator",
      message: "KoSIT assessment rejected the document without an explicit error message element.",
      doc_url: RULE_DOCS_URL,
    });
  }
  return findings;
}

async function validateWithKositHttp(xmlBuf, kositUrl, apiKey, fetchFn = globalThis.fetch) {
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
  const parsed = parseKositReportXml(body);
  return {
    ...parsed,
    kositHttpStatus: resp.status,
    kositReportLength: body.length,
  };
}

function setOutput(outputFile, name, val) {
  if (!outputFile) return;
  fs.appendFileSync(outputFile, `${name}=${String(val ?? "").replaceAll("\r", "").replaceAll("\n", " ")}\n`, "utf8");
}

function readInput(env, key, fallback = "") {
  const envKey = `INPUT_${key.toUpperCase()}`;
  return env[envKey] !== undefined ? String(env[envKey]).trim() : fallback;
}

function resolveEngineMode(rawEngine, kositUrl) {
  const e = String(rawEngine || "").trim().toLowerCase();
  if (e === "quick-offline") return "quick-offline-heuristic";
  if (e === "kosit-http") {
    if (!kositUrl) throw new Error("engine='kosit-http' requires non-empty 'kosit-url'.");
    return "kosit-http";
  }
  if (!e || e === "kosit" || e === "kosit-local") {
    return kositUrl ? "kosit-http" : "kosit-local";
  }
  throw new Error(`Invalid engine '${rawEngine}'. Allowed: 'kosit', 'kosit-http', 'quick-offline'.`);
}

function hasUnsafeXmlPrecheck(xmlBuf) {
  const head = xmlBuf.subarray(0, 65536).toString("latin1");
  if (xmlBuf.includes(0x00)) {
    // Allow UTF-16 BOM documents through to decoder/validator.
    const isUtf16 =
      (xmlBuf.length >= 2 && xmlBuf[0] === 0xff && xmlBuf[1] === 0xfe) ||
      (xmlBuf.length >= 2 && xmlBuf[0] === 0xfe && xmlBuf[1] === 0xff);
    if (!isUtf16) {
      return { rule_id: "XML-NULL-BYTE", message: "XML payload contains null bytes (rejected before validator)." };
    }
  }
  if (/<!\s*(DOCTYPE|ENTITY)\b/i.test(head)) {
    return { rule_id: "XML-XXE-GUARD", message: "DOCTYPE/ENTITY declarations are forbidden (XXE defense)." };
  }
  return null;
}

export async function runAction(env = process.env, deps = {}) {
  const fetchFn = deps.fetchFn || globalThis.fetch;
  const checkJavaFn = deps.checkJavaFn || checkJavaAvailable;
  const ensureRuntimeFn = deps.ensureRuntimeFn || ensureKositRuntime;
  const runKositBatchFn = deps.runKositBatchFn || runKositBatch;

  const workspaceRoot = env.GITHUB_WORKSPACE || process.cwd();
  let workspaceRootReal;
  try {
    workspaceRootReal = fs.realpathSync(workspaceRoot);
  } catch (err) {
    console.error(`::error::Invalid workspace root: ${escapeWorkflowCmd(err.message)}`);
    return 2;
  }

  const rawFiles = readInput(env, "files", "invoices");
  const rawEngine = readInput(env, "engine", "kosit");
  const profile = readInput(env, "profile", "auto");
  const supplementalChecks = readInput(env, "supplemental-checks", "true").toLowerCase() !== "false";
  const failOnError = readInput(env, "fail-on-error", "true").toLowerCase() !== "false";
  const failOnWarning = readInput(env, "fail-on-warning", "false").toLowerCase() === "true";
  const reportPathIn = readInput(env, "report-path", "xrechnung-report.json");
  const sarifPathIn = readInput(env, "sarif-path", "xrechnung-report.sarif");
  const kositJarPath = readInput(env, "kosit-jar-path", "");
  const kositConfigDir = readInput(env, "kosit-config-dir", "");
  const kositCacheDir = readInput(env, "kosit-cache-dir", "");
  const kositUrl = readInput(env, "kosit-url", "");
  const apiKey = readInput(env, "api-key", "");
  const commentPr = readInput(env, "comment-pr", "false").toLowerCase() === "true";
  const githubToken = readInput(env, "github-token", "");

  let engineMode;
  try {
    engineMode = resolveEngineMode(rawEngine, kositUrl);
  } catch (err) {
    console.error(`::error::${escapeWorkflowCmd(err.message)}`);
    return 2;
  }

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

  if (engineMode === "quick-offline-heuristic") {
    console.log(`::warning::${QUICK_OFFLINE_DISCLAIMER}`);
  }

  // Prepare real KoSIT local runtime up front (fail-closed — zero silent fallback!).
  let kositRuntime = null;
  if (engineMode === "kosit-local") {
    const javaCheck = checkJavaFn();
    if (!javaCheck.available) {
      console.error(`::error::${escapeWorkflowCmd(javaCheck.error)}`);
      return 2;
    }
    try {
      kositRuntime = await ensureRuntimeFn({
        jarPath: kositJarPath,
        configDir: kositConfigDir,
        cacheDir: kositCacheDir,
        fetchFn,
      });
    } catch (err) {
      console.error(`::error::KoSIT runtime setup failed (fail-closed): ${escapeWorkflowCmd(err.message)}`);
      return 2;
    }
  }

  // Phase 1: Read files, extract PDF XML, apply XXE/null-byte pre-guards.
  const prepared = [];
  const kositQueue = [];

  for (const t of targets) {
    const buf = fs.readFileSync(t.abs);
    const isPdf = buf.subarray(0, 5).toString("latin1") === "%PDF-" || t.rel.toLowerCase().endsWith(".pdf");
    let xmlBuf = buf;
    let syntax = "XML";
    let preError = null;

    if (isPdf) {
      const ext = extractXmlFromPdfBuffer(buf);
      if (ext.errorCode) {
        xmlBuf = null;
        syntax = "PDF (unsafe/oversize)";
        preError = { rule_id: ext.errorCode, bt: "PDF/A-3", message: ext.errorMsg, doc_url: resolveRuleDocUrl("ZUGFERD-NO-XML") };
      } else if (!ext.xml) {
        xmlBuf = null;
        syntax = "PDF (no embedded XML)";
        preError = { rule_id: "ZUGFERD-NO-XML", bt: "PDF/A-3", message: "PDF lacks embedded ZUGFeRD/Factur-X XML.", doc_url: resolveRuleDocUrl("ZUGFERD-NO-XML") };
      } else {
        xmlBuf = ext.xml;
        syntax = "ZUGFeRD/Factur-X PDF";
      }
    }

    if (xmlBuf && !preError) {
      const unsafe = hasUnsafeXmlPrecheck(xmlBuf);
      if (unsafe) {
        preError = {
          rule_id: unsafe.rule_id,
          bt: "XML",
          message: unsafe.message,
          doc_url: RULE_DOCS_URL,
        };
        xmlBuf = null;
      }
    }

    const item = { target: t, xmlBuf, syntax, preError };
    prepared.push(item);
    if (xmlBuf && engineMode === "kosit-local") {
      kositQueue.push({ key: t.rel, xmlBuf });
    }
  }

  // Phase 2: Execute single-JVM KoSIT batch when in kosit-local mode.
  const kositByKey = new Map();
  if (engineMode === "kosit-local" && kositQueue.length) {
    try {
      const batchRes = runKositBatchFn(kositQueue, kositRuntime);
      for (const r of batchRes) kositByKey.set(r.key, r);
    } catch (err) {
      console.error(`::error::KoSIT Validator execution failed: ${escapeWorkflowCmd(err.message)}`);
      return 2;
    }
  }

  // Phase 3: Build per-file results.
  const results = [];
  for (const item of prepared) {
    const t = item.target;
    let res;

    if (item.preError) {
      res = {
        file: t.rel,
        valid: false,
        status: "FAIL",
        zeroEgress: engineMode !== "kosit-http",
        syntax: item.syntax,
        profile,
        engineMode,
        errorCount: 1,
        warningCount: 0,
        infoCount: 0,
        findings: [
          {
            rule_id: item.preError.rule_id,
            severity: "ERROR",
            bt: item.preError.bt,
            source: "pre-guard",
            title: item.preError.rule_id,
            message: item.preError.message,
            doc_url: item.preError.doc_url,
          },
        ],
      };
    } else if (engineMode === "quick-offline-heuristic") {
      const heur = validateXmlBuffer(item.xmlBuf, { fileLabel: t.rel, profile });
      res = {
        ...heur,
        engineMode,
        disclaimer: QUICK_OFFLINE_DISCLAIMER,
        syntax: item.syntax === "ZUGFeRD/Factur-X PDF" ? `ZUGFeRD/Factur-X PDF (${heur.syntax})` : heur.syntax,
        infoCount: 0,
        findings: (heur.findings || []).map((f) => ({ ...f, source: "quick-offline-heuristic" })),
      };
    } else {
      let kositRes;
      if (engineMode === "kosit-local") {
        kositRes = kositByKey.get(t.rel);
      } else {
        try {
          kositRes = await validateWithKositHttp(item.xmlBuf, kositUrl, apiKey, fetchFn);
        } catch (err) {
          console.error(`::error::KoSIT HTTP validation failed for ${escapeWorkflowCmd(t.rel)}: ${escapeWorkflowCmd(err.message)}`);
          return 2;
        }
      }

      const findings = mapKositReportToFindings(kositRes);
      let syntax = item.syntax;

      if (supplementalChecks) {
        const heur = validateXmlBuffer(item.xmlBuf, { fileLabel: t.rel, profile });
        syntax = item.syntax === "ZUGFeRD/Factur-X PDF" ? `ZUGFeRD/Factur-X PDF (${heur.syntax})` : heur.syntax;
        for (const f of heur.findings || []) {
          if (SUPPLEMENTAL_RULE_IDS.has(f.rule_id) && !findings.some((x) => x.rule_id === f.rule_id)) {
            findings.push({ ...f, source: "liebreich-supplemental" });
          }
        }
      }

      const errorCount = findings.filter((f) => f.severity === "ERROR").length;
      const warningCount = findings.filter((f) => f.severity === "WARNING").length;
      const infoCount = findings.filter((f) => f.severity === "INFO").length;
      const valid = kositRes.accepted && errorCount === 0;

      res = {
        file: t.rel,
        valid,
        status: valid ? "PASS" : "FAIL",
        zeroEgress: engineMode !== "kosit-http",
        syntax,
        profile,
        engineMode,
        kosit: {
          engineName: kositRes.engineName,
          scenario: kositRes.scenario,
          accepted: kositRes.accepted,
          validAttr: kositRes.validAttr,
          noScenarioMatched: kositRes.noScenarioMatched,
          configVersion: engineMode === "kosit-local" ? KOSIT_CONFIG_VERSION : undefined,
        },
        errorCount,
        warningCount,
        infoCount,
        findings,
      };
    }

    for (const f of res.findings || []) {
      const level = f.severity === "ERROR" ? "error" : f.severity === "WARNING" ? "warning" : "notice";
      console.log(`::${level} file=${escapeWorkflowCmd(t.rel)},line=1::[${escapeWorkflowCmd(f.rule_id)}] (${escapeWorkflowCmd(f.source || engineMode)}) ${escapeWorkflowCmd(f.message)}`);
    }
    results.push(res);
  }

  const errorsCount = results.reduce((s, r) => s + (r.errorCount || 0), 0);
  const warningsCount = results.reduce((s, r) => s + (r.warningCount || 0), 0);
  const filesFailed = results.filter((r) => !r.valid).length;
  const allValid = filesFailed === 0;
  const kositVersionOut = engineMode === "kosit-local" ? KOSIT_VERSION : engineMode === "kosit-http" ? "http" : "";

  const report = {
    schema: "liebreich-xrechnung-report/v2",
    actionVersion: PKG_VERSION,
    valid: allValid,
    engineMode,
    kositVersion: kositVersionOut || null,
    kositConfigVersion: engineMode === "kosit-local" ? KOSIT_CONFIG_VERSION : null,
    supplementalChecks: engineMode === "quick-offline-heuristic" ? false : supplementalChecks,
    disclaimer: engineMode === "quick-offline-heuristic" ? QUICK_OFFLINE_DISCLAIMER : null,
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
  setOutput(env.GITHUB_OUTPUT, "kosit_version", kositVersionOut);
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
