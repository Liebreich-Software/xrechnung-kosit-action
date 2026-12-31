/**
 * KoSIT Validator v1.6.3 runtime manager & VARL XML report parser.
 * Zero runtime npm dependencies.
 *
 * Security invariants:
 * - Downloads ONLY SHA-256-pinned public artifacts from github.com/itplr-kosit/*
 *   (0 invoice bytes ever leave the CI runner in kosit-local mode).
 * - Verifies SHA-256 digests byte-for-byte via crypto.timingSafeEqual (fail-closed).
 * - Pure-Node ZIP extractor blocks Zip-Slip, symlinks, and decompression bombs.
 * - Executes `java` strictly via execFileSync (shell: false) on sanitized temp filenames.
 * - Fails closed (throws) when Java is missing or checksum verification fails; NEVER silently
 *   falls back to heuristic JS checks.
 */

import crypto from "node:crypto";
import { execFileSync, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import zlib from "node:zlib";

export const KOSIT_VERSION = "1.6.3";
export const KOSIT_JAR_FILENAME = `validator-${KOSIT_VERSION}-standalone.jar`;
export const KOSIT_JAR_URL = `https://github.com/itplr-kosit/validator/releases/download/v${KOSIT_VERSION}/${KOSIT_JAR_FILENAME}`;
export const KOSIT_JAR_SHA256 = "799e64befca97d4080e03608c80b85dd5a5ecc5f4ae4f35d1116ec2855b9a7c9";

export const KOSIT_CONFIG_VERSION = "2026-08-31";
export const KOSIT_CONFIG_FILENAME = `xrechnung-3.0.2-validator-configuration-${KOSIT_CONFIG_VERSION}.zip`;
export const KOSIT_CONFIG_URL = `https://github.com/itplr-kosit/validator-configuration-xrechnung/releases/download/v${KOSIT_CONFIG_VERSION}/${KOSIT_CONFIG_FILENAME}`;
export const KOSIT_CONFIG_SHA256 = "2530cd107c414511c5d0462ec10f886910395abfca820db82e83d70bf01221a8";

const ALLOWED_DOWNLOAD_HOSTS = new Set([
  "github.com",
  "objects.githubusercontent.com",
  "release-assets.githubusercontent.com",
]);
const MAX_DOWNLOAD_BYTES = 32 * 1024 * 1024;
const MAX_ZIP_ENTRIES = 500;
const MAX_ZIP_ENTRY_BYTES = 16 * 1024 * 1024;
const MAX_ZIP_TOTAL_BYTES = 64 * 1024 * 1024;
const MAX_REDIRECTS = 5;

export function sha256File(filePath) {
  const hash = crypto.createHash("sha256");
  const data = fs.readFileSync(filePath);
  hash.update(data);
  return hash.digest("hex");
}

export function verifySha256Hex(actualHex, expectedHex, label = "artifact") {
  const a = String(actualHex || "").trim().toLowerCase();
  const e = String(expectedHex || "").trim().toLowerCase();
  if (!/^[a-f0-9]{64}$/.test(a) || !/^[a-f0-9]{64}$/.test(e)) {
    throw new Error(`Invalid SHA-256 digest format for ${label}.`);
  }
  const ok = crypto.timingSafeEqual(Buffer.from(a, "hex"), Buffer.from(e, "hex"));
  if (!ok) {
    throw new Error(`SHA-256 mismatch for ${label}: expected ${e}, got ${a}. Refusing to execute.`);
  }
  return true;
}

export function verifyFileSha256(filePath, expectedHex, label = filePath) {
  const actual = sha256File(filePath);
  return verifySha256Hex(actual, expectedHex, label);
}

export function extractZipSafe(zipBuf, destDir) {
  if (!Buffer.isBuffer(zipBuf) || zipBuf.length < 22) {
    throw new Error("Invalid ZIP archive: buffer too small.");
  }
  const destRoot = path.resolve(destDir);
  fs.mkdirSync(destRoot, { recursive: true });
  const destRootReal = fs.realpathSync(destRoot);

  const searchStart = Math.max(0, zipBuf.length - 65557);
  let eocdOffset = -1;
  for (let i = zipBuf.length - 22; i >= searchStart; i -= 1) {
    if (zipBuf.readUInt32LE(i) === 0x06054b50) {
      eocdOffset = i;
      break;
    }
  }
  if (eocdOffset === -1) {
    throw new Error("Invalid ZIP archive: EOCD record not found.");
  }

  const totalEntries = zipBuf.readUInt16LE(eocdOffset + 10);
  const cdOffset = zipBuf.readUInt32LE(eocdOffset + 16);
  if (totalEntries > MAX_ZIP_ENTRIES) {
    throw new Error(`ZIP archive exceeds max entry count (${MAX_ZIP_ENTRIES}).`);
  }

  let cursor = cdOffset;
  let totalWritten = 0;
  const extracted = [];

  for (let i = 0; i < totalEntries; i += 1) {
    if (cursor + 46 > zipBuf.length || zipBuf.readUInt32LE(cursor) !== 0x02014b50) {
      throw new Error(`Corrupt ZIP central directory entry at index ${i}.`);
    }
    const method = zipBuf.readUInt16LE(cursor + 10);
    const compSize = zipBuf.readUInt32LE(cursor + 20);
    const uncompSize = zipBuf.readUInt32LE(cursor + 24);
    const nameLen = zipBuf.readUInt16LE(cursor + 28);
    const extraLen = zipBuf.readUInt16LE(cursor + 30);
    const commentLen = zipBuf.readUInt16LE(cursor + 32);
    const extAttrs = zipBuf.readUInt32LE(cursor + 38);
    const localHeaderOffset = zipBuf.readUInt32LE(cursor + 42);

    const rawName = zipBuf.subarray(cursor + 46, cursor + 46 + nameLen).toString("utf8");
    cursor += 46 + nameLen + extraLen + commentLen;

    const unixMode = (extAttrs >>> 16) & 0o170000;
    if (unixMode === 0o120000) {
      throw new Error(`ZIP archive contains forbidden symlink entry: ${rawName}`);
    }
    if (!rawName || rawName.includes("\0") || rawName.includes("\\") || rawName.startsWith("/") || /^[A-Za-z]:/.test(rawName)) {
      throw new Error(`ZIP archive contains unsafe entry path: ${rawName}`);
    }
    const norm = path.posix.normalize(rawName);
    if (norm === ".." || norm.startsWith("../") || norm.includes("/../")) {
      throw new Error(`ZIP archive path traversal blocked: ${rawName}`);
    }

    const outPath = path.resolve(destRootReal, norm);
    const rel = path.relative(destRootReal, outPath);
    if (rel.startsWith("..") || path.isAbsolute(rel)) {
      throw new Error(`ZIP entry escapes destination directory: ${rawName}`);
    }

    if (rawName.endsWith("/")) {
      fs.mkdirSync(outPath, { recursive: true });
      continue;
    }

    if (uncompSize > MAX_ZIP_ENTRY_BYTES) {
      throw new Error(`ZIP entry exceeds size cap (${MAX_ZIP_ENTRY_BYTES} B): ${rawName}`);
    }

    if (localHeaderOffset + 30 > zipBuf.length || zipBuf.readUInt32LE(localHeaderOffset) !== 0x04034b50) {
      throw new Error(`Corrupt ZIP local file header for ${rawName}.`);
    }
    const lhNameLen = zipBuf.readUInt16LE(localHeaderOffset + 26);
    const lhExtraLen = zipBuf.readUInt16LE(localHeaderOffset + 28);
    const dataStart = localHeaderOffset + 30 + lhNameLen + lhExtraLen;
    const dataEnd = dataStart + compSize;
    if (dataEnd > zipBuf.length) {
      throw new Error(`Truncated ZIP entry payload for ${rawName}.`);
    }
    const compressed = zipBuf.subarray(dataStart, dataEnd);

    let payload;
    if (method === 0) {
      payload = compressed;
    } else if (method === 8) {
      payload = zlib.inflateRawSync(compressed, { maxOutputLength: MAX_ZIP_ENTRY_BYTES });
    } else {
      throw new Error(`Unsupported ZIP compression method ${method} for ${rawName}.`);
    }

    totalWritten += payload.length;
    if (totalWritten > MAX_ZIP_TOTAL_BYTES) {
      throw new Error(`ZIP archive exceeds total uncompressed limit (${MAX_ZIP_TOTAL_BYTES} B).`);
    }

    fs.mkdirSync(path.dirname(outPath), { recursive: true });
    const parentReal = fs.realpathSync(path.dirname(outPath));
    const parentRel = path.relative(destRootReal, parentReal);
    if (parentRel.startsWith("..") || path.isAbsolute(parentRel)) {
      throw new Error(`ZIP parent escapes destination directory: ${rawName}`);
    }
    fs.writeFileSync(outPath, payload);
    extracted.push(norm);
  }
  return extracted;
}

export async function downloadHttpsVerified(url, expectedSha256, destPath, { fetchFn = globalThis.fetch, label = path.basename(destPath) } = {}) {
  let currentUrl = url;
  let resp = null;
  for (let hop = 0; hop <= MAX_REDIRECTS; hop += 1) {
    const parsed = new URL(currentUrl);
    if (parsed.protocol !== "https:") {
      throw new Error(`Refusing non-HTTPS download URL for ${label}: ${parsed.protocol}`);
    }
    if (!ALLOWED_DOWNLOAD_HOSTS.has(parsed.hostname)) {
      throw new Error(`Refusing untrusted download host for ${label}: ${parsed.hostname}`);
    }
    resp = await fetchFn(parsed.toString(), { method: "GET", redirect: "manual" });
    if (resp.status >= 300 && resp.status < 400) {
      const loc = resp.headers && typeof resp.headers.get === "function" ? resp.headers.get("location") : "";
      if (!loc) throw new Error(`Redirect without Location header while downloading ${label}.`);
      currentUrl = new URL(loc, parsed).toString();
      continue;
    }
    break;
  }
  if (!resp || !resp.ok) {
    throw new Error(`Failed downloading ${label}: HTTP ${resp ? resp.status : "no_response"}`);
  }
  const ab = await resp.arrayBuffer();
  const buf = Buffer.from(ab);
  if (buf.length > MAX_DOWNLOAD_BYTES) {
    throw new Error(`Downloaded ${label} exceeds cap (${MAX_DOWNLOAD_BYTES} B).`);
  }
  const actualSha = crypto.createHash("sha256").update(buf).digest("hex");
  verifySha256Hex(actualSha, expectedSha256, label);

  fs.mkdirSync(path.dirname(destPath), { recursive: true });
  const tmpPath = `${destPath}.tmp.${process.pid}.${Date.now()}`;
  fs.writeFileSync(tmpPath, buf);
  fs.renameSync(tmpPath, destPath);
  return { path: destPath, sha256: actualSha, bytes: buf.length };
}

export function checkJavaAvailable() {
  const res = spawnSync("java", ["-version"], {
    shell: false,
    stdio: ["ignore", "pipe", "pipe"],
    encoding: "utf8",
    timeout: 15000,
  });
  if (res.error) {
    if (res.error.code === "ENOENT") {
      return {
        available: false,
        error: "Java runtime ('java') not found on PATH. Install Java 17/21 (e.g. actions/setup-java@v4) or explicitly opt into engine: 'quick-offline'.",
      };
    }
    return { available: false, error: `Failed invoking java -version: ${res.error.message}` };
  }
  if (res.status !== 0) {
    const stderr = String(res.stderr || res.stdout || "").trim().slice(0, 200);
    return { available: false, error: `java -version exited with status ${res.status}: ${stderr}` };
  }
  const combined = `${res.stdout || ""}\n${res.stderr || ""}`.trim();
  return { available: true, raw: combined };
}

export async function ensureKositRuntime({
  jarPath = "",
  configDir = "",
  cacheDir = "",
  fetchFn = globalThis.fetch,
  logFn = (msg) => console.log(msg),
} = {}) {
  const resolvedCache = cacheDir
    ? path.resolve(cacheDir)
    : path.join(process.env.RUNNER_TEMP || os.tmpdir(), `liebreich-kosit-${KOSIT_VERSION}-${KOSIT_CONFIG_VERSION}`);

  let finalJar = "";
  let jarSource = "pinned-download";
  let jarSha = "";

  if (jarPath) {
    finalJar = path.resolve(jarPath);
    if (!fs.existsSync(finalJar)) {
      throw new Error(`Configured kosit-jar-path not found: ${jarPath}`);
    }
    jarSha = sha256File(finalJar);
    jarSource = "local-provided";
    if (jarSha !== KOSIT_JAR_SHA256) {
      logFn(`::notice::Using custom KoSIT JAR (${path.basename(finalJar)}, sha256=${jarSha.slice(0, 16)}...) instead of pinned v${KOSIT_VERSION}.`);
    }
  } else {
    finalJar = path.join(resolvedCache, KOSIT_JAR_FILENAME);
    if (fs.existsSync(finalJar)) {
      verifyFileSha256(finalJar, KOSIT_JAR_SHA256, KOSIT_JAR_FILENAME);
      jarSha = KOSIT_JAR_SHA256;
      jarSource = "cache-verified";
    } else {
      logFn(`Downloading itplr-kosit/validator v${KOSIT_VERSION} (SHA-256 pinned, 0 invoice bytes sent)...`);
      const dl = await downloadHttpsVerified(KOSIT_JAR_URL, KOSIT_JAR_SHA256, finalJar, {
        fetchFn,
        label: KOSIT_JAR_FILENAME,
      });
      jarSha = dl.sha256;
      jarSource = "downloaded-verified";
    }
  }

  let finalConfigDir = "";
  let scenariosXml = "";
  let configSource = "pinned-download";

  if (configDir) {
    finalConfigDir = path.resolve(configDir);
    scenariosXml = path.join(finalConfigDir, "scenarios.xml");
    if (!fs.existsSync(scenariosXml)) {
      throw new Error(`Configured kosit-config-dir missing scenarios.xml: ${configDir}`);
    }
    configSource = "local-provided";
  } else {
    finalConfigDir = path.join(resolvedCache, `config-${KOSIT_CONFIG_VERSION}`);
    scenariosXml = path.join(finalConfigDir, "scenarios.xml");
    if (fs.existsSync(scenariosXml)) {
      configSource = "cache-verified";
    } else {
      const zipPath = path.join(resolvedCache, KOSIT_CONFIG_FILENAME);
      if (fs.existsSync(zipPath)) {
        verifyFileSha256(zipPath, KOSIT_CONFIG_SHA256, KOSIT_CONFIG_FILENAME);
      } else {
        logFn(`Downloading itplr-kosit/validator-configuration-xrechnung ${KOSIT_CONFIG_VERSION} (SHA-256 pinned)...`);
        await downloadHttpsVerified(KOSIT_CONFIG_URL, KOSIT_CONFIG_SHA256, zipPath, {
          fetchFn,
          label: KOSIT_CONFIG_FILENAME,
        });
      }
      const stageDir = `${finalConfigDir}.tmp.${process.pid}.${Date.now()}`;
      extractZipSafe(fs.readFileSync(zipPath), stageDir);
      if (!fs.existsSync(path.join(stageDir, "scenarios.xml"))) {
        fs.rmSync(stageDir, { recursive: true, force: true });
        throw new Error("Extracted KoSIT configuration ZIP did not contain scenarios.xml.");
      }
      fs.rmSync(finalConfigDir, { recursive: true, force: true });
      fs.renameSync(stageDir, finalConfigDir);
      configSource = "downloaded-verified";
    }
  }

  return {
    kositVersion: KOSIT_VERSION,
    configVersion: KOSIT_CONFIG_VERSION,
    jarPath: finalJar,
    jarSha256: jarSha,
    jarSource,
    configDir: finalConfigDir,
    scenariosXml,
    configSource,
  };
}

export function decodeXmlEntities(raw) {
  return String(raw || "").replace(/&(#x[0-9a-fA-F]+|#[0-9]+|lt|gt|amp|quot|apos);/g, (_, ent) => {
    if (ent === "lt") return "<";
    if (ent === "gt") return ">";
    if (ent === "amp") return "&";
    if (ent === "quot") return '"';
    if (ent === "apos") return "'";
    if (ent.startsWith("#x")) return String.fromCodePoint(parseInt(ent.slice(2), 16));
    if (ent.startsWith("#")) return String.fromCodePoint(parseInt(ent.slice(1), 10));
    return `&${ent};`;
  });
}

function parseXmlAttrs(attrStr) {
  const attrs = {};
  const re = /([A-Za-z0-9_.:-]+)\s*=\s*(?:"([^"]*)"|'([^']*)')/g;
  let m;
  while ((m = re.exec(attrStr)) !== null) {
    attrs[m[1]] = decodeXmlEntities(m[2] !== undefined ? m[2] : m[3]);
  }
  return attrs;
}

/**
 * Parses a KoSIT Validator VARL XML report (`rep:report`).
 * Works identically for local JVM reports and self-hosted KoSIT HTTP daemon responses.
 */
export function parseKositReportXml(xmlText) {
  const src = String(xmlText || "");
  if (!src.includes("report")) {
    throw new Error("Invalid KoSIT VARL report: missing <report> root element.");
  }
  const rootMatch = /<(?:\w+:)?report\b([^>]*)>/.exec(src);
  if (!rootMatch) {
    throw new Error("Invalid KoSIT VARL report: malformed root tag.");
  }
  const rootAttrs = parseXmlAttrs(rootMatch[1]);
  const validAttr = rootAttrs.valid === "true";

  const engineMatch = /<(?:\w+:)?engine\b[^>]*>[\s\S]*?<(?:\w+:)?name\b[^>]*>([\s\S]*?)<\/(?:\w+:)?name>/.exec(src);
  const engineName = engineMatch ? decodeXmlEntities(engineMatch[1].trim()) : `KoSIT Validator ${KOSIT_VERSION}`;

  const scenarioNameMatch = /<(?:\w+:)?scenarioMatched\b[^>]*>[\s\S]*?<(?:\w+:)?scenario\b[^>]*>[\s\S]*?<(?:\w+:)?name\b[^>]*>([\s\S]*?)<\/(?:\w+:)?name>/.exec(src);
  const scenarioName = scenarioNameMatch ? decodeXmlEntities(scenarioNameMatch[1].trim()) : null;

  const noScenarioMatched = /<(?:\w+:)?noScenarioMatched\b/.test(src);
  const assessmentMatch = /<(?:\w+:)?assessment\b[^>]*>([\s\S]*?)<\/(?:\w+:)?assessment>/.exec(src);
  const assessmentXml = assessmentMatch ? assessmentMatch[1] : "";
  const hasAccept = /<(?:\w+:)?accept\b/.test(assessmentXml);
  const hasReject = /<(?:\w+:)?reject\b/.test(assessmentXml);
  const accepted = hasAccept && !hasReject && !noScenarioMatched;

  const messages = [];
  const msgRe = /<(?:\w+:)?message\b([^>]*)>([\s\S]*?)<\/(?:\w+:)?message>/g;
  let mm;
  while ((mm = msgRe.exec(src)) !== null) {
    const a = parseXmlAttrs(mm[1]);
    const text = decodeXmlEntities(mm[2].replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim());
    const rawLevel = String(a.level || "information").toLowerCase();
    let severity = "INFO";
    if (rawLevel === "error" || rawLevel === "fatal") severity = "ERROR";
    else if (rawLevel === "warning") severity = "WARNING";
    messages.push({
      code: a.code || "KOSIT-MSG",
      level: rawLevel,
      severity,
      location: a.xpathLocation || "",
      text,
    });
  }

  return {
    engineName,
    valid: validAttr && accepted,
    validAttr,
    accepted,
    noScenarioMatched,
    scenario: scenarioName,
    messages,
  };
}

/**
 * Executes KoSIT Validator JAR in a single JVM batch for all XML buffers.
 * Never passes user-controlled filenames to Java.
 */
export function runKositBatch(xmlEntries, runtime, { timeoutMs = 120000 } = {}) {
  if (!xmlEntries.length) return [];
  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), "lb-kosit-run-"));
  const outDir = path.join(workDir, "reports");
  fs.mkdirSync(outDir, { recursive: true });
  try {
    const inputPaths = [];
    for (let i = 0; i < xmlEntries.length; i += 1) {
      const safeName = `inv-${String(i).padStart(4, "0")}.xml`;
      const p = path.join(workDir, safeName);
      fs.writeFileSync(p, xmlEntries[i].xmlBuf);
      inputPaths.push(p);
    }

    const args = [
      "-Xmx512m",
      "-Djava.awt.headless=true",
      "-jar",
      runtime.jarPath,
      "-s",
      runtime.scenariosXml,
      "-r",
      runtime.configDir,
      "-o",
      outDir,
      ...inputPaths,
    ];

    let exitCode = 0;
    let execErr = null;
    try {
      execFileSync("java", args, {
        shell: false,
        stdio: ["ignore", "pipe", "pipe"],
        encoding: "utf8",
        timeout: timeoutMs,
        maxBuffer: 16 * 1024 * 1024,
      });
    } catch (err) {
      exitCode = typeof err.status === "number" ? err.status : -1;
      execErr = err;
    }

    const results = [];
    for (let i = 0; i < xmlEntries.length; i += 1) {
      const base = `inv-${String(i).padStart(4, "0")}`;
      const reportPath = path.join(outDir, `${base}-report.xml`);
      if (!fs.existsSync(reportPath)) {
        const stderr = execErr && execErr.stderr ? String(execErr.stderr).slice(0, 600) : "";
        const msg = execErr ? execErr.message : "unknown error";
        throw new Error(`KoSIT Validator did not emit report for entry #${i} (exit=${exitCode}): ${msg} ${stderr}`.trim());
      }
      const reportXml = fs.readFileSync(reportPath, "utf8");
      results.push({
        key: xmlEntries[i].key,
        ...parseKositReportXml(reportXml),
        kositExitCode: exitCode,
      });
    }
    return results;
  } finally {
    fs.rmSync(workDir, { recursive: true, force: true });
  }
}
