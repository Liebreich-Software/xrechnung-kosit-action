import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import zlib from "node:zlib";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import {
  extractXmlFromPdfBuffer,
  validateXmlBuffer,
  validateIban,
  validateLeitwegId,
  resolveRuleDocUrl,
} from "../src/xrechnung-engine.mjs";
import {
  KOSIT_VERSION,
  KOSIT_JAR_SHA256,
  KOSIT_CONFIG_SHA256,
  verifySha256Hex,
  extractZipSafe,
  downloadHttpsVerified,
  parseKositReportXml,
} from "../src/kosit-runner.mjs";
import { buildPrCommentBody, upsertPrComment, COMMENT_MARKER } from "../src/pr-comment.mjs";
import { runAction } from "../src/action.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const FIXTURES = path.join(__dirname, "..", "fixtures");

function makePdfWithStream(payloadBuf) {
  const deflated = zlib.deflateSync(payloadBuf);
  return Buffer.concat([
    Buffer.from("%PDF-1.7\n1 0 obj\n<< /Filter /FlateDecode >>\nstream\n", "latin1"),
    deflated,
    Buffer.from("\nendstream\nendobj\n%%EOF\n", "latin1"),
  ]);
}

function makeTestZip(entries) {
  const localParts = [];
  const cdParts = [];
  let offset = 0;
  for (const e of entries) {
    const nameBuf = Buffer.from(e.name, "utf8");
    const raw = Buffer.isBuffer(e.data) ? e.data : Buffer.from(e.data || "", "utf8");
    const comp = e.store ? raw : zlib.deflateRawSync(raw);
    const method = e.store ? 0 : 8;
    const lh = Buffer.alloc(30);
    lh.writeUInt32LE(0x04034b50, 0);
    lh.writeUInt16LE(20, 4);
    lh.writeUInt16LE(method, 8);
    lh.writeUInt32LE(comp.length, 18);
    lh.writeUInt32LE(raw.length, 22);
    lh.writeUInt16LE(nameBuf.length, 26);
    localParts.push(lh, nameBuf, comp);

    const cd = Buffer.alloc(46);
    cd.writeUInt32LE(0x02014b50, 0);
    cd.writeUInt16LE(20, 4);
    cd.writeUInt16LE(20, 6);
    cd.writeUInt16LE(method, 10);
    cd.writeUInt32LE(comp.length, 20);
    cd.writeUInt32LE(raw.length, 24);
    cd.writeUInt16LE(nameBuf.length, 28);
    if (e.symlink) cd.writeUInt32LE((0o120777 << 16) >>> 0, 38);
    cd.writeUInt32LE(offset, 42);
    cdParts.push(cd, nameBuf);

    offset += lh.length + nameBuf.length + comp.length;
  }
  const cdSize = cdParts.reduce((s, b) => s + b.length, 0);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(cdSize, 12);
  eocd.writeUInt32LE(offset, 16);
  return Buffer.concat([...localParts, ...cdParts, eocd]);
}

function tmpDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), "lb-xr-test-"));
}

test("verified base UBL 2.1 and CII fixtures PASS quick-offline cleanly with 0 errors", () => {
  const ubl = fs.readFileSync(path.join(FIXTURES, "base-ubl.xml"));
  const rUbl = validateXmlBuffer(ubl, { fileLabel: "base-ubl.xml", profile: "xrechnung-3.0" });
  assert.equal(rUbl.valid, true, JSON.stringify(rUbl.findings));
  assert.equal(rUbl.syntax, "UBL 2.1");
  assert.equal(rUbl.zeroEgress, true);

  const cii = fs.readFileSync(path.join(FIXTURES, "base-cii.xml"));
  const rCii = validateXmlBuffer(cii, { fileLabel: "base-cii.xml", profile: "xrechnung-3.0" });
  assert.equal(rCii.valid, true, JSON.stringify(rCii.findings));
  assert.equal(rCii.syntax, "UN/CEFACT CII");
});

test("catches BR-CO-10 line sum error, BR-DE-15, BR-DE-15-CHECKSUM, BR-DE-2 missing contact", () => {
  let xml = fs.readFileSync(path.join(FIXTURES, "base-ubl.xml"), "utf8");
  xml = xml.replace(/(<cbc:LineExtensionAmount[^>]*>)([^<]+)(<\/cbc:LineExtensionAmount>)/, "$19999.99$3");
  xml = xml.replace(/(<cbc:BuyerReference>)([^<]+)(<\/cbc:BuyerReference>)/, "$1991-12345-67$3");
  xml = xml.replace(/<cbc:ElectronicMail>[^<]*<\/cbc:ElectronicMail>/, "");
  const res = validateXmlBuffer(Buffer.from(xml, "utf8"), { profile: "xrechnung-3.0" });
  assert.equal(res.valid, false);
  const codes = new Set(res.findings.map((f) => f.rule_id));
  assert.ok(codes.has("BR-CO-10"), `missing BR-CO-10 in ${[...codes]}`);
  assert.ok(codes.has("BR-DE-15-CHECKSUM"), `missing BR-DE-15-CHECKSUM in ${[...codes]}`);
  assert.ok(codes.has("BR-DE-2"), `missing BR-DE-2 in ${[...codes]}`);

  const missingBt10 = fs.readFileSync(path.join(FIXTURES, "invalid-br-de-15-ubl.xml"));
  const rBt10 = validateXmlBuffer(missingBt10, { profile: "xrechnung-3.0" });
  assert.equal(rBt10.valid, false);
  assert.ok(rBt10.findings.some((f) => f.rule_id === "BR-DE-15"));

  assert.equal(resolveRuleDocUrl("BR-CO-10"), "https://liebreichsoftware.com/tools/de/xrechnung-fehler/br-co-10-summenfehler/");
  assert.equal(resolveRuleDocUrl("BR-S-08"), "https://liebreichsoftware.com/tools/de/xrechnung-fehler/br-s-08/");
  assert.equal(resolveRuleDocUrl("BR-DE-15"), "https://liebreichsoftware.com/tools/de/xrechnung-fehler/br-de-15-leitweg-id/");
  assert.equal(resolveRuleDocUrl("PEPPOL-EN16931-R008"), "https://liebreichsoftware.com/tools/de/xrechnung-fehler/peppol-en16931-r008/");
});

test("catches PEPPOL-EN16931-R008 empty tag and CII missing currencyID (R054)", () => {
  const ubl = fs.readFileSync(path.join(FIXTURES, "base-ubl.xml"), "utf8").replace("</cbc:IssueDate>", "</cbc:IssueDate><cbc:Note></cbc:Note>");
  const r1 = validateXmlBuffer(Buffer.from(ubl, "utf8"));
  assert.equal(r1.valid, false);
  assert.ok(r1.findings.some((f) => f.rule_id === "PEPPOL-EN16931-R008"));

  const cii = fs
    .readFileSync(path.join(FIXTURES, "base-cii.xml"), "utf8")
    .replace(/<ram:TaxTotalAmount\s+currencyID="[A-Z]{3}"/, "<ram:TaxTotalAmount");
  const r2 = validateXmlBuffer(Buffer.from(cii, "utf8"));
  assert.equal(r2.valid, false);
  assert.ok(r2.findings.some((f) => f.rule_id === "PEPPOL-EN16931-R054"));
});

test("rejects XXE DOCTYPE/ENTITY, null bytes, and ZIP-bomb PDF stream safely", () => {
  const xxe = Buffer.from('<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><Invoice/>');
  const rXxe = validateXmlBuffer(xxe);
  assert.equal(rXxe.valid, false);
  assert.ok(rXxe.findings.some((f) => f.rule_id === "XML-XXE-GUARD"));

  const nullB = Buffer.from("<Invoice>\x00</Invoice>");
  assert.equal(validateXmlBuffer(nullB).valid, false);

  const bombPdf = makePdfWithStream(Buffer.alloc(3 * 1024 * 1024, 0x41));
  const ext = extractXmlFromPdfBuffer(bombPdf);
  assert.equal(ext.xml, null);
  assert.equal(ext.errorCode, "PDF-ZIP-BOMB-GUARD");
});

test("kosit-runner security red-tests: SHA-256 tamper, untrusted host, Zip-Slip, symlink ZIP", async () => {
  assert.equal(verifySha256Hex(KOSIT_JAR_SHA256, KOSIT_JAR_SHA256, "jar"), true);
  assert.throws(() => verifySha256Hex("0".repeat(64), KOSIT_JAR_SHA256, "jar"), /SHA-256 mismatch/);
  assert.throws(() => verifySha256Hex("not-a-hash", KOSIT_CONFIG_SHA256, "cfg"), /Invalid SHA-256/);

  const dest = path.join(tmpDir(), "bin.jar");
  // Untrusted download host MUST fail closed.
  await assert.rejects(
    () => downloadHttpsVerified("https://evil.example/validator.jar", KOSIT_JAR_SHA256, dest),
    /untrusted download host/
  );
  // HTTP (non-HTTPS) MUST fail closed.
  await assert.rejects(
    () => downloadHttpsVerified("http://github.com/itplr-kosit/validator", KOSIT_JAR_SHA256, dest),
    /non-HTTPS/
  );
  // Tampered payload bytes MUST fail SHA-256 check and NOT create destination file.
  const goodSha = crypto.createHash("sha256").update(Buffer.from("expected")).digest("hex");
  await assert.rejects(
    () =>
      downloadHttpsVerified("https://github.com/itplr-kosit/test.jar", goodSha, dest, {
        fetchFn: async () => ({ ok: true, status: 200, arrayBuffer: async () => Buffer.from("TAMPERED") }),
      }),
    /SHA-256 mismatch/
  );
  assert.equal(fs.existsSync(dest), false);

  // Valid ZIP extracts cleanly; Zip-Slip & symlink entries MUST throw.
  const outOk = path.join(tmpDir(), "ok");
  extractZipSafe(makeTestZip([{ name: "scenarios.xml", data: "<scenarios/>" }]), outOk);
  assert.equal(fs.readFileSync(path.join(outOk, "scenarios.xml"), "utf8"), "<scenarios/>");

  assert.throws(
    () => extractZipSafe(makeTestZip([{ name: "../escape.txt", data: "x" }]), path.join(tmpDir(), "slip")),
    /path traversal|unsafe entry/
  );
  assert.throws(
    () => extractZipSafe(makeTestZip([{ name: "link", data: "/etc/passwd", symlink: true }]), path.join(tmpDir(), "sym")),
    /symlink/
  );
});

test("parseKositReportXml parses real KoSIT v1.6.3 VARL BR-DE-15 reject and BR-DE-TMP-32 info", () => {
  const rejectXml = `<?xml version="1.0" encoding="UTF-8"?>
<rep:report xmlns:rep="http://www.xoev.de/de/validator/varl/1" xmlns:s="http://www.xoev.de/de/validator/framework/1/scenarios" valid="false">
  <rep:engine><rep:name>KoSIT Validator 1.6.3</rep:name></rep:engine>
  <rep:scenarioMatched>
    <s:scenario><s:name>EN16931 XRechnung (UBL Invoice)</s:name></s:scenario>
    <rep:validationStepResult id="val-sch.1" valid="false">
      <rep:message level="error" code="BR-DE-15" xpathLocation="/Q{urn:oasis:names:specification:ubl:schema:xsd:Invoice-2}Invoice[1]">[BR-DE-15] Das Element &quot;Buyer reference&quot; (BT-10) muss übermittelt werden.</rep:message>
      <rep:message level="information" code="BR-DE-TMP-32" xpathLocation="/Q{urn:oasis:names:specification:ubl:schema:xsd:Invoice-2}Invoice[1]">[BR-DE-TMP-32] Hinweis BT-72.</rep:message>
    </rep:validationStepResult>
  </rep:scenarioMatched>
  <rep:assessment><rep:reject/></rep:assessment>
</rep:report>`;

  const parsed = parseKositReportXml(rejectXml);
  assert.equal(parsed.valid, false);
  assert.equal(parsed.accepted, false);
  assert.equal(parsed.engineName, "KoSIT Validator 1.6.3");
  assert.equal(parsed.scenario, "EN16931 XRechnung (UBL Invoice)");
  assert.equal(parsed.messages.length, 2);
  assert.equal(parsed.messages[0].code, "BR-DE-15");
  assert.equal(parsed.messages[0].severity, "ERROR");
  assert.ok(parsed.messages[0].text.includes('"Buyer reference"'));
  assert.equal(parsed.messages[1].code, "BR-DE-TMP-32");
  assert.equal(parsed.messages[1].severity, "INFO");
});

test("validates ZUGFeRD embedded PDF XML roundtrip and UTF-16LE BOM XML", () => {
  const cii = fs.readFileSync(path.join(FIXTURES, "base-zugferd-cii.xml"));
  const pdf = makePdfWithStream(cii);
  const ext = extractXmlFromPdfBuffer(pdf);
  assert.ok(ext.xml && ext.xml.length > 100);
  const rPdf = validateXmlBuffer(ext.xml, { profile: "auto" });
  assert.equal(rPdf.valid, true, JSON.stringify(rPdf.findings));

  const ublText = fs.readFileSync(path.join(FIXTURES, "base-ubl.xml"), "utf8");
  const utf16 = Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(ublText, "utf16le")]);
  const r16 = validateXmlBuffer(utf16, { profile: "xrechnung-3.0" });
  assert.equal(r16.valid, true, JSON.stringify(r16.findings));
});

test("IBAN Mod-97 and Leitweg-ID helpers", () => {
  assert.equal(validateIban("DE89370400440532013000"), true);
  assert.equal(validateIban("DE89370400440532013001"), false);
  const goodLw = validateLeitwegId("04011000-1234512345-06");
  assert.equal(goodLw.looksLikeLeitweg, true);
  assert.equal(goodLw.valid, true);
  const badLw = validateLeitwegId("991-12345-67");
  assert.equal(badLw.valid, false);
  assert.equal(badLw.expected, "73");
});

test("action E2E: default kosit fails closed without Java, runs kosit-local mock, red-tests BR-DE-15, quick-offline warns", async () => {
  const ws = tmpDir();
  const invDir = path.join(ws, "invoices");
  fs.mkdirSync(invDir, { recursive: true });
  fs.copyFileSync(path.join(FIXTURES, "base-ubl.xml"), path.join(invDir, "good.xml"));
  const outFile = path.join(ws, "gh_output.txt");
  const sumFile = path.join(ws, "gh_summary.md");

  // 1. Default engine='kosit' with missing Java -> MUST fail closed (exit 2), NEVER silently fall back!
  const rcNoJava = await runAction(
    { GITHUB_WORKSPACE: ws, INPUT_FILES: "invoices" },
    { checkJavaFn: () => ({ available: false, error: "Java runtime not found" }) }
  );
  assert.equal(rcNoJava, 2);

  // 2. Default engine='kosit' with mocked local KoSIT runtime -> PASS (exit 0), engine_mode='kosit-local'
  const rcKositOk = await runAction(
    {
      GITHUB_WORKSPACE: ws,
      GITHUB_OUTPUT: outFile,
      GITHUB_STEP_SUMMARY: sumFile,
      INPUT_FILES: "invoices",
      "INPUT_REPORT-PATH": "out/kosit.json",
      "INPUT_SARIF-PATH": "out/kosit.sarif",
    },
    {
      checkJavaFn: () => ({ available: true, raw: "21" }),
      ensureRuntimeFn: async () => ({ jarPath: "/fake.jar", configDir: "/fake", scenariosXml: "/fake/scenarios.xml", kositVersion: KOSIT_VERSION }),
      runKositBatchFn: (entries) =>
        entries.map((e) => ({
          key: e.key,
          engineName: `KoSIT Validator ${KOSIT_VERSION}`,
          valid: true,
          validAttr: true,
          accepted: true,
          noScenarioMatched: false,
          scenario: "EN16931 XRechnung (UBL Invoice)",
          messages: [{ code: "BR-DE-TMP-32", level: "information", severity: "INFO", location: "", text: "info" }],
        })),
    }
  );
  assert.equal(rcKositOk, 0);
  const kRep = JSON.parse(fs.readFileSync(path.join(ws, "out/kosit.json"), "utf8"));
  assert.equal(kRep.engineMode, "kosit-local");
  assert.equal(kRep.kositVersion, KOSIT_VERSION);
  assert.equal(kRep.actionVersion, "1.1.2");
  assert.equal(kRep.valid, true);
  assert.ok(fs.readFileSync(outFile, "utf8").includes("engine_mode=kosit-local"));

  // 3. Explicit quick-offline -> PASS exit 0, clearly marked heuristic disclaimer
  const rcQuick = await runAction({
    GITHUB_WORKSPACE: ws,
    GITHUB_STEP_SUMMARY: sumFile,
    INPUT_FILES: "invoices",
    INPUT_ENGINE: "quick-offline",
    INPUT_PROFILE: "xrechnung-3.0",
    "INPUT_REPORT-PATH": "out/quick.json",
  });
  assert.equal(rcQuick, 0);
  const qRep = JSON.parse(fs.readFileSync(path.join(ws, "out/quick.json"), "utf8"));
  assert.equal(qRep.engineMode, "quick-offline-heuristic");
  assert.ok(qRep.disclaimer.includes("NOT KoSIT"));
  assert.ok(fs.readFileSync(sumFile, "utf8").includes("NOT"));

  // 4. Traversal & symlink escape -> exit 2
  assert.equal(await runAction({ GITHUB_WORKSPACE: ws, INPUT_ENGINE: "quick-offline", INPUT_FILES: "../../etc/passwd" }), 2);
  const outside = path.join(tmpDir(), "secret.xml");
  fs.writeFileSync(outside, "<Invoice/>");
  fs.symlinkSync(outside, path.join(invDir, "escape.xml"));
  assert.equal(await runAction({ GITHUB_WORKSPACE: ws, INPUT_ENGINE: "quick-offline", INPUT_FILES: "invoices" }), 2);
  fs.unlinkSync(path.join(invDir, "escape.xml"));

  // 5. Broken BR-DE-15 XML in kosit-local mode -> exit 1 with BR-DE-15 in JSON & SARIF + sticky PR comment POST
  fs.copyFileSync(path.join(FIXTURES, "invalid-br-de-15-ubl.xml"), path.join(invDir, "bad-br-de-15.xml"));
  const evtFile = path.join(ws, "event.json");
  fs.writeFileSync(evtFile, JSON.stringify({ pull_request: { number: 42 } }));
  const calls = [];
  const rcRed = await runAction(
    {
      GITHUB_WORKSPACE: ws,
      GITHUB_REPOSITORY: "example/repo",
      GITHUB_EVENT_PATH: evtFile,
      INPUT_FILES: "invoices/bad-br-de-15.xml",
      "INPUT_REPORT-PATH": "out/red.json",
      "INPUT_SARIF-PATH": "out/red.sarif",
      "INPUT_COMMENT-PR": "true",
      "INPUT_GITHUB-TOKEN": "ghs_test_token_only",
    },
    {
      checkJavaFn: () => ({ available: true, raw: "21" }),
      ensureRuntimeFn: async () => ({ jarPath: "/fake.jar", configDir: "/fake", scenariosXml: "/fake/scenarios.xml", kositVersion: KOSIT_VERSION }),
      runKositBatchFn: (entries) =>
        entries.map((e) => ({
          key: e.key,
          engineName: `KoSIT Validator ${KOSIT_VERSION}`,
          valid: false,
          validAttr: false,
          accepted: false,
          noScenarioMatched: false,
          scenario: "EN16931 XRechnung (UBL Invoice)",
          messages: [{ code: "BR-DE-15", level: "error", severity: "ERROR", location: "/Invoice[1]", text: "BT-10 missing" }],
        })),
      fetchFn: async (url, opts) => {
        calls.push({ url, method: opts.method });
        if (opts.method === "GET") return { ok: true, status: 200, json: async () => [] };
        return { ok: true, status: 201, json: async () => ({ id: 99 }) };
      },
    }
  );
  assert.equal(rcRed, 1);
  const redJson = JSON.parse(fs.readFileSync(path.join(ws, "out/red.json"), "utf8"));
  assert.ok(redJson.files[0].findings.some((f) => f.rule_id === "BR-DE-15" && f.source === "kosit-v1.6.3"));
  const redSarif = JSON.parse(fs.readFileSync(path.join(ws, "out/red.sarif"), "utf8"));
  assert.ok(redSarif.runs[0].results.some((r) => r.ruleId === "BR-DE-15"));
  assert.equal(calls[1].method, "POST");

  // 6. Sticky PR comment PATCH + kosit-http real VARL report rejection
  const patchCalls = [];
  const resPatch = await upsertPrComment({
    token: "ghs_test",
    repo: "example/repo",
    prNumber: 42,
    body: buildPrCommentBody({ valid: false, filesChecked: 1, filesFailed: 1, errorsCount: 1, warningsCount: 0, engineMode: "kosit-local", kositVersion: KOSIT_VERSION, files: [] }),
    fetchFn: async (url, opts) => {
      patchCalls.push({ url, method: opts.method });
      if (opts.method === "GET") return { ok: true, status: 200, json: async () => [{ id: 777, body: COMMENT_MARKER }] };
      return { ok: true, status: 200, json: async () => ({ id: 777 }) };
    },
  });
  assert.equal(resPatch.updated, true);
  assert.equal(patchCalls[1].method, "PATCH");

  const rcKositHttp = await runAction(
    {
      GITHUB_WORKSPACE: ws,
      INPUT_FILES: "invoices/good.xml",
      "INPUT_KOSIT-URL": "http://127.0.0.1:8796/",
      "INPUT_REPORT-PATH": "out/http.json",
    },
    {
      fetchFn: async () => ({
        status: 406,
        text: async () => '<rep:report valid="false"><rep:message level="error" code="BR-DE-15">BT-10 missing</rep:message><rep:assessment><rep:reject/></rep:assessment></rep:report>',
      }),
    }
  );
  assert.equal(rcKositHttp, 1);
  assert.ok(JSON.parse(fs.readFileSync(path.join(ws, "out/http.json"), "utf8")).files[0].findings.some((f) => f.rule_id === "BR-DE-15"));
});

test("static zero-egress & injection safety check on xrechnung-engine.mjs", () => {
  const engineSrc = fs.readFileSync(path.join(__dirname, "..", "src", "xrechnung-engine.mjs"), "utf8");
  for (const banned of ["child_process", "fetch(", "http.request", "https.request", "eval(", "new Function"]) {
    assert.ok(!engineSrc.includes(banned), `banned token '${banned}' found in xrechnung-engine.mjs`);
  }
  const md = buildPrCommentBody({
    valid: false,
    filesChecked: 1,
    filesFailed: 1,
    errorsCount: 1,
    warningsCount: 0,
    engineMode: "quick-offline-heuristic",
    files: [{ file: "bad|file<script>.xml", findings: [{ severity: "ERROR", rule_id: "BR-CO-10", source: "quick-offline-heuristic", message: "evil\n::error::fake", doc_url: "https://evil.example/" }] }],
  });
  assert.ok(!md.includes("<script>"));
  assert.ok(!md.includes("https://evil.example/"));
  assert.ok(md.includes("NOT"));
});
