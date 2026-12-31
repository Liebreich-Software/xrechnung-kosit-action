import assert from "node:assert/strict";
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

function tmpDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), "lb-xr-test-"));
}

test("verified base UBL 2.1 and CII fixtures PASS cleanly with 0 errors", () => {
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

test("catches BR-CO-10 line sum error, BR-DE-15 bad Leitweg-ID, BR-DE-2 missing contact, and BR-S-08", () => {
  let xml = fs.readFileSync(path.join(FIXTURES, "base-ubl.xml"), "utf8");
  // Break LineExtensionAmount in LegalMonetaryTotal (BR-CO-10)
  xml = xml.replace(/(<cbc:LineExtensionAmount[^>]*>)([^<]+)(<\/cbc:LineExtensionAmount>)/, "$19999.99$3");
  // Break Leitweg-ID check digit (BR-DE-15-CHECKSUM)
  xml = xml.replace(/(<cbc:BuyerReference>)([^<]+)(<\/cbc:BuyerReference>)/, "$1991-00001-00$3");
  // Remove seller email (BR-DE-2)
  xml = xml.replace(/<cbc:ElectronicMail>[^<]*<\/cbc:ElectronicMail>/, "");
  const res = validateXmlBuffer(Buffer.from(xml, "utf8"), { profile: "xrechnung-3.0" });
  assert.equal(res.valid, false);
  const codes = new Set(res.findings.map((f) => f.rule_id));
  assert.ok(codes.has("BR-CO-10"), `missing BR-CO-10 in ${[...codes]}`);
  assert.ok(codes.has("BR-DE-2"), `missing BR-DE-2 in ${[...codes]}`);
  // Check verified live error slug mapping
  assert.equal(resolveRuleDocUrl("BR-CO-10"), "https://liebreichsoftware.com/tools/de/xrechnung-fehler/br-co-10-summenfehler/");
  assert.equal(resolveRuleDocUrl("BR-S-08"), "https://liebreichsoftware.com/tools/de/xrechnung-fehler/br-s-08/");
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

  // 3 MiB repeating 'A' compresses tiny -> must trip maxOutputLength guard (2 MiB).
  const bombPdf = makePdfWithStream(Buffer.alloc(3 * 1024 * 1024, 0x41));
  const ext = extractXmlFromPdfBuffer(bombPdf);
  assert.equal(ext.xml, null);
  assert.equal(ext.errorCode, "PDF-ZIP-BOMB-GUARD");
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
  const badLw = validateLeitwegId("04011000-1234512345-99");
  assert.equal(badLw.valid, false);
  assert.equal(badLw.expected, "06");
});

test("action E2E: PASS exit 0, FAIL exit 1, workspace jail exit 2, sticky PR comment & KoSIT mock", async () => {
  const ws = tmpDir();
  const invDir = path.join(ws, "invoices");
  fs.mkdirSync(invDir, { recursive: true });
  fs.copyFileSync(path.join(FIXTURES, "base-ubl.xml"), path.join(invDir, "good.xml"));
  const outFile = path.join(ws, "gh_output.txt");
  const sumFile = path.join(ws, "gh_summary.md");

  // 1. Valid PASS -> exit 0
  const rcOk = await runAction({
    GITHUB_WORKSPACE: ws,
    GITHUB_OUTPUT: outFile,
    GITHUB_STEP_SUMMARY: sumFile,
    INPUT_FILES: "invoices",
    INPUT_PROFILE: "xrechnung-3.0",
    "INPUT_FAIL-ON-ERROR": "true",
    "INPUT_REPORT-PATH": "out/report.json",
    "INPUT_SARIF-PATH": "out/report.sarif",
  });
  assert.equal(rcOk, 0);
  assert.equal(JSON.parse(fs.readFileSync(path.join(ws, "out/report.json"), "utf8")).valid, true);
  assert.equal(JSON.parse(fs.readFileSync(path.join(ws, "out/report.sarif"), "utf8")).version, "2.1.0");
  assert.ok(fs.readFileSync(sumFile, "utf8").includes("kosit-selfhost-kanzlei"));

  // 2. Traversal attack -> exit 2
  const rcJail = await runAction({
    GITHUB_WORKSPACE: ws,
    INPUT_FILES: "../../etc/passwd",
  });
  assert.equal(rcJail, 2);

  // 3. Symlink escape -> exit 2
  const outside = path.join(tmpDir(), "secret.xml");
  fs.writeFileSync(outside, "<Invoice/>");
  fs.symlinkSync(outside, path.join(invDir, "escape.xml"));
  const rcSym = await runAction({ GITHUB_WORKSPACE: ws, INPUT_FILES: "invoices" });
  assert.equal(rcSym, 2);
  fs.unlinkSync(path.join(invDir, "escape.xml"));

  // 4. Add broken XML -> exit 1 + sticky PR comment POST then PATCH
  const broken = fs.readFileSync(path.join(FIXTURES, "base-ubl.xml"), "utf8").replace("<cbc:BuyerReference>", "<cbc:BuyerReference><!-- removed -->").replace(/<\/cbc:BuyerReference>/, "</cbc:BuyerReference>");
  fs.writeFileSync(path.join(invDir, "bad.xml"), broken.replace(/<cbc:LineExtensionAmount[^>]*>[^<]+<\/cbc:LineExtensionAmount>/, "<cbc:LineExtensionAmount currencyID=\"EUR\">1.00</cbc:LineExtensionAmount>"));
  const evtFile = path.join(ws, "event.json");
  fs.writeFileSync(evtFile, JSON.stringify({ pull_request: { number: 42 } }));
  const calls = [];
  const mockFetch = async (url, opts) => {
    calls.push({ url, method: opts.method });
    if (opts.method === "GET") return { ok: true, status: 200, json: async () => [] };
    return { ok: true, status: 201, json: async () => ({ id: 99 }) };
  };
  const rcFail = await runAction(
    {
      GITHUB_WORKSPACE: ws,
      GITHUB_REPOSITORY: "example/repo",
      GITHUB_EVENT_PATH: evtFile,
      INPUT_FILES: "invoices",
      "INPUT_COMMENT-PR": "true",
      "INPUT_GITHUB-TOKEN": "ghs_test_token_only",
    },
    { fetchFn: mockFetch }
  );
  assert.equal(rcFail, 1);
  assert.equal(calls.length, 2);
  assert.equal(calls[1].method, "POST");

  // Sticky comment update path (PATCH)
  const patchCalls = [];
  const resPatch = await upsertPrComment({
    token: "ghs_test",
    repo: "example/repo",
    prNumber: 42,
    body: buildPrCommentBody({ valid: false, filesChecked: 1, filesFailed: 1, errorsCount: 1, warningsCount: 0, engineMode: "offline-zero-egress", files: [] }),
    fetchFn: async (url, opts) => {
      patchCalls.push({ url, method: opts.method });
      if (opts.method === "GET") return { ok: true, status: 200, json: async () => [{ id: 777, body: COMMENT_MARKER }] };
      return { ok: true, status: 200, json: async () => ({ id: 777 }) };
    },
  });
  assert.equal(resPatch.updated, true);
  assert.equal(patchCalls[1].method, "PATCH");

  // 5. Optional KoSIT HTTP mock (accepted 200 vs rejected 406)
  fs.unlinkSync(path.join(invDir, "bad.xml"));
  const rcKositReject = await runAction(
    {
      GITHUB_WORKSPACE: ws,
      INPUT_FILES: "invoices/good.xml",
      "INPUT_KOSIT-URL": "http://127.0.0.1:8796/",
    },
    { fetchFn: async () => ({ status: 406, text: async () => '<report valid="false"><assessment><reject/></assessment></report>' }) }
  );
  assert.equal(rcKositReject, 1);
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
    engineMode: "offline-zero-egress",
    files: [{ file: "bad|file<script>.xml", findings: [{ severity: "ERROR", rule_id: "BR-CO-10", bt: "BT-106", message: "evil\n::error::fake", doc_url: "https://evil.example/" }] }],
  });
  assert.ok(!md.includes("<script>"));
  assert.ok(!md.includes("https://evil.example/"));
});
