/**
 * Liebreich Software — Hardened Zero-Dependency EN 16931 / XRechnung 3.0.2 / ZUGFeRD 2.3 / Peppol Engine.
 * Derived from verified `liebreich-mcp-compliance/bin/xrechnung-local.mjs` with added:
 *   - Bounded zlib decompression (maxOutputLength = 2 MiB, total PDF budget = 8 MiB, 256 streams cap)
 *   - UTF-16 LE/BE BOM + ISO-8859-1 / cp1252 decoding (real-world DATEV/Sage/.NET exports)
 *   - PEPPOL-EN16931-R008 (empty XML element rejection)
 *   - PEPPOL-EN16931-R054 / BR-CO-15 CII TaxTotalAmount currencyID guard
 *   - BR-CO-25 (positive payable requires due date or payment terms)
 *   - 35+ verified live HTTP-200 error guide deep-links under /tools/de/xrechnung-fehler/
 * Zero runtime dependencies, zero network calls (100% offline zero-egress).
 */

import zlib from "node:zlib";

export const MAX_XML_BYTES = 2 * 1024 * 1024;
export const MAX_PDF_BYTES = 6 * 1024 * 1024;
export const MAX_PDF_DECOMPRESSED_BUDGET = 8 * 1024 * 1024;
export const MAX_PDF_STREAMS = 256;

export const XRECHNUNG_3_0_SPEC_ID =
  "urn:cen.eu:en16931:2017#compliant#urn:xeinkauf.de:kosit:xrechnung_3.0";
export const ALLOWED_TYPE_CODES = new Set(["326", "380", "381", "384", "389", "875", "876", "877"]);
export const SEPA_PAYMENT_CODES = new Set(["30", "58", "59"]);

export const RULE_DOCS_URL = "https://liebreichsoftware.com/tools/de/xrechnung-fehler/";
export const KOSIT_VALIDATOR_URL = "https://liebreichsoftware.com/tools/de/xrechnung-zugferd-pruefen/";
export const SELFHOST_KIT_URL = "https://liebreichsoftware.com/de/kosit-selfhost-kanzlei/";
export const FIX_PACK_URL = "https://liebreichsoftware.com/de/e-rechnung-48h-fix/";

// Every slug verified present in live /tools/de/xrechnung-fehler/ directory (HTTP 200).
export const RULE_DOC_URLS = Object.freeze({
  "BR-25": `${RULE_DOCS_URL}br-25/`,
  "BR-52": `${RULE_DOCS_URL}br-52/`,
  "BR-AE-08": `${RULE_DOCS_URL}br-ae-08/`,
  "BR-CO-04": `${RULE_DOCS_URL}br-co-04/`,
  "BR-CO-09": `${RULE_DOCS_URL}br-co-09/`,
  "BR-CO-10": `${RULE_DOCS_URL}br-co-10-summenfehler/`,
  "BR-CO-11": `${RULE_DOCS_URL}br-co-11/`,
  "BR-CO-12": `${RULE_DOCS_URL}br-co-12/`,
  "BR-CO-13": `${RULE_DOCS_URL}br-co-13/`,
  "BR-CO-14": `${RULE_DOCS_URL}br-co-14/`,
  "BR-CO-15": `${RULE_DOCS_URL}br-co-15/`,
  "BR-CO-16": `${RULE_DOCS_URL}br-co-16/`,
  "BR-CO-17": `${RULE_DOCS_URL}br-co-17/`,
  "BR-CO-25": `${RULE_DOCS_URL}br-co-25/`,
  "BR-CO-26": `${RULE_DOCS_URL}br-co-26/`,
  "BR-DE-1": `${RULE_DOCS_URL}br-de-1-zahlungsbedingungen/`,
  "BR-DE-01": `${RULE_DOCS_URL}br-de-1-zahlungsbedingungen/`,
  "BR-DE-2": `${RULE_DOCS_URL}br-de-2-verkaeufer-kontakt/`,
  "BR-DE-02": `${RULE_DOCS_URL}br-de-2-verkaeufer-kontakt/`,
  "BR-DE-3": `${RULE_DOCS_URL}br-de-3/`,
  "BR-DE-5": `${RULE_DOCS_URL}br-de-5/`,
  "BR-DE-13": `${RULE_DOCS_URL}br-de-13/`,
  "BR-DE-15": `${RULE_DOCS_URL}br-de-15-leitweg-id/`,
  "BR-DE-15-CHECKSUM": `${RULE_DOCS_URL}br-de-15-leitweg-id/`,
  "BR-DE-16": `${RULE_DOCS_URL}br-de-16/`,
  "BR-DE-17": `${RULE_DOCS_URL}br-de-17/`,
  "BR-DE-18": `${RULE_DOCS_URL}br-de-18/`,
  "BR-DE-21": `${RULE_DOCS_URL}br-de-21/`,
  "BR-DE-22": `${RULE_DOCS_URL}br-de-22/`,
  "BR-DE-23": `${RULE_DOCS_URL}br-de-23/`,
  "BR-DE-26": `${RULE_DOCS_URL}br-de-26/`,
  "BR-DE-28": `${RULE_DOCS_URL}br-de-28/`,
  "BR-DE-30": `${RULE_DOCS_URL}br-de-30-31/`,
  "BR-DE-31": `${RULE_DOCS_URL}br-de-30-31/`,
  "BR-E-10": `${RULE_DOCS_URL}br-e-10/`,
  "BR-IC-02": `${RULE_DOCS_URL}br-ic-02/`,
  "BR-O-08": `${RULE_DOCS_URL}br-o-08/`,
  "BR-S-05": `${RULE_DOCS_URL}br-s-05/`,
  "BR-S-08": `${RULE_DOCS_URL}br-s-08/`,
  "BR-S-09": `${RULE_DOCS_URL}br-co-10-summenfehler/`,
  "BR-Z-08": `${RULE_DOCS_URL}br-z-08/`,
  "IBAN-MOD97": `${RULE_DOCS_URL}br-de-1-zahlungsbedingungen/`,
  "PEPPOL-EN16931-R001": `${RULE_DOCS_URL}peppol-en16931-r001/`,
  "PEPPOL-EN16931-R008": `${RULE_DOCS_URL}peppol-en16931-r008/`,
  "PEPPOL-EN16931-R010": `${RULE_DOCS_URL}peppol-en16931-r010/`,
  "PEPPOL-EN16931-R020": `${RULE_DOCS_URL}peppol-en16931-r020/`,
  "PEPPOL-EN16931-R040": `${RULE_DOCS_URL}peppol-en16931-r040/`,
  "PEPPOL-EN16931-R046": `${RULE_DOCS_URL}peppol-en16931-r046/`,
  "PEPPOL-EN16931-R054": `${RULE_DOCS_URL}br-co-15/`,
  "PEPPOL-EN16931-R120": `${RULE_DOCS_URL}peppol-en16931-r120/`,
  "ZUGFERD-NO-XML": `${RULE_DOCS_URL}zugferd-pdfa3-fehler/`,
});

export function resolveRuleDocUrl(ruleId, context = "") {
  const code = String(ruleId || "").trim().toUpperCase();
  if (Object.prototype.hasOwnProperty.call(RULE_DOC_URLS, code)) return RULE_DOC_URLS[code];
  const ctx = `${code} ${String(context || "").trim().toUpperCase()}`;
  if (code.startsWith("BR-DE-15") || ctx.includes("LEITWEG")) return RULE_DOC_URLS["BR-DE-15"];
  if (ctx.includes("NOSCENARIOMATCHED") || ctx.includes("CUSTOMIZATIONID")) return RULE_DOC_URLS["BR-DE-21"];
  if (code.includes("R008")) return RULE_DOC_URLS["PEPPOL-EN16931-R008"];
  if (ctx.includes("ZUGFERD") || ctx.includes("FACTUR-X") || ctx.includes("PDF/A-3")) return RULE_DOC_URLS["ZUGFERD-NO-XML"];
  return RULE_DOCS_URL;
}

export function decodeXmlBuffer(buf) {
  if (!Buffer.isBuffer(buf)) return String(buf ?? "");
  if (buf.length >= 2 && buf[0] === 0xff && buf[1] === 0xfe) {
    return buf.subarray(2).toString("utf16le");
  }
  if (buf.length >= 2 && buf[0] === 0xfe && buf[1] === 0xff) {
    const swapped = Buffer.allocUnsafe(buf.length - 2);
    for (let i = 2; i + 1 < buf.length; i += 2) {
      swapped[i - 2] = buf[i + 1];
      swapped[i - 1] = buf[i];
    }
    return swapped.toString("utf16le");
  }
  const head = buf.subarray(0, 256).toString("latin1");
  const decl = /^\s*(?:\xef\xbb\xbf)?<\?xml\b[^?]{0,180}?\bencoding\s*=\s*["']([A-Za-z0-9._-]+)["']/i.exec(head);
  if (decl) {
    const enc = decl[1].toLowerCase();
    if (enc === "iso-8859-1" || enc === "latin-1" || enc === "latin1" || enc === "windows-1252" || enc === "cp1252") {
      return buf.toString("latin1");
    }
  }
  const utf8 = buf.toString("utf8");
  return utf8.startsWith("\ufeff") ? utf8.slice(1) : utf8;
}

export function validateIban(raw) {
  const clean = String(raw || "").replace(/\s+/g, "").toUpperCase();
  if (!/^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/.test(clean)) return false;
  const rearranged = clean.slice(4) + clean.slice(0, 4);
  let digits = "";
  for (const ch of rearranged) {
    const code = ch.charCodeAt(0);
    digits += code >= 65 && code <= 90 ? String(code - 55) : ch;
  }
  let rem = 0;
  for (let i = 0; i < digits.length; i += 1) {
    rem = (rem * 10 + (digits.charCodeAt(i) - 48)) % 97;
  }
  return rem === 1;
}

export function validateLeitwegId(raw) {
  const val = String(raw || "").trim();
  const m = /^(\d{2,12})(?:-([A-Za-z0-9]{1,30}))?-(\d{2})$/.exec(val);
  if (!m) return { looksLikeLeitweg: false, valid: true, expected: "", provided: "" };
  const baseRaw = m[1] + (m[2] || "");
  let numeric = "";
  for (const ch of baseRaw.toUpperCase()) {
    const code = ch.charCodeAt(0);
    if (code >= 48 && code <= 57) numeric += ch;
    else if (code >= 65 && code <= 90) numeric += String(code - 55);
  }
  const full = numeric + "00";
  let rem = 0;
  for (let i = 0; i < full.length; i += 1) {
    rem = (rem * 10 + (full.charCodeAt(i) - 48)) % 97;
  }
  const expected = String(98 - rem).padStart(2, "0");
  return { looksLikeLeitweg: true, valid: expected === m[3], expected, provided: m[3] };
}

export function extractXmlFromPdfBuffer(buf) {
  if (buf.length > MAX_PDF_BYTES) {
    return { xml: null, errorCode: "PDF-TOO-LARGE", errorMsg: `PDF exceeds ${MAX_PDF_BYTES} byte cap.` };
  }
  const isInvoiceXml = (candidate) =>
    candidate.includes("CrossIndustryInvoice") ||
    candidate.includes(":Invoice") ||
    candidate.includes("<Invoice") ||
    candidate.includes("CreditNote");

  const latin1 = buf.toString("latin1");
  const directMatch = /<\?xml[\s\S]{50,2000000}?(?:CrossIndustryInvoice|Invoice|CreditNote)\s*>/i.exec(latin1);
  if (directMatch && isInvoiceXml(directMatch[0])) {
    return { xml: Buffer.from(directMatch[0], "utf8"), errorCode: null, errorMsg: null };
  }

  let pos = 0;
  let streamsSeen = 0;
  let totalDecompressed = 0;
  while (pos < buf.length && streamsSeen < MAX_PDF_STREAMS) {
    const sIdx = buf.indexOf("stream", pos, "latin1");
    if (sIdx === -1) break;
    streamsSeen += 1;
    let start = sIdx + 6;
    if (buf[start] === 0x0d && buf[start + 1] === 0x0a) start += 2;
    else if (buf[start] === 0x0a || buf[start] === 0x0d) start += 1;
    const eIdx = buf.indexOf("endstream", start, "latin1");
    if (eIdx === -1) break;
    let end = eIdx;
    while (end > start && (buf[end - 1] === 0x0a || buf[end - 1] === 0x0d)) end -= 1;
    const slice = buf.subarray(start, end);
    const remainingBudget = MAX_PDF_DECOMPRESSED_BUDGET - totalDecompressed;
    if (remainingBudget <= 0) {
      return { xml: null, errorCode: "PDF-INFLATE-BUDGET", errorMsg: "PDF exceeded total decompression safety budget (8 MiB)." };
    }
    const streamLimit = Math.min(MAX_XML_BYTES, remainingBudget);
    for (const inflate of [zlib.inflateSync, zlib.inflateRawSync]) {
      try {
        const out = inflate(slice, { maxOutputLength: streamLimit });
        totalDecompressed += out.length;
        const text = out.toString("utf8");
        if (text.includes("<") && isInvoiceXml(text)) {
          return { xml: out, errorCode: null, errorMsg: null };
        }
        break;
      } catch (err) {
        if (err && err.code === "ERR_BUFFER_TOO_LARGE") {
          return { xml: null, errorCode: "PDF-ZIP-BOMB-GUARD", errorMsg: "PDF stream exceeded safe decompression limit (2 MiB)." };
        }
      }
    }
    pos = eIdx + 9;
  }
  return { xml: null, errorCode: null, errorMsg: null };
}

function stripComments(xml) {
  return xml.replace(/<!--[\s\S]*?-->/g, "");
}

function getBlocks(xml, localTag) {
  const re = new RegExp(`<(?:[A-Za-z0-9_.-]+:)?${localTag}\\b[^>]*>([\\s\\S]*?)</(?:[A-Za-z0-9_.-]+:)?${localTag}>`, "g");
  const out = [];
  let m;
  while ((m = re.exec(xml)) !== null) out.push(m[1]);
  return out;
}

function getOpenTags(xml, localTag) {
  const re = new RegExp(`<(?:[A-Za-z0-9_.-]+:)?${localTag}\\b([^>]*)>`, "g");
  const out = [];
  let m;
  while ((m = re.exec(xml)) !== null) out.push(m[1] || "");
  return out;
}

function getFirstText(xml, localTag) {
  const blocks = getBlocks(xml, localTag);
  if (!blocks.length) return "";
  return blocks[0].replace(/<[^>]+>/g, "").trim();
}

function stripElementBlocks(xml, localTag) {
  const re = new RegExp(`<(?:[A-Za-z0-9_.-]+:)?${localTag}\\b[^>]*>[\\s\\S]*?</(?:[A-Za-z0-9_.-]+:)?${localTag}>`, "g");
  return xml.replace(re, "");
}

function parseDecimalScaled(raw) {
  const s = String(raw || "").trim();
  if (!/^-?\d+(?:\.\d+)?$/.test(s)) return null;
  const neg = s.startsWith("-");
  const body = neg ? s.slice(1) : s;
  const [intPart, fracPart = ""] = body.split(".");
  const val = BigInt(intPart + fracPart) * (neg ? -1n : 1n);
  return { val, scale: fracPart.length };
}

function alignDecimals(a, b) {
  if (a.scale === b.scale) return [a.val, b.val, a.scale];
  if (a.scale < b.scale) return [a.val * 10n ** BigInt(b.scale - a.scale), b.val, b.scale];
  return [a.val, b.val * 10n ** BigInt(a.scale - b.scale), a.scale];
}

function addDecimals(a, b) {
  const [av, bv, scale] = alignDecimals(a, b);
  return { val: av + bv, scale };
}

function subDecimals(a, b) {
  const [av, bv, scale] = alignDecimals(a, b);
  return { val: av - bv, scale };
}

function mulDecimals(a, b) {
  return { val: a.val * b.val, scale: a.scale + b.scale };
}

function roundToCentsModes(dec) {
  if (dec.scale <= 2) {
    const cents = dec.val * 10n ** BigInt(2 - dec.scale);
    return { halfUp: cents, halfEven: cents };
  }
  const factor = 10n ** BigInt(dec.scale - 2);
  const neg = dec.val < 0n;
  const abs = neg ? -dec.val : dec.val;
  const q = abs / factor;
  const r = abs % factor;
  const half = factor / 2n;
  let up = q;
  if (r >= half) up += 1n;
  let even = q;
  if (r > half || (r === half && q % 2n === 1n)) even += 1n;
  return { halfUp: neg ? -up : up, halfEven: neg ? -even : even };
}

function formatCentsBigInt(cents) {
  const neg = cents < 0n;
  const abs = neg ? -cents : cents;
  return `${neg ? "-" : ""}${abs / 100n}.${(abs % 100n).toString().padStart(2, "0")}`;
}

function parseCentsExact(raw) {
  const d = parseDecimalScaled(raw);
  return d ? roundToCentsModes(d).halfUp : null;
}

function normRateKey(raw) {
  const d = parseDecimalScaled(raw);
  return d ? String(roundToCentsModes(d).halfUp) : null;
}

const ZERO_DEC = { val: 0n, scale: 2 };

export function validateXmlBuffer(buf, { fileLabel = "invoice.xml", profile = "auto" } = {}) {
  const findings = [];
  const add = (rule_id, severity, bt, title, message, remediation) => {
    findings.push({
      rule_id,
      severity,
      bt,
      title,
      message,
      remediation,
      doc_url: resolveRuleDocUrl(rule_id, `${bt} ${title} ${message}`),
    });
  };

  if (buf.length > MAX_XML_BYTES) {
    add("XML-TOO-LARGE", "ERROR", "Security", "XML payload exceeds 2 MiB limit", `File size ${buf.length} bytes > ${MAX_XML_BYTES}.`, "Split or trim invoice XML below 2 MiB.");
    return finalize(fileLabel, "OVERSIZE", profile, findings);
  }

  const decoded = decodeXmlBuffer(buf);
  if (decoded.includes("\u0000")) {
    add("XML-XXE-GUARD", "ERROR", "Security", "Null byte detected in XML payload", "Binary null bytes are forbidden in XML invoices.", "Check character encoding (export clean UTF-8 XML).");
    return finalize(fileLabel, "UNSAFE XML", profile, findings);
  }
  if (/<!\s*(?:DOCTYPE|ENTITY)\b/i.test(decoded)) {
    add("XML-XXE-GUARD", "ERROR", "Security", "Forbidden XML DOCTYPE / ENTITY declaration", "DOCTYPE/ENTITY declarations are forbidden in EN 16931 / XRechnung processing.", "Remove all DTD/DOCTYPE/ENTITY declarations.");
    return finalize(fileLabel, "UNSAFE XML", profile, findings);
  }

  const rawXml = stripComments(decoded);
  const rootMatch = /<(?:[A-Za-z0-9_.-]+:)?(Invoice|CreditNote|CrossIndustryInvoice)\b/.exec(rawXml);
  if (!rootMatch) {
    add("XML-SYNTAX-ROOT", "ERROR", "Syntax", "Unrecognized EN 16931 root element", "Expected UBL 2.1 <Invoice>/<CreditNote> or UN/CEFACT CII <CrossIndustryInvoice>.", "Export valid UBL 2.1 or UN/CEFACT CII EN 16931 XML.");
    return finalize(fileLabel, "UNKNOWN", profile, findings);
  }

  const rootLocal = rootMatch[1];
  const isUbl = rootLocal === "Invoice" || rootLocal === "CreditNote";
  const syntax = isUbl ? "UBL 2.1" : "UN/CEFACT CII";

  // PEPPOL-EN16931-R008: Empty XML elements (skip legitimate empty structural wrappers like ApplicableHeaderTradeDelivery).
  const allowedEmptyContainers = new Set([
    "applicableheadertradedelivery",
    "supplychaintradedelivery",
    "actualdeliverysupplychainevent",
    "shiptotradeparty",
  ]);
  const emptyElRe = /<((?:[A-Za-z0-9_.-]+:)?[A-Za-z_][A-Za-z0-9_.-]*)\b[^>]*?(?:\/>|>\s*<\/\1>)/g;
  const emptyHits = [];
  let em;
  while ((em = emptyElRe.exec(rawXml)) !== null && emptyHits.length < 3) {
    const tag = em[1];
    const localLower = tag.split(":").pop().toLowerCase();
    if (allowedEmptyContainers.has(localLower)) continue;
    if (!/\b(?:schemeID|listID|currencyID|unitCode|mimeCode)=/i.test(em[0])) {
      emptyHits.push(tag);
    }
  }
  if (emptyHits.length) {
    add(
      "PEPPOL-EN16931-R008",
      "ERROR",
      "Syntax",
      "Empty XML element forbidden (PEPPOL-EN16931-R008)",
      `Found empty XML element(s): ${emptyHits.join(", ")}.`,
      "Omit optional empty elements instead of emitting blank tags."
    );
  }

  let specId = "";
  let invId = "";
  let issueDate = "";
  let dueDate = "";
  let paymentTermsNote = "";
  let typeCode = "";
  let currency = "";
  let buyerRef = "";
  let sellerName = "";
  let sellerVat = "";
  let sellerCountry = "";
  let sellerContactName = "";
  let sellerContactPhone = "";
  let sellerContactEmail = "";
  let buyerName = "";
  let buyerCountry = "";
  let paymentCode = "";
  let iban = "";
  let lineExtTotal = null;
  let allowanceTotal = 0n;
  let chargeTotal = 0n;
  let taxExclTotal = null;
  let taxTotalAmt = null;
  let taxInclTotal = null;
  let prepaidAmt = 0n;
  let roundingAmt = 0n;
  let payableAmt = null;
  const lineSums = [];
  const lineVatItems = [];
  const docAllowanceCharges = [];
  const taxSubtotals = [];

  if (isUbl) {
    specId = getFirstText(rawXml, "CustomizationID");
    invId = getFirstText(rawXml, "ID");
    issueDate = getFirstText(rawXml, "IssueDate");
    dueDate = getFirstText(rawXml, "DueDate");
    paymentTermsNote = getFirstText(getBlocks(rawXml, "PaymentTerms")[0] || "", "Note");
    typeCode = getFirstText(rawXml, rootLocal === "CreditNote" ? "CreditNoteTypeCode" : "InvoiceTypeCode");
    currency = getFirstText(rawXml, "DocumentCurrencyCode");
    buyerRef = getFirstText(rawXml, "BuyerReference");

    const supBlock = getBlocks(rawXml, "AccountingSupplierParty")[0] || "";
    sellerName = getFirstText(supBlock, "RegistrationName") || getFirstText(supBlock, "Name");
    sellerVat = getFirstText(supBlock, "CompanyID");
    sellerCountry = getFirstText(supBlock, "IdentificationCode");
    const contactBlock = getBlocks(supBlock, "Contact")[0] || "";
    sellerContactName = getFirstText(contactBlock, "Name");
    sellerContactPhone = getFirstText(contactBlock, "Telephone");
    sellerContactEmail = getFirstText(contactBlock, "ElectronicMail");

    const cusBlock = getBlocks(rawXml, "AccountingCustomerParty")[0] || "";
    buyerName = getFirstText(cusBlock, "RegistrationName") || getFirstText(cusBlock, "Name");
    buyerCountry = getFirstText(cusBlock, "IdentificationCode");

    const pmBlock = getBlocks(rawXml, "PaymentMeans")[0] || "";
    paymentCode = getFirstText(pmBlock, "PaymentMeansCode");
    iban = getFirstText(getBlocks(pmBlock, "PayeeFinancialAccount")[0] || "", "ID");

    const headerXml = stripElementBlocks(stripElementBlocks(rawXml, "InvoiceLine"), "CreditNoteLine");
    for (const acBlock of getBlocks(headerXml, "AllowanceCharge")) {
      const indRaw = getFirstText(acBlock, "ChargeIndicator").toLowerCase();
      if (indRaw !== "true" && indRaw !== "1" && indRaw !== "false" && indRaw !== "0") continue;
      const tcBlock = getBlocks(acBlock, "TaxCategory")[0] || "";
      docAllowanceCharges.push({
        isCharge: indRaw === "true" || indRaw === "1",
        cat: getFirstText(tcBlock, "ID").toUpperCase(),
        rateKey: normRateKey(getFirstText(tcBlock, "Percent")),
        amt: parseDecimalScaled(getFirstText(acBlock, "Amount")),
      });
    }

    const taxTotBlocks = getBlocks(headerXml, "TaxTotal");
    taxTotalAmt = parseCentsExact(getFirstText(taxTotBlocks[0] || "", "TaxAmount"));
    for (const tt of taxTotBlocks) {
      for (const sub of getBlocks(tt, "TaxSubtotal")) {
        const tcBlock = getBlocks(sub, "TaxCategory")[0] || "";
        const stRateDec = parseDecimalScaled(getFirstText(tcBlock, "Percent"));
        taxSubtotals.push({
          cat: getFirstText(tcBlock, "ID").toUpperCase(),
          rateDec: stRateDec,
          rateKey: stRateDec ? String(roundToCentsModes(stRateDec).halfUp) : null,
          taxable: parseDecimalScaled(getFirstText(sub, "TaxableAmount")),
          tax: parseDecimalScaled(getFirstText(sub, "TaxAmount")),
        });
      }
    }

    const monBlock = getBlocks(headerXml, "LegalMonetaryTotal")[0] || "";
    lineExtTotal = parseCentsExact(getFirstText(monBlock, "LineExtensionAmount"));
    allowanceTotal = parseCentsExact(getFirstText(monBlock, "AllowanceTotalAmount")) ?? 0n;
    chargeTotal = parseCentsExact(getFirstText(monBlock, "ChargeTotalAmount")) ?? 0n;
    taxExclTotal = parseCentsExact(getFirstText(monBlock, "TaxExclusiveAmount"));
    taxInclTotal = parseCentsExact(getFirstText(monBlock, "TaxInclusiveAmount"));
    prepaidAmt = parseCentsExact(getFirstText(monBlock, "PrepaidAmount")) ?? 0n;
    roundingAmt = parseCentsExact(getFirstText(monBlock, "PayableRoundingAmount")) ?? 0n;
    payableAmt = parseCentsExact(getFirstText(monBlock, "PayableAmount"));

    const lineTag = rootLocal === "CreditNote" ? "CreditNoteLine" : "InvoiceLine";
    for (const lb of getBlocks(rawXml, lineTag)) {
      const amtDec = parseDecimalScaled(getFirstText(lb, "LineExtensionAmount"));
      if (amtDec !== null) lineSums.push(roundToCentsModes(amtDec).halfUp);
      const itemBlock = getBlocks(lb, "Item")[0] || "";
      const ctcBlock = getBlocks(itemBlock, "ClassifiedTaxCategory")[0] || "";
      lineVatItems.push({
        cat: getFirstText(ctcBlock, "ID").toUpperCase(),
        rateKey: normRateKey(getFirstText(ctcBlock, "Percent")),
        amt: amtDec,
      });
    }
  } else {
    specId = getFirstText(getBlocks(rawXml, "GuidelineSpecifiedDocumentContextParameter")[0] || "", "ID");
    const hdr = getBlocks(rawXml, "ExchangedDocument")[0] || "";
    invId = getFirstText(hdr, "ID");
    typeCode = getFirstText(hdr, "TypeCode");
    issueDate = getFirstText(hdr, "DateTimeString");

    const agr = getBlocks(rawXml, "ApplicableHeaderTradeAgreement")[0] || "";
    buyerRef = getFirstText(agr, "BuyerReference");
    const sup = getBlocks(agr, "SellerTradeParty")[0] || "";
    sellerName = getFirstText(sup, "Name");
    sellerVat = getFirstText(getBlocks(sup, "SpecifiedTaxRegistration")[0] || "", "ID");
    sellerCountry = getFirstText(getBlocks(sup, "PostalTradeAddress")[0] || "", "CountryID");
    const sc = getBlocks(sup, "DefinedTradeContact")[0] || "";
    sellerContactName = getFirstText(sc, "PersonName") || getFirstText(sc, "DepartmentName");
    sellerContactPhone = getFirstText(getBlocks(sc, "TelephoneUniversalCommunication")[0] || "", "CompleteNumber");
    sellerContactEmail = getFirstText(getBlocks(sc, "EmailURIUniversalCommunication")[0] || "", "URIID");

    const cus = getBlocks(agr, "BuyerTradeParty")[0] || "";
    buyerName = getFirstText(cus, "Name");
    buyerCountry = getFirstText(getBlocks(cus, "PostalTradeAddress")[0] || "", "CountryID");

    const set = getBlocks(rawXml, "ApplicableHeaderTradeSettlement")[0] || "";
    currency = getFirstText(set, "InvoiceCurrencyCode");
    const pm = getBlocks(set, "SpecifiedTradeSettlementPaymentMeans")[0] || "";
    paymentCode = getFirstText(pm, "TypeCode");
    iban = getFirstText(getBlocks(pm, "PayeePartyCreditorFinancialAccount")[0] || "", "IBANID");
    const ptBlock = getBlocks(set, "SpecifiedTradePaymentTerms")[0] || "";
    paymentTermsNote = getFirstText(ptBlock, "Description");
    dueDate = getFirstText(ptBlock, "DateTimeString");

    for (const acBlock of getBlocks(set, "SpecifiedTradeAllowanceCharge")) {
      const indRaw = getFirstText(getBlocks(acBlock, "ChargeIndicator")[0] || "", "Indicator").toLowerCase();
      if (indRaw !== "true" && indRaw !== "1" && indRaw !== "false" && indRaw !== "0") continue;
      const ttBlock = getBlocks(acBlock, "CategoryTradeTax")[0] || "";
      docAllowanceCharges.push({
        isCharge: indRaw === "true" || indRaw === "1",
        cat: getFirstText(ttBlock, "CategoryCode").toUpperCase(),
        rateKey: normRateKey(getFirstText(ttBlock, "RateApplicablePercent")),
        amt: parseDecimalScaled(getFirstText(acBlock, "ActualAmount")),
      });
    }

    for (const taxBlock of getBlocks(set, "ApplicableTradeTax")) {
      const stRateDec = parseDecimalScaled(getFirstText(taxBlock, "RateApplicablePercent"));
      taxSubtotals.push({
        cat: getFirstText(taxBlock, "CategoryCode").toUpperCase(),
        rateDec: stRateDec,
        rateKey: stRateDec ? String(roundToCentsModes(stRateDec).halfUp) : null,
        taxable: parseDecimalScaled(getFirstText(taxBlock, "BasisAmount")),
        tax: parseDecimalScaled(getFirstText(taxBlock, "CalculatedAmount")),
      });
    }

    const sum = getBlocks(set, "SpecifiedTradeSettlementHeaderMonetarySummation")[0] || "";
    const taxTotalAttrs = getOpenTags(sum, "TaxTotalAmount");
    if (taxTotalAttrs.length && taxTotalAttrs.every((a) => !/\bcurrencyID\s*=\s*["'][A-Z]{3}["']/i.test(a))) {
      add(
        "PEPPOL-EN16931-R054",
        "ERROR",
        "BT-110",
        "Missing currencyID on CII TaxTotalAmount",
        "CII <ram:TaxTotalAmount> is missing mandatory currencyID attribute (causes KoSIT BR-CO-15 / R054 rejection).",
        `Add currencyID="${currency || "EUR"}" to <ram:TaxTotalAmount>.`
      );
    }

    lineExtTotal = parseCentsExact(getFirstText(sum, "LineTotalAmount"));
    allowanceTotal = parseCentsExact(getFirstText(sum, "AllowanceTotalAmount")) ?? 0n;
    chargeTotal = parseCentsExact(getFirstText(sum, "ChargeTotalAmount")) ?? 0n;
    taxExclTotal = parseCentsExact(getFirstText(sum, "TaxBasisTotalAmount"));
    taxTotalAmt = parseCentsExact(getFirstText(sum, "TaxTotalAmount"));
    taxInclTotal = parseCentsExact(getFirstText(sum, "GrandTotalAmount"));
    prepaidAmt = parseCentsExact(getFirstText(sum, "TotalPrepaidAmount")) ?? 0n;
    roundingAmt = parseCentsExact(getFirstText(sum, "RoundingAmount")) ?? 0n;
    payableAmt = parseCentsExact(getFirstText(sum, "DuePayableAmount"));

    for (const lb of getBlocks(rawXml, "IncludedSupplyChainTradeLineItem")) {
      const amtDec = parseDecimalScaled(getFirstText(lb, "LineTotalAmount"));
      if (amtDec !== null) lineSums.push(roundToCentsModes(amtDec).halfUp);
      const lSet = getBlocks(lb, "SpecifiedLineTradeSettlement")[0] || "";
      const lTax = getBlocks(lSet, "ApplicableTradeTax")[0] || "";
      lineVatItems.push({
        cat: getFirstText(lTax, "CategoryCode").toUpperCase(),
        rateKey: normRateKey(getFirstText(lTax, "RateApplicablePercent")),
        amt: amtDec,
      });
    }
  }

  const effectiveProfile =
    profile === "auto"
      ? specId.toLowerCase().includes("xrechnung") || (!specId && sellerCountry === "DE")
        ? "xrechnung-3.0"
        : "en16931"
      : profile;

  if (!invId) add("BR-02", "ERROR", "BT-1", "Missing invoice number", "Invoice number (BT-1) is mandatory.", "Populate BT-1.");
  if (!issueDate) add("BR-03", "ERROR", "BT-2", "Missing invoice issue date", "Issue date (BT-2) is mandatory.", "Populate BT-2.");
  if (!typeCode) add("BR-04", "ERROR", "BT-3", "Missing invoice type code", "Type code (BT-3) is mandatory.", "Use 380 or 381.");
  if (!/^[A-Z]{3}$/.test(currency)) add("BR-05", "ERROR", "BT-5", "Invalid currency code", `Currency '${currency || "(empty)"}' is invalid.`, "Set ISO 4217 code (e.g. EUR).");
  if (!sellerName) add("BR-06", "ERROR", "BT-27", "Missing seller name", "Seller name (BT-27) is mandatory.", "Populate seller name.");
  if (!buyerName) add("BR-07", "ERROR", "BT-44", "Missing buyer name", "Buyer name (BT-44) is mandatory.", "Populate buyer name.");
  if (!/^[A-Z]{2}$/.test(sellerCountry)) add("BR-09", "ERROR", "BT-40", "Missing seller country", "Seller country (BT-40) must be ISO alpha-2.", "Set e.g. DE.");
  if (!/^[A-Z]{2}$/.test(buyerCountry)) add("BR-11", "ERROR", "BT-55", "Missing buyer country", "Buyer country (BT-55) must be ISO alpha-2.", "Set e.g. DE.");
  if (!lineSums.length) add("BR-16", "ERROR", "BG-25", "No invoice lines found", "At least one invoice line is required.", "Add BG-25 line item.");

  if (lineSums.length && lineExtTotal !== null) {
    const sumLines = lineSums.reduce((a, b) => a + b, 0n);
    if (sumLines !== lineExtTotal) {
      add("BR-CO-10", "ERROR", "BT-106", "Line total mismatch", `Sum(BT-131)=${formatCentsBigInt(sumLines)} != BT-106=${formatCentsBigInt(lineExtTotal)}.`, "Recalculate BT-106 exactly.");
    }
  }
  if (lineExtTotal !== null && taxExclTotal !== null) {
    if (lineExtTotal - allowanceTotal + chargeTotal !== taxExclTotal) {
      add("BR-CO-13", "ERROR", "BT-109", "Tax-exclusive mismatch", `BT-106 - BT-107 + BT-108 != BT-109=${formatCentsBigInt(taxExclTotal)}.`, "Recalculate BT-109.");
    }
  }
  if (taxExclTotal !== null && taxTotalAmt !== null && taxInclTotal !== null) {
    if (taxExclTotal + taxTotalAmt !== taxInclTotal) {
      add("BR-CO-15", "ERROR", "BT-112", "Tax-inclusive mismatch", `BT-109 + BT-110 != BT-112=${formatCentsBigInt(taxInclTotal)}.`, "Recalculate BT-112.");
    }
  }
  if (taxInclTotal !== null && payableAmt !== null) {
    if (taxInclTotal - prepaidAmt + roundingAmt !== payableAmt) {
      add("BR-CO-16", "ERROR", "BT-115", "Payable amount mismatch", `BT-112 - BT-113 + BT-114 != BT-115=${formatCentsBigInt(payableAmt)}.`, "Recalculate BT-115.");
    }
  }
  if (payableAmt !== null && payableAmt > 0n && !dueDate && !paymentTermsNote) {
    add("BR-CO-25", "ERROR", "BT-9/BT-20", "Missing due date or payment terms", "When payable amount (BT-115) > 0, provide DueDate (BT-9) or PaymentTerms (BT-20).", "Set BT-9 or BT-20.");
  }

  if (taxSubtotals.length) {
    let co17 = false;
    let s09 = false;
    const sSubByRate = new Map();
    for (const st of taxSubtotals) {
      if (st.rateKey === null || st.taxable === null) continue;
      if (st.cat === "S") sSubByRate.set(st.rateKey, addDecimals(sSubByRate.get(st.rateKey) || ZERO_DEC, st.taxable));
      if (st.tax !== null && st.rateDec !== null) {
        const prod = mulDecimals(st.taxable, st.rateDec);
        const exp = roundToCentsModes({ val: prod.val, scale: prod.scale + 2 });
        const act = roundToCentsModes(st.tax).halfUp;
        if (act !== exp.halfUp && act !== exp.halfEven) {
          if (!co17) {
            add("BR-CO-17", "ERROR", "BT-117", "VAT breakdown mismatch", `BT-117 (${formatCentsBigInt(act)}) != rounded BT-116*BT-119/100 (${formatCentsBigInt(exp.halfUp)}).`, "Recalculate BT-117.");
            co17 = true;
          }
          if (st.cat === "S" && !s09) {
            add("BR-S-09", "ERROR", "BT-117", "Standard VAT amount mismatch", `Category S BT-117 (${formatCentsBigInt(act)}) != ${formatCentsBigInt(exp.halfUp)}.`, "Recalculate category S BT-117.");
            s09 = true;
          }
        }
      }
    }
    const sComplete = lineVatItems.every((x) => x.cat !== "S" || (x.rateKey !== null && x.amt !== null));
    const acComplete = docAllowanceCharges.every((x) => x.cat !== "S" || (x.rateKey !== null && x.amt !== null));
    if (sSubByRate.size && sComplete && acComplete) {
      for (const [rateKey, actualBasis] of sSubByRate.entries()) {
        let expBasis = ZERO_DEC;
        for (const li of lineVatItems) {
          if (li.cat === "S" && li.rateKey === rateKey && li.amt !== null) expBasis = addDecimals(expBasis, li.amt);
        }
        for (const ac of docAllowanceCharges) {
          if (ac.cat === "S" && ac.rateKey === rateKey && ac.amt !== null) {
            expBasis = ac.isCharge ? addDecimals(expBasis, ac.amt) : subDecimals(expBasis, ac.amt);
          }
        }
        const exp = roundToCentsModes(expBasis);
        const act = roundToCentsModes(actualBasis).halfUp;
        if (act !== exp.halfUp && act !== exp.halfEven) {
          add("BR-S-08", "ERROR", "BT-116", "Taxable base mismatch (BR-S-08)", `Category S BT-116 (${formatCentsBigInt(act)}) != lines+charges-allowances (${formatCentsBigInt(exp.halfUp)}).`, "Include all BG-20/BG-21 amounts in BT-116.");
          break;
        }
      }
    }
  }

  if (iban && !validateIban(iban)) {
    add("IBAN-MOD97", "ERROR", "BT-84", "Invalid IBAN checksum", `IBAN failed ISO 13616 Mod-97 check.`, "Fix seller IBAN (BT-84).");
  }

  if (effectiveProfile === "xrechnung-3.0") {
    if (!buyerRef) {
      add("BR-DE-15", "ERROR", "BT-10", "Missing BuyerReference / Leitweg-ID", "XRechnung requires BT-10 BuyerReference.", "Populate BT-10.");
    } else {
      const lw = validateLeitwegId(buyerRef);
      if (lw.looksLikeLeitweg && !lw.valid) {
        add("BR-DE-15-CHECKSUM", "ERROR", "BT-10", "Invalid Leitweg-ID check digit", `Expected check digit '${lw.expected}', got '${lw.provided}'.`, `Update check digit to '${lw.expected}'.`);
      }
    }
    if (!paymentCode) {
      add("BR-DE-1", "ERROR", "BG-16", "Missing payment instructions (BR-DE-1)", "XRechnung requires BG-16 PaymentMeans.", "Provide PaymentMeansCode and IBAN.");
    } else if (SEPA_PAYMENT_CODES.has(paymentCode) && !iban) {
      add("BR-DE-1", "ERROR", "BT-84", "Missing IBAN for SEPA payment", `PaymentMeansCode ${paymentCode} requires BT-84 IBAN.`, "Provide seller IBAN.");
    }
    if (!sellerContactName || !sellerContactPhone || !sellerContactEmail) {
      add("BR-DE-2", "ERROR", "BG-6", "Incomplete seller contact (BR-DE-2)", "Seller contact requires name (BT-41), phone (BT-42), and email (BT-43).", "Populate all 3 contact fields.");
    }
    if (typeCode && !ALLOWED_TYPE_CODES.has(typeCode)) {
      add("BR-DE-17", "ERROR", "BT-3", "Unsupported XRechnung type code", `TypeCode '${typeCode}' not permitted.`, "Use 380, 381, 384, 389, 326, 875, 876, or 877.");
    }
    if (!sellerVat) {
      add("BR-DE-16", "WARNING", "BT-31", "Missing seller VAT ID / Tax Number", "German invoices normally require BT-31 or BT-32.", "Add USt-IdNr. or Steuernummer.");
    }
    if (specId && specId !== XRECHNUNG_3_0_SPEC_ID && !specId.includes("en16931")) {
      add("BR-DE-21", "WARNING", "BT-24", "Non-standard CustomizationID", `Unexpected BT-24 '${specId.slice(0, 120)}'.`, `Use '${XRECHNUNG_3_0_SPEC_ID}'.`);
    }
  }

  return finalize(fileLabel, syntax, effectiveProfile, findings, {
    invoiceId: invId,
    issueDate,
    currency,
    payableAmount: payableAmt !== null ? formatCentsBigInt(payableAmt) : null,
  });
}

function finalize(fileLabel, syntax, profile, findings, summary = {}) {
  const errorCount = findings.filter((f) => f.severity === "ERROR").length;
  const warningCount = findings.filter((f) => f.severity === "WARNING").length;
  const valid = errorCount === 0;
  return {
    file: fileLabel,
    valid,
    status: valid ? "PASS" : "FAIL",
    zeroEgress: true,
    syntax,
    profile,
    errorCount,
    warningCount,
    summary,
    findings,
    ruleDocsUrl: RULE_DOCS_URL,
    selfHostKitUrl: SELFHOST_KIT_URL,
    fixPackUrl: FIX_PACK_URL,
  };
}
