// Unit tests for DmarcReportParser, run with Node's built-in test runner:
//
//   npm install   # once, to pull jsdom (test-only) and fflate
//   npm test
//
// The parser is browser-native code: it relies on the global `DOMParser` and on
// File/Blob/TextDecoder. Node 20+ ships File/Blob/TextDecoder globally; we
// supply DOMParser via jsdom so the tests exercise the same code path the
// browser does (including `querySelector(":scope > tag")`).

import { test } from "node:test"
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { fileURLToPath } from "node:url"
import { dirname, join } from "node:path"
import { JSDOM } from "jsdom"
import { gzipSync, zipSync, strToU8 } from "fflate"

// Install a browser-faithful DOMParser before the parser is used.
globalThis.DOMParser = new JSDOM().window.DOMParser

import { DmarcReportParser } from "../src/dmarc_report_parser.js"

const SAMPLES_DIR = join(dirname(fileURLToPath(import.meta.url)), "..", "samples")

function readSample(name) {
  return readFileSync(join(SAMPLES_DIR, name), "utf-8")
}

// Build a File-like object from a string or byte array. The parser only needs
// `.size`, `.name`, and `.arrayBuffer()` — Node's global File provides all.
function makeFile(content, name) {
  const data = typeof content === "string" ? content : content
  return new File([data], name)
}

const parser = new DmarcReportParser()

test("parses a healthy all-pass report (p=reject)", async () => {
  const { report, summary } = await parser.parse(makeFile(readSample("google-all-pass.xml"), "google-all-pass.xml"))

  assert.equal(summary.reporterOrg, "google.com")
  assert.equal(summary.reportedDomain, "example.com")
  assert.equal(summary.totalMessages, 175) // 128 + 47
  assert.equal(summary.passRate, 100)
  assert.deepEqual(summary.spf, { pass: 175, fail: 0 })
  assert.deepEqual(summary.dkim, { pass: 175, fail: 0 })
  assert.deepEqual(summary.disposition, { none: 175, quarantine: 0, reject: 0 })
  assert.equal(summary.policyPublished.p, "reject")
  assert.equal(summary.policyPublished.sp, "reject")
  assert.equal(summary.policyPublished.pct, 100)
  assert.equal(report.records.length, 2)
})

test("computes a mixed pass rate and DKIM-only alignment (p=quarantine)", async () => {
  const { summary } = await parser.parse(makeFile(readSample("microsoft-mixed.xml"), "microsoft-mixed.xml"))

  // 80 pass + 5 DKIM-only pass = 85 / 100
  assert.equal(summary.totalMessages, 100)
  assert.equal(summary.passRate, 85)
  assert.deepEqual(summary.disposition, { none: 85, quarantine: 15, reject: 0 })
  // SPF failed for the forwarded 5, DKIM passed for it.
  assert.deepEqual(summary.spf, { pass: 80, fail: 20 })
  assert.deepEqual(summary.dkim, { pass: 85, fail: 15 })
})

test("flags a spoofing source under a monitoring policy (p=none)", async () => {
  const { summary } = await parser.parse(makeFile(readSample("yahoo-spoofing.xml"), "yahoo-spoofing.xml"))

  assert.equal(summary.passRate, 40) // only the 40 legit messages pass
  // Even the failing 60 are disposition=none, because the policy is none.
  assert.deepEqual(summary.disposition, { none: 100, quarantine: 0, reject: 0 })
  assert.equal(summary.policyPublished.p, "none")

  const topSource = summary.topSources[0]
  assert.equal(topSource.ip, "203.0.113.99")
  assert.equal(topSource.count, 60)
  assert.equal(topSource.fail, 60)
})

test("reads RFC 9990 policy fields (np, testing, discovery_method) and mixed dispositions", async () => {
  const { summary } = await parser.parse(makeFile(readSample("enterprise-rfc9990.xml"), "enterprise-rfc9990.xml"))

  assert.equal(summary.totalMessages, 600)
  assert.equal(summary.passRate, 58.3) // 350 / 600
  assert.deepEqual(summary.disposition, { none: 350, quarantine: 50, reject: 200 })

  const pp = summary.policyPublished
  assert.equal(pp.adkim, "s")
  assert.equal(pp.aspf, "s")
  assert.equal(pp.np, "quarantine")
  assert.equal(pp.testing, "y")
  assert.equal(pp.discoveryMethod, "treewalk")
  // pct is absent in this report and must not be fabricated (RFC 9990 removed it).
  assert.equal(pp.pct, null)
})

test("sorts top sources by volume and caps at 10", async () => {
  const { summary } = await parser.parse(makeFile(readSample("enterprise-rfc9990.xml"), "enterprise-rfc9990.xml"))
  const counts = summary.topSources.map((s) => s.count)
  assert.deepEqual(counts, [...counts].sort((a, b) => b - a))
  assert.ok(summary.topSources.length <= 10)
})

test("decompresses a gzip-wrapped report", async () => {
  const xml = readSample("google-all-pass.xml")
  const gz = gzipSync(strToU8(xml))
  const { summary } = await parser.parse(makeFile(gz, "report.xml.gz"))
  assert.equal(summary.totalMessages, 175)
})

test("decompresses a zip-wrapped report", async () => {
  const xml = readSample("microsoft-mixed.xml")
  const zip = zipSync({ "report.xml": strToU8(xml) })
  const { summary } = await parser.parse(makeFile(zip, "report.zip"))
  assert.equal(summary.totalMessages, 100)
})

test("sniffs a gzip stream even when the filename lies", async () => {
  const xml = readSample("google-all-pass.xml")
  const gz = gzipSync(strToU8(xml))
  const { summary } = await parser.parse(makeFile(gz, "report.xml")) // wrong extension
  assert.equal(summary.totalMessages, 175)
})

test("rejects a file over the size limit", async () => {
  const tiny = new DmarcReportParser({ maxFileSize: 10 })
  await assert.rejects(
    () => tiny.parse(makeFile(readSample("google-all-pass.xml"), "big.xml")),
    /too large/i
  )
})

test("rejects non-DMARC XML", async () => {
  await assert.rejects(
    () => parser.parse(makeFile("<?xml version=\"1.0\"?><note><body>hi</body></note>", "note.xml")),
    /does not appear to be a DMARC/i
  )
})

test("rejects malformed XML", async () => {
  await assert.rejects(
    () => parser.parse(makeFile("<feedback><unclosed>", "broken.xml")),
    /invalid xml|does not appear/i
  )
})

test("rejects an unsupported binary blob", async () => {
  const junk = new Uint8Array([0x00, 0x01, 0x02, 0x03, 0x04])
  await assert.rejects(
    () => parser.parse(makeFile(junk, "mystery.bin")),
    /unsupported file format/i
  )
})

test("rejects a zip with no XML inside", async () => {
  const zip = zipSync({ "readme.txt": strToU8("not a report") })
  await assert.rejects(
    () => parser.parse(makeFile(zip, "report.zip")),
    /no xml file found/i
  )
})

test("honors custom translations for error messages", async () => {
  const fr = new DmarcReportParser({
    translations: { errors: { not_dmarc_report: "Ce n'est pas un rapport DMARC" } }
  })
  await assert.rejects(
    () => fr.parse(makeFile("<?xml version=\"1.0\"?><other/>", "x.xml")),
    /Ce n'est pas un rapport DMARC/
  )
})
