// dmarc-js-analyzer — DmarcReportParser
//
// A dependency-light, browser-native parser for DMARC aggregate (RUA) reports.
// This is the exact parser that powers the free DMARC report analyzer at
// https://www.dmarctrust.com/dmarc-report-analyzer — extracted here so anyone
// can run it on their own infrastructure.
//
// Author: Florian Le Goff <https://www.dmarctrust.com>
// License: MIT
//
// Design notes
// ------------
// * No runtime parsing dependency beyond the browser's built-in `DOMParser`.
// * `fflate` is used only to decompress `.gz` / `.zip` containers. In the
//   browser it is resolved through the import map in index.html (vendored
//   locally in src/vendor/fflate.js); under Node it resolves from the package
//   dependency. Either way the import specifier is the bare name "fflate", so
//   this file is a drop-in for a bundled/import-mapped app too.
// * Everything is synchronous CPU work once the bytes are in memory — a single
//   report parses in well under a millisecond.
//
// Usage
// -----
//   import { DmarcReportParser } from "./src/dmarc_report_parser.js"
//   const parser = new DmarcReportParser()
//   const { report, summary, fileName } = await parser.parse(file)
//
// `file` is any Blob/File-like object exposing `.size`, `.name`, and
// `.arrayBuffer()` (the standard File from <input type="file"> or drag & drop).

import { gunzipSync, unzipSync, strFromU8 } from "fflate"

const GZIP_MAGIC = [0x1F, 0x8B]
const ZIP_MAGIC = [0x50, 0x4B]

export class DmarcReportParser {
  constructor(options = {}) {
    this.translations = options.translations || {}
    this.maxFileSize = options.maxFileSize || 10 * 1024 * 1024
  }

  // Parse a File/Blob into a structured `report` plus a pre-computed `summary`.
  // Throws an Error (with a human-readable, translatable message) on any
  // unsupported, corrupt, or non-DMARC input.
  async parse(file) {
    if (file.size > this.maxFileSize) {
      throw new Error(this._t("errors.file_too_large"))
    }

    const buffer = await file.arrayBuffer()
    const bytes = new Uint8Array(buffer)
    const xmlString = await this._extractXml(bytes, file.name)
    const report = this._parseXml(xmlString)
    const summary = this._buildSummary(report)

    return { report, summary, fileName: file.name }
  }

  // Decide how to turn the raw bytes into an XML string. We trust the filename
  // extension first, then fall back to magic-byte sniffing so a mislabeled
  // file (e.g. a gzip stream named ".xml") still works.
  async _extractXml(bytes, fileName) {
    const isGzip = bytes[0] === GZIP_MAGIC[0] && bytes[1] === GZIP_MAGIC[1]
    const isZip = bytes[0] === ZIP_MAGIC[0] && bytes[1] === ZIP_MAGIC[1]

    if (fileName.endsWith(".xml.gz") || fileName.endsWith(".gz") || isGzip) {
      return this._decompressGzip(bytes)
    }

    if (fileName.endsWith(".zip") || isZip) {
      return this._decompressZip(bytes)
    }

    if (fileName.endsWith(".xml")) {
      return new TextDecoder("utf-8").decode(bytes)
    }

    if (isGzip) {
      return this._decompressGzip(bytes)
    }
    if (isZip) {
      return this._decompressZip(bytes)
    }

    const text = new TextDecoder("utf-8").decode(bytes)
    if (text.trim().startsWith("<?xml") || text.trim().startsWith("<feedback")) {
      return text
    }

    throw new Error(this._t("errors.unsupported_format"))
  }

  _decompressGzip(bytes) {
    try {
      const decompressed = gunzipSync(bytes)
      return strFromU8(decompressed)
    } catch (e) {
      throw new Error(this._t("errors.decompress_failed"))
    }
  }

  _decompressZip(bytes) {
    try {
      const unzipped = unzipSync(bytes)
      const fileNames = Object.keys(unzipped)
      const xmlFile = fileNames.find(name => name.endsWith(".xml"))

      if (!xmlFile) {
        throw new Error(this._t("errors.no_xml_in_zip"))
      }

      return strFromU8(unzipped[xmlFile])
    } catch (e) {
      if (e.message.includes(this._t("errors.no_xml_in_zip"))) {
        throw e
      }
      throw new Error(this._t("errors.decompress_failed"))
    }
  }

  _parseXml(xmlString) {
    const parser = new DOMParser()
    const doc = parser.parseFromString(xmlString, "text/xml")

    const parseError = doc.querySelector("parsererror")
    if (parseError) {
      throw new Error(this._t("errors.invalid_xml"))
    }

    const feedback = doc.querySelector("feedback")
    if (!feedback) {
      throw new Error(this._t("errors.not_dmarc_report"))
    }

    return this._extractReport(feedback)
  }

  // Turn the <feedback> element into a plain object matching the RFC 7489 /
  // RFC 9990 aggregate report schema (report_metadata, policy_published,
  // record*).
  _extractReport(feedback) {
    const metadata = this._extractMetadata(feedback)
    const policy = this._extractPolicy(feedback)
    const records = this._extractRecords(feedback)

    return { metadata, policy, records }
  }

  _extractMetadata(feedback) {
    const rm = feedback.querySelector("report_metadata")
    if (!rm) return {}

    const dateRange = rm.querySelector("date_range")
    return {
      orgName: this._getText(rm, "org_name"),
      email: this._getText(rm, "email"),
      reportId: this._getText(rm, "report_id"),
      extraContactInfo: this._getText(rm, "extra_contact_info"),
      dateRange: dateRange ? {
        begin: parseInt(this._getText(dateRange, "begin") || "0", 10),
        end: parseInt(this._getText(dateRange, "end") || "0", 10)
      } : null
    }
  }

  _extractPolicy(feedback) {
    const pp = feedback.querySelector("policy_published")
    if (!pp) return {}

    // pct was removed from PolicyPublishedType in RFC 9990 — only report it
    // when the (legacy) report actually carries it, never a fabricated default.
    const pctText = this._getText(pp, "pct")

    return {
      domain: this._getText(pp, "domain"),
      adkim: this._getText(pp, "adkim"),
      aspf: this._getText(pp, "aspf"),
      p: this._getText(pp, "p"),
      sp: this._getText(pp, "sp"),
      np: this._getText(pp, "np"),
      pct: pctText === null ? null : parseInt(pctText, 10),
      fo: this._getText(pp, "fo"),
      testing: this._getText(pp, "testing"),
      discoveryMethod: this._getText(pp, "discovery_method")
    }
  }

  _extractRecords(feedback) {
    const recordElements = feedback.querySelectorAll("record")
    const records = []

    for (const rec of recordElements) {
      const row = rec.querySelector("row")
      const identifiers = rec.querySelector("identifiers")
      const authResults = rec.querySelector("auth_results")

      const policyEvaluated = row ? row.querySelector("policy_evaluated") : null

      records.push({
        sourceIp: this._getText(row, "source_ip"),
        count: parseInt(this._getText(row, "count") || "0", 10),
        policyEvaluated: policyEvaluated ? {
          disposition: this._getText(policyEvaluated, "disposition"),
          dkim: this._getText(policyEvaluated, "dkim"),
          spf: this._getText(policyEvaluated, "spf")
        } : null,
        identifiers: identifiers ? {
          headerFrom: this._getText(identifiers, "header_from"),
          envelopeFrom: this._getText(identifiers, "envelope_from"),
          envelopeTo: this._getText(identifiers, "envelope_to")
        } : null,
        authResults: authResults ? {
          dkim: this._extractAuthResultItems(authResults, "dkim"),
          spf: this._extractAuthResultItems(authResults, "spf")
        } : null
      })
    }

    return records
  }

  _extractAuthResultItems(authResults, type) {
    const items = authResults.querySelectorAll(type)
    return Array.from(items).map(item => ({
      domain: this._getText(item, "domain"),
      result: this._getText(item, "result"),
      selector: this._getText(item, "selector"),
      scope: this._getText(item, "scope")
    }))
  }

  // Read the trimmed text of a *direct* child element. The `:scope >` guard
  // matters: an aggregate report nests <domain> inside both <policy_published>
  // and each <auth_results> entry, so a loose descendant query would grab the
  // wrong one.
  _getText(parent, tagName) {
    if (!parent) return null
    const el = parent.querySelector(`:scope > ${tagName}`)
    return el ? el.textContent?.trim() || null : null
  }

  // Roll the per-record rows up into the aggregate numbers the UI shows.
  // DMARC "passes" when SPF *or* DKIM passes AND aligns — in an aggregate
  // report the <policy_evaluated> element already carries that aligned verdict,
  // so we read it directly rather than re-deriving alignment.
  _buildSummary(report) {
    const { metadata, policy, records } = report

    let totalMessages = 0
    let dmarcPass = 0
    let dmarcFail = 0
    let dispositionNone = 0
    let dispositionQuarantine = 0
    let dispositionReject = 0
    let spfPassCount = 0
    let spfFailCount = 0
    let dkimPassCount = 0
    let dkimFailCount = 0

    const sourceIpStats = new Map()

    for (const rec of records) {
      const count = rec.count || 1
      totalMessages += count

      const pe = rec.policyEvaluated
      if (pe) {
        const spfPass = pe.spf === "pass"
        const dkimPass = pe.dkim === "pass"
        const dmarcPassed = spfPass || dkimPass

        if (dmarcPassed) {
          dmarcPass += count
        } else {
          dmarcFail += count
        }

        if (spfPass) spfPassCount += count
        else spfFailCount += count

        if (dkimPass) dkimPassCount += count
        else dkimFailCount += count

        switch (pe.disposition) {
          case "none":
            dispositionNone += count
            break
          case "quarantine":
            dispositionQuarantine += count
            break
          case "reject":
            dispositionReject += count
            break
        }
      }

      if (rec.sourceIp) {
        const existing = sourceIpStats.get(rec.sourceIp) || {
          ip: rec.sourceIp,
          count: 0,
          pass: 0,
          fail: 0,
          spfPass: 0,
          dkimPass: 0
        }
        existing.count += count
        if (rec.policyEvaluated) {
          const passed = rec.policyEvaluated.spf === "pass" || rec.policyEvaluated.dkim === "pass"
          if (passed) existing.pass += count
          else existing.fail += count
          if (rec.policyEvaluated.spf === "pass") existing.spfPass += count
          if (rec.policyEvaluated.dkim === "pass") existing.dkimPass += count
        }
        sourceIpStats.set(rec.sourceIp, existing)
      }
    }

    const topSources = Array.from(sourceIpStats.values())
      .sort((a, b) => b.count - a.count)
      .slice(0, 10)

    const passRate = totalMessages > 0 ? ((dmarcPass / totalMessages) * 100).toFixed(1) : "0.0"

    return {
      totalMessages,
      dmarcPass,
      dmarcFail,
      passRate: parseFloat(passRate),
      spf: { pass: spfPassCount, fail: spfFailCount },
      dkim: { pass: dkimPassCount, fail: dkimFailCount },
      disposition: {
        none: dispositionNone,
        quarantine: dispositionQuarantine,
        reject: dispositionReject
      },
      topSources,
      dateRange: metadata.dateRange ? {
        begin: new Date(metadata.dateRange.begin * 1000),
        end: new Date(metadata.dateRange.end * 1000)
      } : null,
      reporterOrg: metadata.orgName,
      reportedDomain: policy.domain,
      policyPublished: {
        p: policy.p,
        sp: policy.sp,
        np: policy.np,
        pct: policy.pct,
        adkim: policy.adkim,
        aspf: policy.aspf,
        testing: policy.testing,
        discoveryMethod: policy.discoveryMethod
      }
    }
  }

  // Tiny i18n helper: look up a dotted key in the optional `translations`
  // object, falling back to the built-in English string. Pass your own
  // `translations` to the constructor to localize error messages.
  _t(key) {
    const keys = key.split(".")
    let value = this.translations
    for (const k of keys) {
      if (value && typeof value === "object" && k in value) {
        value = value[k]
      } else {
        return this._getFallback(key)
      }
    }
    return value || this._getFallback(key)
  }

  _getFallback(key) {
    const fallbacks = {
      "errors.file_too_large": "File is too large (max 10MB)",
      "errors.unsupported_format": "Unsupported file format. Please upload .xml, .xml.gz, or .zip files",
      "errors.decompress_failed": "Failed to decompress file. The file may be corrupted",
      "errors.no_xml_in_zip": "No XML file found in the ZIP archive",
      "errors.invalid_xml": "Invalid XML content",
      "errors.not_dmarc_report": "This does not appear to be a DMARC aggregate report"
    }
    return fallbacks[key] || key
  }
}
