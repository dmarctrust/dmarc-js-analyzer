// dmarc-js-analyzer — demo UI
//
// A small, dependency-free vanilla-JS layer that drives index.html with the
// DmarcReportParser. It mirrors what the production Stimulus controller at
// DMARCTrust.com does (drag & drop, parse, render a summary), minus the
// framework. Read this as a worked example of consuming the parser.
//
// Author: Florian Le Goff <https://www.dmarctrust.com> · MIT licensed.

import { DmarcReportParser } from "./dmarc_report_parser.js"

const parser = new DmarcReportParser()

const el = (id) => document.getElementById(id)
const dropzone = el("dropzone")
const fileInput = el("file-input")
const statusEl = el("status")
const errorEl = el("error")
const resultsEl = el("results")

// --- File intake -----------------------------------------------------------

dropzone.addEventListener("click", (e) => {
  if (e.target === fileInput) return
  fileInput.click()
})

fileInput.addEventListener("change", (e) => {
  const file = e.target.files?.[0]
  if (file) processFile(file)
  e.target.value = ""
})

dropzone.addEventListener("dragover", (e) => {
  e.preventDefault()
  dropzone.classList.add("dragover")
})

dropzone.addEventListener("dragleave", (e) => {
  e.preventDefault()
  dropzone.classList.remove("dragover")
})

dropzone.addEventListener("drop", (e) => {
  e.preventDefault()
  dropzone.classList.remove("dragover")
  const file = e.dataTransfer?.files?.[0]
  if (file) processFile(file)
})

el("reset").addEventListener("click", () => {
  resultsEl.classList.add("hidden")
  errorEl.classList.add("hidden")
  statusEl.textContent = ""
})

// Sample report buttons: fetch a bundled file and feed it through the exact
// same path a user-supplied file takes.
document.querySelectorAll(".samples button").forEach((button) => {
  button.addEventListener("click", async () => {
    const name = button.dataset.sample
    setStatus(true, `Loading sample ${name}…`)
    try {
      const response = await fetch(`./samples/${name}`)
      if (!response.ok) throw new Error(`Could not load sample (${response.status})`)
      const blob = await response.blob()
      const file = new File([blob], name, { type: "application/xml" })
      processFile(file)
    } catch (error) {
      showError(error.message)
    }
  })
})

// --- Parse + render ---------------------------------------------------------

async function processFile(file) {
  setStatus(true, "Analyzing report…")
  errorEl.classList.add("hidden")
  resultsEl.classList.add("hidden")

  try {
    const { summary } = await parser.parse(file)
    renderResults(summary)
    resultsEl.classList.remove("hidden")
    setStatus(false, `Analyzed ${file.name}`)
  } catch (error) {
    showError(error.message)
  }
}

function renderResults(summary) {
  el("total-messages").textContent = summary.totalMessages.toLocaleString()
  el("pass-rate").textContent = `${summary.passRate}%`

  const bar = el("pass-rate-bar")
  bar.className = "bar " + (summary.passRate >= 90 ? "bar-green" : summary.passRate >= 70 ? "bar-yellow" : "bar-red")
  bar.querySelector("span").style.width = `${summary.passRate}%`

  el("spf-pass").textContent = summary.spf.pass.toLocaleString()
  el("spf-fail").textContent = summary.spf.fail.toLocaleString()
  el("dkim-pass").textContent = summary.dkim.pass.toLocaleString()
  el("dkim-fail").textContent = summary.dkim.fail.toLocaleString()

  el("disp-none").textContent = summary.disposition.none.toLocaleString()
  el("disp-quarantine").textContent = summary.disposition.quarantine.toLocaleString()
  el("disp-reject").textContent = summary.disposition.reject.toLocaleString()

  el("reporter-org").textContent = summary.reporterOrg || "Unknown"
  el("reported-domain").textContent = summary.reportedDomain || "Unknown"

  if (summary.dateRange) {
    const opts = { year: "numeric", month: "short", day: "numeric" }
    const begin = summary.dateRange.begin.toLocaleDateString(undefined, opts)
    const end = summary.dateRange.end.toLocaleDateString(undefined, opts)
    el("report-period").textContent = `${begin} – ${end}`
  } else {
    el("report-period").textContent = "—"
  }

  const pp = summary.policyPublished
  el("policy-p").textContent = formatPolicy(pp.p)
  el("policy-sp").textContent = formatPolicy(pp.sp)
  el("policy-adkim").textContent = formatAlignment(pp.adkim)
  el("policy-aspf").textContent = formatAlignment(pp.aspf)

  // RFC 9990 / legacy fields: only show the row when the report carries it.
  toggleRow("policy-np-row", "policy-np", pp.np ? formatPolicy(pp.np) : null)
  toggleRow("policy-pct-row", "policy-pct", pp.pct != null ? `${pp.pct}%` : null)
  toggleRow("policy-testing-row", "policy-testing", pp.testing ? formatTesting(pp.testing) : null)
  toggleRow("policy-discovery-row", "policy-discovery", pp.discoveryMethod ? formatDiscovery(pp.discoveryMethod) : null)

  renderTopSources(summary.topSources)
  renderCta(summary.reportedDomain)
}

function renderTopSources(sources) {
  const tbody = el("top-sources")
  tbody.innerHTML = ""

  if (sources.length === 0) {
    tbody.innerHTML = `<tr><td colspan="5" style="text-align:center;color:rgba(63,68,75,.6)">No sending sources found</td></tr>`
    return
  }

  for (const source of sources) {
    const aligned = [source.spfPass > 0 ? "SPF" : null, source.dkimPass > 0 ? "DKIM" : null].filter(Boolean).join(" / ") || "—"
    const row = document.createElement("tr")
    row.innerHTML = `
      <td class="ip">${escapeHtml(source.ip)}</td>
      <td class="num">${source.count.toLocaleString()}</td>
      <td class="num ${source.pass > 0 ? "pass" : ""}">${source.pass.toLocaleString()}</td>
      <td class="num ${source.fail > 0 ? "fail" : ""}">${source.fail.toLocaleString()}</td>
      <td class="num">${aligned}</td>
    `
    tbody.appendChild(row)
  }
}

function renderCta(domain) {
  const headline = el("cta-headline")
  const link = el("cta-link")
  if (domain) {
    headline.textContent = `Want every report for ${domain} analyzed automatically?`
    link.href = `https://www.dmarctrust.com/dmarc-report-analyzer?domain=${encodeURIComponent(domain)}`
  } else {
    headline.textContent = "Want every DMARC report analyzed automatically?"
    link.href = "https://www.dmarctrust.com/dmarc-report-analyzer"
  }
}

// --- Formatting helpers -----------------------------------------------------

function formatPolicy(p) {
  return { none: "None (monitor only)", quarantine: "Quarantine", reject: "Reject" }[p] || p || "—"
}

function formatAlignment(a) {
  return { r: "Relaxed", s: "Strict" }[a] || a || "Relaxed"
}

function formatTesting(t) {
  return { y: "Yes (test mode)", n: "No" }[t] || t
}

function formatDiscovery(method) {
  return { psl: "Public suffix list", treewalk: "Tree walk" }[method] || method
}

function toggleRow(rowId, valueId, value) {
  const row = el(rowId)
  if (value === null) {
    row.classList.add("hidden")
  } else {
    row.classList.remove("hidden")
    el(valueId).textContent = value
  }
}

function escapeHtml(str) {
  if (!str) return ""
  return str
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#039;")
}

// --- Status / error ---------------------------------------------------------

function setStatus(busy, message) {
  statusEl.innerHTML = busy ? `<span class="spinner"></span>${escapeHtml(message)}` : escapeHtml(message)
}

function showError(message) {
  errorEl.textContent = message
  errorEl.classList.remove("hidden")
  resultsEl.classList.add("hidden")
  statusEl.textContent = ""
}
