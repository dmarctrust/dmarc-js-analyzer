# dmarc-js-analyzer

A tiny, dependency-light DMARC aggregate (RUA) report parser and analyzer that runs **entirely in the browser**. Drop in an `.xml`, `.xml.gz`, or `.zip` report and get a readable summary: pass rate, SPF and DKIM results, published policy, dispositions, and your top sending sources.

No server. No upload. The report never leaves the visitor's machine.

**▶ Live demo: [dmarctrust.github.io/dmarc-js-analyzer](https://dmarctrust.github.io/dmarc-js-analyzer/)**

This is the same parser that powers the free [DMARC report analyzer](https://www.dmarctrust.com/dmarc-report-analyzer) at **[DMARCTrust.com](https://www.dmarctrust.com)**, extracted and open-sourced so you can run it on your own infrastructure, learn from it, or build on it.

Built and maintained by **Florian Le Goff** ([DMARCTrust.com](https://www.dmarctrust.com)).

## Try it

- **Hosted demo:** [dmarctrust.github.io/dmarc-js-analyzer](https://dmarctrust.github.io/dmarc-js-analyzer/) (GitHub Pages). Or open `index.html` on any static host.
- **Locally:** serve the folder (see [Run the demo locally](#run-the-demo-locally)) and open it in any modern browser.

The demo ships with four forged sample reports so you can click around without finding a real report first.

## What it does

For each DMARC aggregate report, the parser produces:

- **Volume and pass rate** across all message rows.
- **SPF and DKIM** pass/fail counts (from the report's evaluated policy results).
- **Dispositions** applied by the receiver: `none`, `quarantine`, `reject`.
- **Published policy**: `p`, `sp`, `np`, `pct`, `adkim`, `aspf`, plus the RFC 9990 additions `testing` and `discovery_method`.
- **Top sending sources** ranked by volume, with per-IP pass/fail and what kept them aligned (SPF, DKIM, or both).
- The reporting organization, the reported domain, and the report's date range.

It reads the report. It does not modify your DNS or send anything anywhere.

## RFC compatibility

This version targets the DMARC aggregate report format as published by both the original and current specifications:

| RFC | Title | How this parser relates |
| --- | --- | --- |
| **RFC 7489** | DMARC (2015, now obsoleted) | Defines the original aggregate report XML (`<feedback>`) schema this parser reads. |
| **RFC 9990** | DMARC Aggregate Reporting (DMARCbis, May 2026) | Supported. The parser reads the updated `policy_published` fields: it surfaces `np`, `testing`, and `discovery_method`, and treats `pct` as optional (RFC 9990 removed it, so the parser only shows `pct` when a legacy report still carries it, and never fabricates a default). |
| **RFC 9989** | DMARC core (DMARCbis) | Context only. Defines the policy semantics; this tool reports what a receiver already evaluated, it does not re-run alignment. |

**Out of scope:** DMARC *failure* reports (RFC 9991, formerly "forensic" reports) use a different, per-message format and are not parsed here. This tool handles aggregate (RUA) reports only.

Both the relaxed and strict alignment modes are understood, and reports from any conforming reporter (Google, Microsoft, Yahoo, and others) parse the same way because the format is standardized.

## Use it in your own project

The parser is a plain ES module with one public class.

```js
import { DmarcReportParser } from "./src/dmarc_report_parser.js"

const parser = new DmarcReportParser()

// `file` is a File/Blob from <input type="file"> or a drag-and-drop event.
const { report, summary, fileName } = await parser.parse(file)

console.log(summary.passRate)        // e.g. 85
console.log(summary.topSources[0])   // { ip, count, pass, fail, spfPass, dkimPass }
```

### Constructor options

```js
new DmarcReportParser({
  maxFileSize: 10 * 1024 * 1024,   // default 10 MB; throws if exceeded
  translations: { /* optional */ } // override the built-in English error strings
})
```

To localize error messages, pass a nested object matching the keys in `_getFallback` (for example `{ errors: { not_dmarc_report: "..." } }`).

### What `parse()` returns

- **`report`** — the faithfully extracted structure: `{ metadata, policy, records }`. `records` is one entry per `<record>` with its `sourceIp`, `count`, `policyEvaluated`, `identifiers`, and `authResults`.
- **`summary`** — the rolled-up numbers the UI renders (totals, pass rate, SPF/DKIM counts, dispositions, `topSources`, `dateRange`, `reporterOrg`, `reportedDomain`, `policyPublished`).
- **`fileName`** — the original file name.

On any problem (too large, unsupported format, corrupt archive, invalid XML, not a DMARC report), `parse()` throws an `Error` with a human-readable, translatable message.

### Supported inputs

| Input | Detected by |
| --- | --- |
| `.xml` | extension, or an XML/`<feedback>` prefix |
| `.xml.gz` / `.gz` | extension, or gzip magic bytes (`1f 8b`) |
| `.zip` | extension, or zip magic bytes (`50 4b`); the first `.xml` inside is used |

Magic-byte sniffing means a correctly-formatted report with the wrong extension still parses.

### The one dependency

Decompression of `.gz` and `.zip` is delegated to [fflate](https://github.com/101arrowz/fflate) (MIT). For zero-build, offline browser use, a copy is vendored at `src/vendor/fflate.js` and wired up through an [import map](https://developer.mozilla.org/en-US/docs/Web/HTML/Element/script/type/importmap) in `index.html`:

```html
<script type="importmap">
{ "imports": { "fflate": "./src/vendor/fflate.js" } }
</script>
```

Because the parser imports the bare specifier `"fflate"`, the exact same source file works unchanged in a bundled or import-mapped application (the DMARCTrust app resolves `"fflate"` through its own import map). That keeps this repo and its upstream a single edit apart.

## Run the demo locally

ES modules need to be served over HTTP (opening `index.html` with `file://` will not work because of module and `fetch` restrictions). Any static server does:

```bash
# Python
python3 -m http.server 8000

# or Node
npx serve .
```

Then open `http://localhost:8000`.

## Host it on your own infrastructure

Everything here is static. To self-host, copy the whole folder behind any web server (nginx, Apache, Caddy, S3, GitHub Pages, an internal share). No build step, no Node runtime, no outbound calls. The only files the browser needs at runtime are `index.html`, `src/`, and `samples/`.

Because parsing happens in the visitor's browser, you can serve this on a locked-down internal host and analysts can read reports without those reports ever touching your servers.

## Project structure

```
dmarc-js-analyzer/
├── index.html                  # The standalone demo UI (vanilla HTML/CSS/JS)
├── src/
│   ├── dmarc_report_parser.js  # The parser. The piece you reuse.
│   ├── demo.js                 # Demo glue: drag & drop, render the summary
│   └── vendor/
│       └── fflate.js           # Vendored fflate (MIT), for offline decompression
├── samples/                    # Forged sample reports (also used by tests)
├── test/
│   └── dmarc_report_parser.test.js
├── package.json
├── LICENSE                     # MIT
└── README.md
```

## Development and tests

The parser is browser code, so the tests run it against a real DOM ([jsdom](https://github.com/jsdom/jsdom)) under Node's built-in test runner. The only dev dependency is jsdom; `fflate` is the single runtime dependency.

```bash
npm install   # pulls fflate + jsdom (test-only)
npm test
```

The suite covers the happy paths (all-pass, mixed, spoofing-under-`p=none`, and an enforced report exercising the RFC 9990 `np`/`testing`/`discovery_method` fields), gzip and zip decompression, magic-byte sniffing, and the rejection cases (oversize, non-DMARC XML, malformed XML, unknown binary, zip-without-XML). The sample reports in `samples/` are synthetic. The IPs, report IDs, and domains are not real.

## Contributing

Issues and pull requests are welcome. A few notes:

- `src/dmarc_report_parser.js` is intentionally kept close to the version running in production at DMARCTrust.com, so fixes here can flow upstream and back. Please keep its public shape (`new DmarcReportParser(options)`, `await parse(file)` → `{ report, summary, fileName }`) stable.
- Add a test for any parsing change. If you have a report shape that does not parse correctly, a forged, anonymized sample plus a failing test is the best possible bug report.
- Keep the demo dependency-free.

## Privacy

Reports are parsed locally in the browser using the built-in `DOMParser` and in-memory decompression. Nothing is uploaded, logged, or sent to any third party by this tool.

## License

[MIT](./LICENSE) © Florian Le Goff. The vendored fflate copy is also MIT licensed (© Arjun Barrett).

---

Made by the team behind **[DMARCTrust.com](https://www.dmarctrust.com)**: DMARC monitoring, report analysis, and DNS alerting for people who want their email authenticated and their domain protected. If you find this useful and want every report for your domains analyzed automatically, [give DMARCTrust a try](https://www.dmarctrust.com/dmarc-report-analyzer).
