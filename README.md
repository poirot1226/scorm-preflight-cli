# scorm-preflight-cli

Zero-dependency CLI to validate **SCORM 1.2** and **SCORM 2004** `.zip` packages before uploading to Moodle, TalentLMS, Cornerstone, Workday Learning, or SCORM Cloud.

Need an interactive browser-based CMI runtime sandbox or a shareable no-login audit report URL to forward to your LMS administrator? Use the free online validator at [https://scormship.com/scorm-checker](https://scormship.com/scorm-checker) (same 9-check ruleset, no signup required).

Looking to turn compliance SOPs, PDFs, or PowerPoint decks into SCORM 1.2 / 2004 packages? [ScormShip](https://scormship.com/compatibility) exports both **Offline Self-Contained ZIPs** (zero outbound learner telemetry) and **10.6 KB Dynamic SCORM Live Sync shells** from the same workspace.

## Why Pre-Flight Validate SCORM Packages?

Most LMS upload rejections come from subtle packaging bugs rather than course content:

- `imsmanifest.xml` nested inside a parent folder instead of sitting at the ZIP root
- Windows backslashes (`\`) or unsafe `../` paths inside the archive
- SCORM 1.2 (`adlcp:scormtype`) vs. SCORM 2004 (`adlcp:scormType`) attribute casing & ADL namespace mismatches
- Missing files referenced in `<resources>`
- Missing `LMSInitialize`/`LMSCommit` (SCORM 1.2) or `API_1484_11`/`Initialize` (SCORM 2004) runtime hooks
- Unhandled 4,096-byte `cmi.suspend_data` truncation limits in SCORM 1.2
- Missing `imsss:deliveryControls` in SCORM 2004 causing LMS auto-complete on launch

## Quick Start

Requires Node.js 18+ (zero external npm dependencies):

```bash
npx scorm-preflight-cli ./my-compliance-course.zip
```

Or run JSON output inside CI/CD pipelines (exits with code `1` on critical failure):

```bash
scorm-preflight ./my-compliance-course.zip --json
```

## Checks Included

1. **ZIP Archive Integrity** (validates EOCD & Central Directory without third-party ZIP parsers)
2. **Relative POSIX Paths Only** (catches Windows `\` or path traversal)
3. **Root `imsmanifest.xml` Present** (detects nested folder packing bugs)
4. **XML Well-Formedness**
5. **SCORM Schema & ADL Namespaces** (`1.2` vs `2004`)
6. **Organizations & Launchable Item Tree**
7. **Launchable SCO Resource Attribute** (`adlcp:scormtype` vs `adlcp:scormType`)
8. **All Manifest Referenced Files Exist**
9. **LMS Runtime API Bridge & 4KB `suspend_data` / `deliveryControls` Guards** (automatically marks runtime checks `[N/A]` for valid static Content Packaging ZIPs that do not invoke LMS scoring APIs, while failing broken or mismatched interactive runtime scripts)

## License

MIT — built by [ScormShip](https://scormship.com).
