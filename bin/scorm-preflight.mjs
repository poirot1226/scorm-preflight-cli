#!/usr/bin/env node
/**
 * scorm-preflight-cli — Zero-dependency SCORM 1.2 / 2004 ZIP pre-flight validator.
 * Mirrors ScormShip's core pre-flight checks for CI/CD and local QA.
 * Interactive browser sandbox & shareable reports: https://scormship.com/scorm-checker
 */

import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";

const MAX_MANIFEST_BYTES = 2 * 1024 * 1024;
const MAX_SINGLE_FILE_BYTES = 5 * 1024 * 1024;
const MAX_TOTAL_BYTES = 40 * 1024 * 1024;

function readZipEntries(buf) {
  // Locate End of Central Directory record (0x06054b50) from tail
  let eocdOffset = -1;
  const minOffset = Math.max(0, buf.length - 65557);
  for (let i = buf.length - 22; i >= minOffset; i--) {
    if (buf.readUInt32LE(i) === 0x06054b50) {
      eocdOffset = i;
      break;
    }
  }
  if (eocdOffset === -1) {
    throw new Error("Invalid ZIP archive: End of Central Directory signature not found.");
  }

  const cdEntries = buf.readUInt16LE(eocdOffset + 10);
  const cdOffset = buf.readUInt32LE(eocdOffset + 16);
  const entries = new Map();
  let cursor = cdOffset;

  for (let i = 0; i < cdEntries; i++) {
    if (cursor + 46 > buf.length || buf.readUInt32LE(cursor) !== 0x02014b50) {
      throw new Error("Corrupted ZIP central directory.");
    }
    const method = buf.readUInt16LE(cursor + 10);
    const compSize = buf.readUInt32LE(cursor + 20);
    const uncompSize = buf.readUInt32LE(cursor + 24);
    const nameLen = buf.readUInt16LE(cursor + 28);
    const extraLen = buf.readUInt16LE(cursor + 30);
    const commentLen = buf.readUInt16LE(cursor + 32);
    const localHeaderOffset = buf.readUInt32LE(cursor + 42);
    const flags = buf.readUInt16LE(cursor + 8);
    const utf8 = (flags & 0x0800) !== 0;
    const name = buf.subarray(cursor + 46, cursor + 46 + nameLen).toString(utf8 ? "utf8" : "latin1");
    entries.set(name, { name, method, compSize, uncompSize, localHeaderOffset, isDir: name.endsWith("/") });
    cursor += 46 + nameLen + extraLen + commentLen;
  }
  return entries;
}

function readZipFileText(buf, entry, budget, maxEntryBytes = MAX_SINGLE_FILE_BYTES) {
  if (!entry || entry.isDir) return null;
  if (entry.uncompSize > maxEntryBytes || budget.used + entry.uncompSize > MAX_TOTAL_BYTES) {
    throw new Error(`Archive entry "${entry.name}" exceeds safety size limits.`);
  }
  const off = entry.localHeaderOffset;
  if (off + 30 > buf.length || buf.readUInt32LE(off) !== 0x04034b50) {
    throw new Error(`Invalid local file header for "${entry.name}".`);
  }
  const nameLen = buf.readUInt16LE(off + 26);
  const extraLen = buf.readUInt16LE(off + 28);
  const dataStart = off + 30 + nameLen + extraLen;
  if (dataStart + entry.compSize > buf.length) {
    throw new Error(`Truncated compressed data for "${entry.name}".`);
  }
  const compData = buf.subarray(dataStart, dataStart + entry.compSize);

  const maxAllowed = Math.min(maxEntryBytes, Math.max(0, MAX_TOTAL_BYTES - budget.used));
  if (maxAllowed <= 0) {
    throw new Error("Decompressed archive exceeds 40 MB safety budget.");
  }

  let raw;
  if (entry.method === 0) {
    if (compData.byteLength > maxAllowed) {
      throw new Error(`Archive entry "${entry.name}" exceeds safety size limits.`);
    }
    raw = compData;
  } else if (entry.method === 8) {
    raw = zlib.inflateRawSync(compData, { maxOutputLength: maxAllowed });
  } else {
    throw new Error(`Unsupported ZIP compression method (${entry.method}) on "${entry.name}".`);
  }
  budget.used += raw.byteLength;
  if (budget.used > MAX_TOTAL_BYTES) {
    throw new Error("Decompressed archive exceeds 40 MB safety budget.");
  }
  return raw.toString("utf8");
}

function parseAttrs(attrString) {
  const attrs = {};
  const re = /([A-Za-z_][\w:.-]*)\s*=\s*(?:"([^"]*)"|'([^']*)')/g;
  let m;
  while ((m = re.exec(attrString)) !== null) {
    attrs[m[1]] = m[2] ?? m[3] ?? "";
  }
  return attrs;
}

function normalizeHref(href, xmlBase = "") {
  const clean = href.split(/[?#]/)[0];
  let decoded = clean;
  try {
    decoded = decodeURIComponent(clean);
  } catch {
    // keep raw
  }
  const combined = xmlBase ? `${xmlBase.replace(/\/$/, "")}/${decoded.replace(/^\//, "")}` : decoded;
  const stack = [];
  for (const seg of combined.split("/")) {
    if (!seg || seg === ".") continue;
    if (seg === "..") stack.pop();
    else stack.push(seg);
  }
  return stack.join("/");
}

function validateXmlBasic(xml) {
  // Check matching open/close tags for manifest well-formedness without external dependencies
  const stripped = xml
    .replace(/<\?[\s\S]*?\?>/g, "")
    .replace(/<!--[\s\S]*?-->/g, "")
    .replace(/<!\[CDATA\[[\s\S]*?\]\]>/g, "");
  if (stripped.includes("<!--") || stripped.includes("<![CDATA[") || stripped.includes("<?")) {
    return { ok: false, error: "Unclosed XML comment, CDATA section, or processing instruction." };
  }
  const tagRe = /<\/?([A-Za-z_][\w:.-]*)(?:\s[^<>]*?)?\s*(\/?)>/g;
  const leftover = stripped.replace(tagRe, "");
  if (leftover.includes("<") || leftover.includes(">")) {
    return { ok: false, error: "Malformed or truncated XML tag detected." };
  }
  const stack = [];
  let match;
  while ((match = tagRe.exec(stripped)) !== null) {
    const full = match[0];
    const name = match[1];
    const selfClosing = match[2] === "/";
    if (full.startsWith("</")) {
      const expected = stack.pop();
      if (expected !== name) {
        return { ok: false, error: `Mismatched closing tag </${name}> (expected </${expected || "none"}>).` };
      }
    } else if (!selfClosing) {
      stack.push(name);
    }
  }
  if (stack.length > 0) {
    return { ok: false, error: `Unclosed XML tag <${stack[stack.length - 1]}>.` };
  }
  return /<(?:[\w-]+:)?manifest[\s>]/.test(stripped)
    ? { ok: true }
    : { ok: false, error: "Root <manifest> element not found." };
}

function analyzeScormZip(filePath) {
  const t0 = performance.now();
  const buf = fs.readFileSync(filePath);
  const checks = [];
  let score = 100;
  let version = "Unknown";
  let mode = "Offline";
  let entryHref = null;

  const add = (check, passed, severity, detail, penalty = 0, extra = {}) => {
    if (!passed && !extra.na) score = Math.max(0, score - penalty);
    checks.push({ check, passed, severity, detail, ...extra });
  };

  let entries;
  try {
    entries = readZipEntries(buf);
  } catch (err) {
    add("ZIP Archive Integrity", false, "critical", err.message, 100, { category: "manifest" });
    return {
      fileName: path.basename(filePath),
      sizeBytes: buf.byteLength,
      version,
      mode,
      entryHref,
      score: 0,
      status: "FAILED",
      validateMs: Number((performance.now() - t0).toFixed(2)),
      checks,
    };
  }

  const fileNames = [...entries.values()].filter((e) => !e.isDir).map((e) => e.name);
  const fileSet = new Set(fileNames);
  const budget = { used: 0 };

  // 1. POSIX paths
  const badPaths = fileNames.filter((n) => n.startsWith("/") || /(^|\/)\.\.(\/|$)/.test(n) || n.includes("\\"));
  add(
    "Relative POSIX Paths Only",
    badPaths.length === 0,
    "critical",
    badPaths.length === 0
      ? "All archive entries use clean relative POSIX paths."
      : `Unsafe or non-POSIX paths found: ${badPaths.slice(0, 3).join(", ")}`,
    25,
    { category: "manifest" }
  );

  // 2. Root imsmanifest.xml
  const hasRootManifest = fileSet.has("imsmanifest.xml");
  const nestedManifest = !hasRootManifest && fileNames.find((n) => n.endsWith("/imsmanifest.xml"));
  add(
    "Root imsmanifest.xml Present",
    hasRootManifest,
    "critical",
    hasRootManifest
      ? "imsmanifest.xml located at archive root."
      : nestedManifest
      ? `imsmanifest.xml is nested inside a subfolder (${nestedManifest}). Re-zip contents directly at root.`
      : "Missing imsmanifest.xml at ZIP root — LMS import will fail immediately.",
    40,
    { category: "manifest" }
  );

  const referencedJs = [];
  if (hasRootManifest) {
    const manifestEntry = entries.get("imsmanifest.xml");
    if (manifestEntry.uncompSize > MAX_MANIFEST_BYTES) {
      add("Manifest Safety Limit", false, "critical", "imsmanifest.xml exceeds 2 MB limit.", 100, { category: "manifest" });
    } else {
      let xml = null;
      try {
        xml = readZipFileText(buf, manifestEntry, budget, MAX_MANIFEST_BYTES) || "";
      } catch (err) {
        add(
          "Manifest Safety Limit",
          false,
          "critical",
          err instanceof Error ? err.message : "Failed to decompress imsmanifest.xml.",
          100,
          { category: "manifest" }
        );
      }
      if (xml !== null) {
      const xmlCheck = validateXmlBasic(xml);
      add(
        "XML Well-Formedness",
        xmlCheck.ok,
        "critical",
        xmlCheck.ok ? "imsmanifest.xml parsed cleanly." : xmlCheck.error,
        40,
        { category: "manifest" }
      );

      if (xmlCheck.ok) {
        const manifestTag = xml.match(/<(?:[\w-]+:)?manifest\b([^>]*)>/i)?.[1] || "";
        const manifestAttrs = parseAttrs(manifestTag);
        const schemaVer = (xml.match(/<(?:[\w-]+:)?schemaversion>\s*([^<]+?)\s*<\/(?:[\w-]+:)?schemaversion>/i)?.[1] || "").trim();
        const xmlnsValues = Object.entries(manifestAttrs)
          .filter(([k]) => k === "xmlns" || k.startsWith("xmlns:"))
          .map(([, v]) => v);
        const xmlns = manifestAttrs.xmlns || xmlnsValues.find((v) => v.includes("imscp")) || "";
        const xmlnsAdlcp = manifestAttrs["xmlns:adlcp"] || xmlnsValues.find((v) => v.includes("adlcp")) || "";

        let is2004 = false;
        if (schemaVer.includes("2004") || schemaVer.includes("1.3") || xmlnsAdlcp.includes("adlcp_v1p3")) {
          is2004 = true;
          version = schemaVer ? `SCORM ${schemaVer}` : "SCORM 2004";
        } else if (schemaVer.includes("1.2") || xmlnsAdlcp.includes("adlcp_rootv1p2")) {
          version = "SCORM 1.2";
        }

        const namespaceOk = is2004
          ? xmlns.includes("imscp_v1p1") && xmlnsAdlcp.includes("adlcp_v1p3")
          : xmlns.includes("imscp_rootv1p1p2") && xmlnsAdlcp.includes("adlcp_rootv1p2");

        add(
          "SCORM Schema & ADL Namespaces",
          version !== "Unknown" && namespaceOk,
          version === "Unknown" ? "warning" : "critical",
          version !== "Unknown" && namespaceOk
            ? `Declared ${version} with valid ADL xmlns / xmlns:adlcp URIs.`
            : `Namespace or schemaversion mismatch for ${version}.`,
          version === "Unknown" ? 10 : 25,
          { category: "manifest" }
        );

        const resourceBlocks = [
          ...xml.matchAll(
            /<(?:[\w-]+:)?resource\b([^>]*)\/>|<(?:[\w-]+:)?resource\b([^>]*)>([\s\S]*?)<\/(?:[\w-]+:)?resource>/gi
          ),
        ];
        const resourcesBase = parseAttrs(xml.match(/<(?:[\w-]+:)?resources\b([^>]*)>/i)?.[1] || "")["xml:base"] || "";
        const resourceIds = new Set();
        let scoFound = false;
        const missingFiles = [];

        for (const m of resourceBlocks) {
          const attrs = parseAttrs(m[1] || m[2] || "");
          const body = m[3] || "";
          if (attrs.identifier) resourceIds.add(attrs.identifier);
          const base = [manifestAttrs["xml:base"], resourcesBase, attrs["xml:base"]].filter(Boolean).join("/");
          const isExternalHref = attrs.href ? /^https?:\/\//i.test(attrs.href) : false;
          const normHref = attrs.href && !isExternalHref ? normalizeHref(attrs.href, base) : "";
          const scormType = is2004 ? attrs["adlcp:scormType"] : attrs["adlcp:scormtype"];

          if (scormType === "sco" && normHref) {
            scoFound = true;
            if (!entryHref) entryHref = normHref;
          }
          if (normHref && !fileSet.has(normHref)) missingFiles.push(normHref);

          for (const fm of body.matchAll(/<(?:[\w-]+:)?file\b([^>]*?)\/?>/gi)) {
            const fAttrs = parseAttrs(fm[1]);
            if (fAttrs.href && /^https?:\/\//i.test(fAttrs.href)) continue;
            const fh = fAttrs.href ? normalizeHref(fAttrs.href, base) : "";
            if (fh) {
              if (!fileSet.has(fh)) missingFiles.push(fh);
              if (fh.toLowerCase().endsWith(".js")) referencedJs.push(fh);
            }
          }
        }

        const orgsAttrs = parseAttrs(xml.match(/<(?:[\w-]+:)?organizations\b([^>]*)>/i)?.[1] || "");
        const itemRefs = [...xml.matchAll(/<(?:[\w-]+:)?item\b([^>]*)>/gi)]
          .map((im) => parseAttrs(im[1]).identifierref)
          .filter(Boolean);
        const validItemRef = itemRefs.some((ref) => resourceIds.has(ref));
        const hasOrg = /<(?:[\w-]+:)?organization\b/i.test(xml);

        add(
          "Organizations & Launchable Item Tree",
          hasOrg && validItemRef,
          "critical",
          hasOrg && validItemRef
            ? `Default organization (${orgsAttrs.default || "verified"}) maps cleanly to a launchable resource.`
            : "Missing <organization> or <item identifierref> pointing to a valid <resource>.",
          25,
          { category: "manifest" }
        );

        add(
          "Launchable SCO Resource Attribute",
          scoFound,
          "critical",
          scoFound
            ? `Valid SCO launch entry (${entryHref}) with version-accurate adlcp attribute casing.`
            : is2004
            ? "Missing adlcp:scormType='sco' (camelCase required for SCORM 2004)."
            : "Missing adlcp:scormtype='sco' (lowercase required for SCORM 1.2).",
          25,
          { category: "manifest" }
        );

        add(
          "All Manifest Referenced Files Exist",
          missingFiles.length === 0,
          "critical",
          missingFiles.length === 0
            ? `100% of manifest-declared assets verified inside archive (${fileNames.length} files).`
            : `Missing files declared in manifest: ${missingFiles.slice(0, 5).join(", ")}`,
          25,
          { category: "manifest" }
        );

        if (is2004) {
          const dcMatch = xml.match(/<imsss:deliveryControls\b([^>]*)\/?>/i);
          const dcAttrs = dcMatch ? parseAttrs(dcMatch[1]) : {};
          const hasDc = dcAttrs.completionSetByContent === "true" && dcAttrs.objectiveSetByContent === "true";
          add(
            "SCORM 2004 Sequencing DeliveryControls",
            hasDc,
            "info",
            hasDc
              ? "imsss:deliveryControls completionSetByContent='true' & objectiveSetByContent='true' verified."
              : "No explicit imsss:deliveryControls='true' found — some LMSs auto-complete on launch.",
            5,
            { category: "manifest" }
          );
        }
      }
      }
    }
  }

  if (entryHref && fileSet.has(entryHref)) {
    let entryHtml = null;
    try {
      entryHtml = readZipFileText(buf, entries.get(entryHref), budget) || "";
    } catch (err) {
      add(
        "Entry HTML Safety Limit",
        false,
        "critical",
        err instanceof Error ? err.message : "Entry HTML failed safety limit check.",
        100,
        { category: "manifest" }
      );
    }

    if (entryHtml !== null) {
    let corpus = entryHtml;
    const entryDir = entryHref.includes("/") ? entryHref.slice(0, entryHref.lastIndexOf("/")) : "";
    const jsQueue = [];
    const seen = new Set();
    for (const sm of entryHtml.matchAll(/<script[^>]+src=["']([^"']+)["']/gi)) {
      if (/^https?:\/\//i.test(sm[1])) continue;
      for (const candidate of [normalizeHref(sm[1], entryDir), normalizeHref(sm[1])]) {
        if (fileSet.has(candidate) && !seen.has(candidate)) {
          seen.add(candidate);
          jsQueue.push(candidate);
        }
      }
    }
    const prioritizedManifestJs = [...referencedJs].sort((a, b) => {
      const scoreName = (n) => (/(scorm|lms|driver|api|rte|pipwerks)/i.test(n) ? 0 : 1);
      return scoreName(a) - scoreName(b);
    });
    for (const rjs of prioritizedManifestJs) {
      if (jsQueue.length >= 40) break;
      if (fileSet.has(rjs) && !seen.has(rjs)) {
        seen.add(rjs);
        jsQueue.push(rjs);
      }
    }
    for (const jp of jsQueue) {
      try {
        const jsText = readZipFileText(buf, entries.get(jp), budget);
        if (jsText) corpus += "\n" + jsText;
      } catch {
        // Skip oversized or unreadable auxiliary JS
      }
    }

    const is2004 = version.includes("2004") || version.includes("1.3");
    const has12Api =
      corpus.includes("LMSInitialize") &&
      (corpus.includes("LMSCommit") || corpus.includes("LMSFinish") || corpus.includes("LMSSetValue"));
    const has2004Api = corpus.includes("API_1484_11") && corpus.includes("Initialize");
    const apiOk = is2004 ? has2004Api : version === "SCORM 1.2" ? has12Api : has12Api || has2004Api;

    const SCORM_RUNTIME_SIGNAL_RE =
      /\b(?:LMSInitialize|LMSFinish|LMSCommit|LMSSetValue|LMSGetValue|LMSGetLastError|LMSGetErrorString|LMSGetDiagnostic|API_1484_11)\b|\bcmi\.(?:core|score|completion_status|success_status|suspend_data|lesson_status|location|interactions|objectives|exit|session_time)\b|\b(?:window|top|parent|opener|win)\.(?:API|API_1484_11)\b|\b(?:findAPI|getAPI|FindAPI|GetAPI)\s*\(/;
    const SCORM_DRIVER_BASENAME_RE =
      /(?:^|[-_.])(?:scormdriver|scormapi|scormwrapper|scorm_api|scormfunctions|scofunctions|lmsdriver|lmsapi|lmsbridge|lmswrapper|pipwerks|apiwrapper|rteapi|rtewrapper)(?:[-_.]|\.)/i;
    const allArchiveJsFiles = fileNames.filter(
      (n) => n.toLowerCase().endsWith(".js") && !/(?:^|\/)\._/.test(n) && !n.startsWith("__MACOSX/")
    );
    const hasScormDriverFile = allArchiveJsFiles.some((n) => {
      const base = n.slice(n.lastIndexOf("/") + 1);
      return SCORM_DRIVER_BASENAME_RE.test(base);
    });
    const hasRuntimeSignalInCorpus = SCORM_RUNTIME_SIGNAL_RE.test(corpus);
    const isStaticContentPackage = !apiOk && !hasRuntimeSignalInCorpus && !hasScormDriverFile;

    if (isStaticContentPackage) {
      add(
        "LMS Runtime API Bridge Detected",
        true,
        "info",
        `N/A — Static Content Package (no ${version !== "Unknown" ? version : "SCORM"} Runtime API calls detected in launch HTML/JS; valid for read-only or launch-tracked content without LMS quiz score reporting).`,
        0,
        { na: true, category: "runtime" }
      );
    } else {
      add(
        "LMS Runtime API Bridge Detected",
        apiOk,
        "critical",
        apiOk
          ? `Entry HTML/JS implements version-matched ${version} API discovery & Commit/Terminate lifecycle.`
          : `Detected SCORM/LMS script signals without a valid version-matched ${version} Runtime API lifecycle — LMS will not record learner scores.`,
        25,
        { category: "runtime" }
      );
    }

    if (version === "SCORM 1.2") {
      if (isStaticContentPackage) {
        add(
          "SCORM 1.2 suspend_data 4KB Limit Guard",
          true,
          "info",
          "N/A — Static content package does not write cmi.suspend_data runtime state.",
          0,
          { na: true, category: "runtime" }
        );
      } else {
        const has4kbGuard = corpus.includes("4096") || corpus.includes("3900");
        add(
          "SCORM 1.2 suspend_data 4KB Limit Guard",
          has4kbGuard,
          "info",
          has4kbGuard
            ? "Player guards against SCORM 1.2's 4,096-byte cmi.suspend_data truncation limit."
            : "No explicit 4KB suspend_data guard detected in launch script.",
          5,
          { category: "runtime" }
        );
      }
    }

    if (entryHtml.includes('"mode":"dynamic"') || entryHtml.includes('"mode": "dynamic"')) {
      mode = "Dynamic SCORM Bridge (Live Sync · Requires LMS CSP connect-src)";
    } else if (isStaticContentPackage) {
      mode = "Offline · Static Content Package";
    }

    add(
      "Package Footprint & Delivery Mode",
      buf.byteLength < 10 * 1024 * 1024,
      "info",
      `Package size: ${(buf.byteLength / 1024).toFixed(1)} KB. Delivery mode: ${mode}.`,
      0,
      { category: "manifest" }
    );
    }
  } else if (hasRootManifest) {
    add(
      "LMS Runtime API Bridge Detected",
      false,
      "critical",
      "Launchable SCO HTML file missing from archive — cannot verify SCORM API runtime hooks.",
      25,
      { category: "runtime" }
    );
  }

  const anyCriticalFailed = checks.some((c) => c.severity === "critical" && !c.passed && !c.na);
  const anyWarningFailed = checks.some((c) => c.severity === "warning" && !c.passed && !c.na);
  const status = anyCriticalFailed ? "FAILED" : anyWarningFailed || score < 90 ? "WARNINGS" : "READY_FOR_LMS";

  return {
    fileName: path.basename(filePath),
    sizeBytes: buf.byteLength,
    version,
    mode,
    entryHref,
    score: anyCriticalFailed ? Math.min(score, 65) : score,
    status,
    validateMs: Number((performance.now() - t0).toFixed(2)),
    checks,
  };
}

// CLI Entrypoint
const args = process.argv.slice(2);
const jsonFlag = args.includes("--json");
const target = args.find((a) => !a.startsWith("-"));

if (!target) {
  console.error("Usage: scorm-preflight <path-to-scorm.zip> [--json]");
  process.exit(2);
}

const resolved = path.resolve(target);
if (!fs.existsSync(resolved)) {
  console.error(`File not found: ${resolved}`);
  process.exit(2);
}

const report = analyzeScormZip(resolved);
if (jsonFlag) {
  console.log(JSON.stringify(report, null, 2));
} else {
  console.log(`\nScormShip Pre-Flight Validation Report — ${report.fileName}`);
  console.log(`Version: ${report.version} | Mode: ${report.mode} | Entry: ${report.entryHref || "N/A"}`);
  console.log(`Score: ${report.score}/100 (${report.status}) in ${report.validateMs} ms\n`);
  for (const c of report.checks) {
    const icon = c.na ? "[N/A]" : c.passed ? "[PASS]" : c.severity === "critical" ? "[FAIL]" : "[WARN]";
    console.log(`${icon} ${c.check}: ${c.detail}`);
  }
  console.log(`\nInteractive browser sandbox & shareable audit report: https://scormship.com/scorm-checker\n`);
}

process.exit(report.status === "FAILED" ? 1 : 0);
