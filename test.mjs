import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import zlib from "node:zlib";

const pkgDir = path.dirname(fileURLToPath(import.meta.url));
const cliPath = path.join(pkgDir, "bin/scorm-preflight.mjs");
const goldenDir = process.env.SCORM_GOLDEN_DIR || path.resolve(pkgDir, "../scorm-samples");

// 1. Verify golden samples when present locally (skipped gracefully in standalone CI clones)
let goldenPassed = 0;
if (fs.existsSync(goldenDir)) {
  for (const sample of [
    "hipaa-2026-offline-scorm12.zip",
    "hipaa-2026-offline-scorm2004.zip",
    "hipaa-2026-dynamic-scorm12.zip",
  ]) {
    const samplePath = path.join(goldenDir, sample);
    if (!fs.existsSync(samplePath)) continue;
    const out = execFileSync("node", [cliPath, samplePath, "--json"], {
      encoding: "utf8",
    });
    const parsed = JSON.parse(out);
    assert.equal(parsed.score, 100, `${sample} expected score 100`);
    assert.equal(parsed.status, "READY_FOR_LMS", `${sample} expected READY_FOR_LMS`);
    goldenPassed++;
  }
}

// 2. Build a minimal broken ZIP (nested imsmanifest.xml inside subfolder/) to verify FAIL exit code 1
function makeMinimalZip(entries) {
  const locals = [];
  const centrals = [];
  let offset = 0;
  for (const { name, content } of entries) {
    const nameBuf = Buffer.from(name, "utf8");
    const dataBuf = zlib.deflateRawSync(Buffer.from(content, "utf8"));
    const local = Buffer.alloc(30 + nameBuf.length);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt16LE(0x0800, 6);
    local.writeUInt16LE(8, 8);
    local.writeUInt32LE(dataBuf.length, 18);
    local.writeUInt32LE(Buffer.byteLength(content, "utf8"), 22);
    local.writeUInt16LE(nameBuf.length, 26);
    nameBuf.copy(local, 30);
    locals.push(local, dataBuf);

    const central = Buffer.alloc(46 + nameBuf.length);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE(20, 4);
    central.writeUInt16LE(20, 6);
    central.writeUInt16LE(0x0800, 8);
    central.writeUInt16LE(8, 10);
    central.writeUInt32LE(dataBuf.length, 20);
    central.writeUInt32LE(Buffer.byteLength(content, "utf8"), 24);
    central.writeUInt16LE(nameBuf.length, 28);
    central.writeUInt32LE(offset, 42);
    nameBuf.copy(central, 46);
    centrals.push(central);
    offset += local.length + dataBuf.length;
  }
  const cdSize = centrals.reduce((s, b) => s + b.length, 0);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(cdSize, 12);
  eocd.writeUInt32LE(offset, 16);
  return Buffer.concat([...locals, ...centrals, eocd]);
}

const tmpDir = os.tmpdir();
const brokenPath = path.join(tmpDir, "scorm-preflight-broken-test.zip");
fs.writeFileSync(brokenPath, makeMinimalZip([{ name: "course-folder/imsmanifest.xml", content: "<manifest/>" }]));

let failedCorrectly = false;
try {
  execFileSync("node", [cliPath, brokenPath, "--json"], { encoding: "utf8" });
} catch (err) {
  failedCorrectly = err.status === 1 && JSON.parse(err.stdout).status === "FAILED";
} finally {
  fs.rmSync(brokenPath, { force: true });
}

assert.equal(failedCorrectly, true, "Broken nested-manifest ZIP must fail with exit code 1");

const manifest12 = `<?xml version="1.0" encoding="UTF-8"?>
<manifest identifier="TEST_12" version="1.0"
  xmlns="http://www.imsproject.org/xsd/imscp_rootv1p1p2"
  xmlns:adlcp="http://www.adlnet.org/xsd/adlcp_rootv1p2">
  <metadata><schema>ADL SCORM</schema><schemaversion>1.2</schemaversion></metadata>
  <organizations default="ORG1">
    <organization identifier="ORG1"><title>Static 1.2</title><item identifier="ITEM1" identifierref="RES1"><title>Lesson</title></item></organization>
  </organizations>
  <resources>
    <resource identifier="RES1" type="webcontent" adlcp:scormtype="sco" href="index.html">
      <file href="index.html"/>
    </resource>
  </resources>
</manifest>`;

const manifest2004 = `<?xml version="1.0" encoding="UTF-8"?>
<manifest identifier="TEST_2004" version="1.0"
  xmlns="http://www.imsglobal.org/xsd/imscp_v1p1"
  xmlns:adlcp="http://www.adlnet.org/xsd/adlcp_v1p3"
  xmlns:imsss="http://www.imsglobal.org/xsd/imsss">
  <metadata><schema>ADL SCORM</schema><schemaversion>2004 4th Edition</schemaversion></metadata>
  <organizations default="ORG1">
    <organization identifier="ORG1">
      <title>Static 2004</title>
      <item identifier="ITEM1" identifierref="RES1">
        <title>Lesson</title>
        <imsss:sequencing><imsss:deliveryControls completionSetByContent="true" objectiveSetByContent="true"/></imsss:sequencing>
      </item>
    </organization>
  </organizations>
  <resources>
    <resource identifier="RES1" type="webcontent" adlcp:scormType="sco" href="index.html">
      <file href="index.html"/>
    </resource>
  </resources>
</manifest>`;

// 3. Static Content Packaging SCORM 1.2 (no JS / no runtime signals -> N/A, 100 READY_FOR_LMS)
const static12Path = path.join(tmpDir, "scorm-preflight-static12-test.zip");
fs.writeFileSync(
  static12Path,
  makeMinimalZip([
    { name: "imsmanifest.xml", content: manifest12 },
    { name: "index.html", content: "<!doctype html><html><body><h1>Read-only Policy</h1></body></html>" },
  ])
);
try {
  const parsed = JSON.parse(execFileSync("node", [cliPath, static12Path, "--json"], { encoding: "utf8" }));
  assert.equal(parsed.score, 100, "Static SCORM 1.2 should score 100");
  assert.equal(parsed.status, "READY_FOR_LMS", "Static SCORM 1.2 should be READY_FOR_LMS");
  assert.equal(parsed.mode, "Offline · Static Content Package");
  const rtCheck = parsed.checks.find((c) => c.check === "LMS Runtime API Bridge Detected");
  assert.equal(rtCheck?.na, true, "Static SCORM 1.2 runtime check must be marked na: true");
  assert.equal(rtCheck?.category, "runtime");
} finally {
  fs.rmSync(static12Path, { force: true });
}

// 4. Static Content Packaging SCORM 2004 (no JS / no runtime signals -> N/A, 100 READY_FOR_LMS)
const static2004Path = path.join(tmpDir, "scorm-preflight-static2004-test.zip");
fs.writeFileSync(
  static2004Path,
  makeMinimalZip([
    { name: "imsmanifest.xml", content: manifest2004 },
    { name: "index.html", content: "<!doctype html><html><body><h1>Read-only 2004</h1></body></html>" },
  ])
);
try {
  const parsed = JSON.parse(execFileSync("node", [cliPath, static2004Path, "--json"], { encoding: "utf8" }));
  assert.equal(parsed.score, 100, "Static SCORM 2004 should score 100");
  assert.equal(parsed.status, "READY_FOR_LMS", "Static SCORM 2004 should be READY_FOR_LMS");
  const rtCheck = parsed.checks.find((c) => c.check === "LMS Runtime API Bridge Detected");
  assert.equal(rtCheck?.na, true, "Static SCORM 2004 runtime check must be marked na: true");
} finally {
  fs.rmSync(static2004Path, { force: true });
}

// 5. Broken interactive SCORM 1.2 (mentions window.API / findAPI() but missing Commit/Finish/SetValue -> FAILED exit 1)
const brokenRuntimePath = path.join(tmpDir, "scorm-preflight-broken-runtime-test.zip");
fs.writeFileSync(
  brokenRuntimePath,
  makeMinimalZip([
    { name: "imsmanifest.xml", content: manifest12 },
    {
      name: "index.html",
      content: "<!doctype html><html><body><script>const api = findAPI(window); window.API.LMSInitialize('');</script></body></html>",
    },
  ])
);
let brokenRuntimeFailed = false;
try {
  execFileSync("node", [cliPath, brokenRuntimePath, "--json"], { encoding: "utf8" });
} catch (err) {
  const parsed = JSON.parse(err.stdout);
  brokenRuntimeFailed = err.status === 1 && parsed.status === "FAILED" && parsed.score <= 65;
} finally {
  fs.rmSync(brokenRuntimePath, { force: true });
}
assert.equal(brokenRuntimeFailed, true, "Broken interactive SCORM 1.2 runtime must fail with exit code 1");

// 6. Valid lightweight SCORM 1.2 using LMSInitialize + LMSFinish (no explicit LMSCommit -> READY_FOR_LMS exit 0)
const finish12Path = path.join(tmpDir, "scorm-preflight-finish12-test.zip");
fs.writeFileSync(
  finish12Path,
  makeMinimalZip([
    { name: "imsmanifest.xml", content: manifest12 },
    {
      name: "index.html",
      content: "<!doctype html><html><body><script>const MAX=4096; api.LMSInitialize(''); api.LMSFinish('');</script></body></html>",
    },
  ])
);
try {
  const parsed = JSON.parse(execFileSync("node", [cliPath, finish12Path, "--json"], { encoding: "utf8" }));
  assert.equal(parsed.score, 100, "SCORM 1.2 with LMSInitialize+LMSFinish+4096 guard should score 100");
  assert.equal(parsed.status, "READY_FOR_LMS");
} finally {
  fs.rmSync(finish12Path, { force: true });
}

// 7. Malformed truncated XML tag in imsmanifest.xml -> FAILED exit 1 (structured JSON, no crash)
const malformedXmlPath = path.join(tmpDir, "scorm-preflight-malformed-xml-test.zip");
fs.writeFileSync(
  malformedXmlPath,
  makeMinimalZip([
    { name: "imsmanifest.xml", content: "<manifest><broken</manifest>" },
  ])
);
let malformedFailed = false;
try {
  execFileSync("node", [cliPath, malformedXmlPath, "--json"], { encoding: "utf8" });
} catch (err) {
  const parsed = JSON.parse(err.stdout);
  malformedFailed = err.status === 1 && parsed.status === "FAILED" && parsed.checks.some((c) => c.check === "XML Well-Formedness" && !c.passed);
} finally {
  fs.rmSync(malformedXmlPath, { force: true });
}
assert.equal(malformedFailed, true, "Malformed truncated XML must fail XML Well-Formedness with exit code 1");

// 8. Oversized auxiliary JS (>5MB) must NOT crash CLI; skips oversized JS and emits clean JSON
const oversizedJsPath = path.join(tmpDir, "scorm-preflight-oversized-js-test.zip");
const bigJs = "// " + "a".repeat(5 * 1024 * 1024 + 1024);
const manifestWithBigJs = manifest12.replace(
  `<file href="index.html"/>`,
  `<file href="index.html"/><file href="bundle.js"/>`
);
fs.writeFileSync(
  oversizedJsPath,
  makeMinimalZip([
    { name: "imsmanifest.xml", content: manifestWithBigJs },
    {
      name: "index.html",
      content: "<!doctype html><html><body><script src='bundle.js'></script><script>const MAX=4096; api.LMSInitialize(''); api.LMSCommit('');</script></body></html>",
    },
    { name: "bundle.js", content: bigJs },
  ])
);
try {
  const parsed = JSON.parse(execFileSync("node", [cliPath, oversizedJsPath, "--json"], { encoding: "utf8" }));
  assert.equal(parsed.status, "READY_FOR_LMS", "Oversized auxiliary JS should be skipped gracefully without crashing CLI");
} finally {
  fs.rmSync(oversizedJsPath, { force: true });
}

// 9. Namespace-prefixed <imscp:manifest xmlns:imscp="..."> + external https:// <file href> -> 100 READY_FOR_LMS
const nsManifestPath = path.join(tmpDir, "scorm-preflight-ns-manifest-test.zip");
const nsManifestXml = `<?xml version="1.0" encoding="UTF-8"?>
<imscp:manifest identifier="TEST_NS" version="1.0"
  xmlns:imscp="http://www.imsproject.org/xsd/imscp_rootv1p1p2"
  xmlns:adlcp="http://www.adlnet.org/xsd/adlcp_rootv1p2">
  <imscp:metadata><imscp:schema>ADL SCORM</imscp:schema><imscp:schemaversion>1.2</imscp:schemaversion></imscp:metadata>
  <imscp:organizations default="ORG1">
    <imscp:organization identifier="ORG1"><imscp:title>Prefixed</imscp:title><imscp:item identifier="I1" identifierref="R1"><imscp:title>L1</imscp:title></imscp:item></imscp:organization>
  </imscp:organizations>
  <imscp:resources>
    <imscp:resource identifier="R1" type="webcontent" adlcp:scormtype="sco" href="index.html">
      <imscp:file href="index.html"/>
      <imscp:file href="https://cdn.example.com/fonts.css"/>
    </imscp:resource>
  </imscp:resources>
</imscp:manifest>`;
fs.writeFileSync(
  nsManifestPath,
  makeMinimalZip([
    { name: "imsmanifest.xml", content: nsManifestXml },
    { name: "index.html", content: "<!doctype html><html><body><h1>Prefixed Static</h1></body></html>" },
  ])
);
try {
  const parsed = JSON.parse(execFileSync("node", [cliPath, nsManifestPath, "--json"], { encoding: "utf8" }));
  assert.equal(parsed.score, 100, "Namespace-prefixed static SCORM 1.2 with external URL should score 100");
  assert.equal(parsed.status, "READY_FOR_LMS");
} finally {
  fs.rmSync(nsManifestPath, { force: true });
}

// 10. Self-closing <resource .../> before paired SCO <resource>...</resource> must NOT swallow the SCO
const selfClosingResPath = path.join(tmpDir, "scorm-preflight-selfclosing-res-test.zip");
const selfClosingResXml = `<?xml version="1.0" encoding="UTF-8"?>
<manifest identifier="TEST_MULTI" version="1.0"
  xmlns="http://www.imsproject.org/xsd/imscp_rootv1p1p2"
  xmlns:adlcp="http://www.adlnet.org/xsd/adlcp_rootv1p2">
  <metadata><schema>ADL SCORM</schema><schemaversion>1.2</schemaversion></metadata>
  <organizations default="ORG1">
    <organization identifier="ORG1"><title>Multi Resource</title><item identifier="I1" identifierref="R_SCO"><title>SCO</title></item></organization>
  </organizations>
  <resources>
    <resource identifier="R_CSS" type="webcontent" adlcp:scormtype="asset" href="style.css"/>
    <resource identifier="R_SCO" type="webcontent" adlcp:scormtype="sco" href="index.html">
      <file href="index.html"/>
    </resource>
  </resources>
</manifest>`;
fs.writeFileSync(
  selfClosingResPath,
  makeMinimalZip([
    { name: "imsmanifest.xml", content: selfClosingResXml },
    { name: "style.css", content: "body { color: #111; }" },
    { name: "index.html", content: "<!doctype html><html><body><h1>Multi-resource Static</h1></body></html>" },
  ])
);
try {
  const parsed = JSON.parse(execFileSync("node", [cliPath, selfClosingResPath, "--json"], { encoding: "utf8" }));
  assert.equal(parsed.score, 100, "Self-closing asset <resource/> before paired SCO <resource> must score 100");
  assert.equal(parsed.status, "READY_FOR_LMS");
  assert.equal(parsed.entryHref, "index.html");
} finally {
  fs.rmSync(selfClosingResPath, { force: true });
}

console.log(
  `ALL ${goldenPassed + 9} CLI TESTS PASSED (${goldenPassed} golden + 9 self-contained regression tests: nested-manifest, static 1.2/2004 N/A, broken runtime, LMSFinish, malformed XML, oversized JS, imscp: prefix + external URL, self-closing resource)`
);
