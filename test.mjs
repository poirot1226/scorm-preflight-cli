import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import zlib from "node:zlib";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const cliPath = path.join(__dirname, "bin/scorm-preflight.mjs");
const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "scorm-preflight-test-"));

function makeZip(entries) {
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

const VALID_SCORM_12_MANIFEST = `<?xml version="1.0" encoding="UTF-8"?>
<manifest identifier="com.scormship.sample.12" version="1.0"
  xmlns="http://www.imsproject.org/xsd/imscp_rootv1p1p2"
  xmlns:adlcp="http://www.adlnet.org/xsd/adlcp_rootv1p2"
  xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
  <metadata>
    <schema>ADL SCORM</schema>
    <schemaversion>1.2</schemaversion>
  </metadata>
  <organizations default="ORG-1">
    <organization identifier="ORG-1">
      <title>Sample Compliance Course</title>
      <item identifier="ITEM-1" identifierref="RES-1">
        <title>Module 1</title>
      </item>
    </organization>
  </organizations>
  <resources>
    <resource identifier="RES-1" type="webcontent" adlcp:scormtype="sco" href="index.html">
      <file href="index.html" />
    </resource>
  </resources>
</manifest>`;

const VALID_SCORM_12_HTML = `<!doctype html>
<html>
<head><meta charset="utf-8"><title>Sample SCORM 1.2</title></head>
<body>
<script>
const api = window.API || window.parent?.API;
if (api) {
  api.LMSInitialize("");
  api.LMSSetValue("cmi.core.lesson_status", "passed");
  api.LMSSetValue("cmi.core.score.raw", "100");
  const suspend = "ok".slice(0, 4096);
  api.LMSSetValue("cmi.suspend_data", suspend);
  api.LMSCommit("");
  api.LMSFinish("");
}
</script>
</body>
</html>`;

const VALID_SCORM_2004_MANIFEST = `<?xml version="1.0" encoding="UTF-8"?>
<manifest identifier="com.scormship.sample.2004" version="1.0"
  xmlns="http://www.imsglobal.org/xsd/imscp_v1p1"
  xmlns:adlcp="http://www.adlnet.org/xsd/adlcp_v1p3"
  xmlns:imsss="http://www.imsglobal.org/xsd/imsss">
  <metadata>
    <schema>ADL SCORM</schema>
    <schemaversion>2004 4th Edition</schemaversion>
  </metadata>
  <organizations default="ORG-1">
    <organization identifier="ORG-1">
      <title>Sample Compliance Course 2004</title>
      <item identifier="ITEM-1" identifierref="RES-1">
        <title>Module 1</title>
        <imsss:sequencing>
          <imsss:deliveryControls completionSetByContent="true" objectiveSetByContent="true" />
        </imsss:sequencing>
      </item>
    </organization>
  </organizations>
  <resources>
    <resource identifier="RES-1" type="webcontent" adlcp:scormType="sco" href="index.html">
      <file href="index.html" />
    </resource>
  </resources>
</manifest>`;

const VALID_SCORM_2004_HTML = `<!doctype html>
<html>
<head><meta charset="utf-8"><title>Sample SCORM 2004</title></head>
<body>
<script>
const api = window.API_1484_11 || window.parent?.API_1484_11;
if (api) {
  api.Initialize("");
  api.SetValue("cmi.completion_status", "completed");
  api.SetValue("cmi.success_status", "passed");
  api.Commit("");
  api.Terminate("");
}
</script>
</body>
</html>`;

try {
  // 1. Valid SCORM 1.2
  const zip12 = path.join(tmpDir, "valid-12.zip");
  fs.writeFileSync(
    zip12,
    makeZip([
      { name: "imsmanifest.xml", content: VALID_SCORM_12_MANIFEST },
      { name: "index.html", content: VALID_SCORM_12_HTML },
    ])
  );
  const res12 = JSON.parse(execFileSync("node", [cliPath, zip12, "--json"], { encoding: "utf8" }));
  assert.equal(res12.score, 100, `Expected SCORM 1.2 score 100, got ${res12.score}`);
  assert.equal(res12.status, "READY_FOR_LMS");

  // 2. Valid SCORM 2004
  const zip2004 = path.join(tmpDir, "valid-2004.zip");
  fs.writeFileSync(
    zip2004,
    makeZip([
      { name: "imsmanifest.xml", content: VALID_SCORM_2004_MANIFEST },
      { name: "index.html", content: VALID_SCORM_2004_HTML },
    ])
  );
  const res2004 = JSON.parse(execFileSync("node", [cliPath, zip2004, "--json"], { encoding: "utf8" }));
  assert.equal(res2004.score, 100, `Expected SCORM 2004 score 100, got ${res2004.score}`);
  assert.equal(res2004.status, "READY_FOR_LMS");

  // 3. Broken nested imsmanifest.xml -> must fail with exit 1
  const broken = path.join(tmpDir, "broken-nested.zip");
  fs.writeFileSync(
    broken,
    makeZip([{ name: "course-folder/imsmanifest.xml", content: VALID_SCORM_12_MANIFEST }])
  );
  let failed = false;
  try {
    execFileSync("node", [cliPath, broken, "--json"], { encoding: "utf8" });
  } catch (err) {
    failed = err.status === 1 && JSON.parse(err.stdout).status === "FAILED";
  }
  assert.equal(failed, true, "Nested imsmanifest.xml ZIP must fail with exit code 1");

  console.log("ALL 3 SELF-CONTAINED TESTS PASSED (SCORM 1.2 100/100 + SCORM 2004 100/100 + nested manifest FAILED exit 1)");
} finally {
  fs.rmSync(tmpDir, { recursive: true, force: true });
}
