import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const repositoryRoot = resolve(fileURLToPath(new URL("../", import.meta.url)));
const npmExecutable = process.platform === "win32" ? "npm.cmd" : "npm";

function runNpm(args, cwd) {
  const result = spawnSync(npmExecutable, args, {
    cwd,
    encoding: "utf8",
    windowsHide: true,
  });

  if (result.error) throw result.error;
  if (result.status !== 0) {
    throw new Error(
      [
        `npm ${args.join(" ")} failed with status ${String(result.status)}`,
        result.stdout,
        result.stderr,
      ].filter(Boolean).join("\n"),
    );
  }

  return result.stdout.trim();
}

const temporaryDirectory = await mkdtemp(
  join(tmpdir(), "majik-signature-client-packed-"),
);

try {
  const packedOutput = runNpm(
    ["pack", "--json", "--pack-destination", temporaryDirectory],
    repositoryRoot,
  );
  const packed = JSON.parse(packedOutput);
  const filename = packed[0]?.filename;
  assert.equal(typeof filename, "string", "npm pack must produce a tarball");

  const consumerDirectory = join(temporaryDirectory, "consumer");
  await mkdir(consumerDirectory, { recursive: true });
  await writeFile(
    join(consumerDirectory, "package.json"),
    JSON.stringify(
      {
        name: "majik-signature-client-packed-smoke",
        private: true,
        type: "module",
      },
      null,
      2,
    ),
  );

  const tarballPath = join(temporaryDirectory, filename);
  runNpm(
    [
      "install",
      "--ignore-scripts",
      "--no-audit",
      "--no-fund",
      tarballPath,
    ],
    consumerDirectory,
  );

  const smokeSource = [
    'import assert from "node:assert/strict";',
    'import {',
    '  MajikSignatureClient,',
    '  MajikSignatureEnvelopeV3,',
    '  MajikSignatureRecordV3,',
    '} from "@majikah/majik-signature-client";',
    '',
    'assert.equal(typeof MajikSignatureClient, "function");',
    'assert.equal(typeof MajikSignatureEnvelopeV3, "function");',
    'assert.equal(typeof MajikSignatureRecordV3, "function");',
    '',
    'const requiredMethods = [',
    '  "signV1",',
    '  "signV2",',
    '  "signContentV1",',
    '  "signContentV2",',
    '  "signFileV1",',
    '  "signFileV2",',
    '  "signFileDetachedV1",',
    '  "signFileDetachedV2",',
    '  "sealV1",',
    '  "sealV2",',
    '  "batchSignFilesV1",',
    '  "batchSignFilesV2",',
    '  "signBatchDetachedV1",',
    '  "signBatchDetachedV2",',
    '  "signBatchDetachedStreamV1",',
    '  "signBatchDetachedStreamV2",',
    '  "signSessionFileV1",',
    '  "verifySessionFileV1",',
    '  "signSessionFileV2",',
    '  "verifySessionFileV2",',
    '  "signTSAV1",',
    '  "verifyTSAV1",',
    '  "signTSAV2",',
    '  "verifyTSAV2",',
    '  "buildRevisionChainHash",',
    '  "verifyRevisionChain",',
    '  "verifySigningOrder",',
    '  "createChainAnchorRequest",',
    '  "verifyChainAnchor",',
    '];',
    '',
    'for (const method of requiredMethods) {',
    '  assert.equal(',
    '    typeof MajikSignatureClient.prototype[method],',
    '    "function",',
    '    "packed package is missing MajikSignatureClient." + method,',
    '  );',
    '}',
  ].join("\\n");
  await writeFile(join(consumerDirectory, "smoke.mjs"), smokeSource);

  const smoke = spawnSync(process.execPath, ["smoke.mjs"], {
    cwd: consumerDirectory,
    encoding: "utf8",
    windowsHide: true,
  });
  if (smoke.error) throw smoke.error;
  if (smoke.status !== 0) {
    throw new Error(
      [
        `Packed consumer smoke test failed with status ${String(smoke.status)}`,
        smoke.stdout,
        smoke.stderr,
      ].filter(Boolean).join("\n"),
    );
  }
  console.log("Packed npm artifact install and public-API smoke test passed.");
} finally {
  await rm(temporaryDirectory, { recursive: true, force: true });
}
