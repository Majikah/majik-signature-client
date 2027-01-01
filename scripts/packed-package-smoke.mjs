import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdir, mkdtemp, readFile, readdir, rm, stat, writeFile } from "node:fs/promises";
import { dirname, extname, join, resolve } from "node:path";
import { tmpdir } from "node:os";
import { fileURLToPath } from "node:url";
import { build as buildWithVite } from "vite";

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

async function collectJavaScriptFiles(directory) {
  const entries = await readdir(directory, { withFileTypes: true });
  const files = [];

  for (const entry of entries) {
    const path = join(directory, entry.name);
    if (entry.isDirectory()) {
      files.push(...(await collectJavaScriptFiles(path)));
    } else if (entry.isFile() && entry.name.endsWith(".js")) {
      files.push(path);
    }
  }

  return files;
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

  // Build a small front-end consumer with Vite from the installed tarball.
  // This validates the published package through the bundler resolution model
  // that browser applications are expected to use.
  const consumerEntry = join(consumerDirectory, "consumer-entry.js");
  await writeFile(
    consumerEntry,
    [
      'import { MajikSignatureClient, MajikSignatureOrderV3 } from "@majikah/majik-signature-client";',
      'if (typeof MajikSignatureClient !== "function") throw new Error("Missing MajikSignatureClient root export");',
      'if (typeof MajikSignatureOrderV3 !== "function") throw new Error("Missing MajikSignatureOrderV3 root export");',
      'export { MajikSignatureClient, MajikSignatureOrderV3 };',
    ].join("\\n"),
  );
  const bundleDirectory = join(temporaryDirectory, "consumer-bundle");
  await buildWithVite({
    configFile: false,
    root: consumerDirectory,
    logLevel: "error",
    build: {
      outDir: bundleDirectory,
      emptyOutDir: true,
      lib: {
        entry: consumerEntry,
        formats: ["es"],
        fileName: "consumer",
      },
    },
  });
  const bundledConsumer = join(bundleDirectory, "consumer.js");
  const bundledConsumerInfo = await stat(bundledConsumer);
  assert.ok(
    bundledConsumerInfo.size > 0,
    "Vite must produce a non-empty front-end consumer bundle",
  );

  const packageRoot = join(
    consumerDirectory,
    "node_modules",
    "@majikah",
    "majik-signature-client",
  );
  const packageMetadata = JSON.parse(
    await readFile(join(packageRoot, "package.json"), "utf8"),
  );
  assert.equal(packageMetadata.version, "3.0.1");
  assert.equal(packageMetadata.type, "module");
  assert.equal(packageMetadata.main, "./dist/index.js");

  const distributionDirectory = join(packageRoot, "dist");
  const runtimeEntry = join(distributionDirectory, "index.js");
  const declarationEntry = join(distributionDirectory, "index.d.ts");
  const clientRuntime = join(distributionDirectory, "majik-signature-client.js");
  const clientDeclarations = join(
    distributionDirectory,
    "majik-signature-client.d.ts",
  );

  for (const path of [
    runtimeEntry,
    declarationEntry,
    clientRuntime,
    clientDeclarations,
  ]) {
    const fileInfo = await stat(path);
    assert.equal(fileInfo.isFile(), true, `packed artifact is missing ${path}`);
  }

  const publicDeclarations = await readFile(declarationEntry, "utf8");
  const clientApiDeclarations = await readFile(clientDeclarations, "utf8");
  for (const symbol of [
    "MajikSignatureEnvelopeV3",
    "MajikSignatureRecordV3",
    "MajikSignatureOrderV3",
    "SigningOrderV3JSON",
    "SigningOrderVerificationV3",
  ]) {
    assert.ok(
      publicDeclarations.includes(symbol),
      `packed public declarations are missing ${symbol}`,
    );
  }
  assert.ok(
    publicDeclarations.includes("./majik-signature-client.js"),
    "packed root declarations do not re-export the client API",
  );
  assert.ok(
    clientApiDeclarations.includes("MajikSignatureClient"),
    "packed client declarations are missing MajikSignatureClient",
  );

  const requiredMethods = [
    "signV1",
    "signV2",
    "signContentV1",
    "signContentV2",
    "signToJSONV1",
    "signToJSONV2",
    "signAndSerializeV1",
    "signAndSerializeV2",
    "signFileV1",
    "signFileV2",
    "signFileDetachedV1",
    "signFileDetachedV2",
    "sealV1",
    "sealV2",
    "batchSignFilesV1",
    "batchSignFilesV2",
    "signBatchDetachedV1",
    "signBatchDetachedV2",
    "signBatchDetachedStreamV1",
    "signBatchDetachedStreamV2",
    "signSessionFileV1",
    "verifySessionFileV1",
    "signSessionFileV2",
    "verifySessionFileV2",
    "signTSAV1",
    "verifyTSAV1",
    "signTSAV2",
    "verifyTSAV2",
    "buildRevisionChainHash",
    "verifyRevisionChain",
    "verifySigningOrder",
    "createChainAnchorRequest",
    "verifyChainAnchor",
  ];

  for (const method of requiredMethods) {
    assert.ok(
      clientApiDeclarations.includes(`${method}(`),
      `packed declarations are missing MajikSignatureClient.${method}`,
    );
  }

  // Verify every relative runtime reference owned by this package resolves
  // inside the packed dist tree. The Vite consumer build above separately checks
  // the package's bundler-facing entry and transitive dependency resolution.
  const runtimeFiles = await collectJavaScriptFiles(distributionDirectory);
  assert.ok(runtimeFiles.length > 0, "packed dist must contain JavaScript files");
  const importPattern = /(?:from\s*|import\s*\(\s*)["'](\.[^"']+)["']/g;

  for (const runtimeFile of runtimeFiles) {
    const source = await readFile(runtimeFile, "utf8");
    let match;

    while ((match = importPattern.exec(source)) !== null) {
      const specifier = match[1];
      const resolvedPath = resolve(dirname(runtimeFile), specifier);
      assert.notEqual(
        extname(specifier),
        "",
        `relative ESM import must include a file extension: ${runtimeFile} -> ${specifier}`,
      );
      const resolvedInfo = await stat(resolvedPath).catch(() => undefined);
      assert.equal(
        resolvedInfo?.isFile(),
        true,
        `packed relative import does not resolve: ${runtimeFile} -> ${specifier}`,
      );
    }
  }

  console.log(
    `Packed npm artifact integrity smoke test passed (${runtimeFiles.length} runtime modules checked).`,
  );
} finally {
  await rm(temporaryDirectory, { recursive: true, force: true });
}
