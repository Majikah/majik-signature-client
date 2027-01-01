import { beforeAll, beforeEach, describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

import { KeyId, MajikKey } from "@majikah/majik-key";
import { MajikFile } from "@majikah/majik-file";
import { MajikContact, type SerializedMajikContactV1 } from "@majikah/majik-contact";
import { strToU8, unzlibSync, zipSync } from "fflate";
import { sha3_512 } from "@noble/hashes/sha3.js";
import {
  MajikSignature,
  MajikSignatureMapV2,
  MajikSignatureMapV3,
  MajikSignatureEnvelopeV2,
  MajikSignatureEnvelopeV3,
  MajikSignatureRecordV1,
  MajikSignatureRecordV2,
  MajikSignatureRecordV3,
  OfficeHandler,
} from "@majikah/majik-signature";

import {
  MajikSignatureClient,
  type MjksMapVerifyResultV2,
  type MjksMapVerifyResultV3,
} from "../src/majik-signature-client";
import { getTestKey } from "./helpers/crypto";
import {
  HistorySources,
  HistoryStatuses,
  HistoryTypes,
} from "../src/core/log/core/enums";
import {
  arrayToBase64,
  base64ToUint8Array,
} from "../src/core/utils/utilities";
import { MajikContactManager } from "../src/core/contacts/majik-contact-manager";
import {
  MajikSignatureStamp,
  type MajikSignatureStampJSON,
} from "../src/core/stamp/majik-signature-stamp";

// MajikKeyClient uses window.setTimeout/window.clearTimeout for account-order
// persistence. Vitest runs in Node by default, where the timer APIs live on
// globalThis instead of window. This aliases the real global object; it does
// not mock or spy on any API.
const nodeGlobal = globalThis as typeof globalThis & {
  window?: typeof globalThis;
};
if (!("window" in nodeGlobal)) {
  Object.defineProperty(nodeGlobal, "window", {
    configurable: true,
    value: nodeGlobal,
  });
}

const __currentDir = dirname(fileURLToPath(import.meta.url));
const FIXTURES_DIR = join(__currentDir, "fixtures");

const DUMMY_CONTENT = "Hello, post-quantum world!";
const ALICE_LABEL = "Alice";
const BOB_LABEL = "Bob";
const CAROL_LABEL = "Carol";
const DAVE_LABEL = "Dave";

interface FileFixture {
  label: string;
  file: string;
  contentType: string;
}

const FILE_FIXTURES: FileFixture[] = [
  { label: "Plain Text", file: "sample.txt", contentType: "text/plain" },
  { label: "WEBP Image", file: "sample.webp", contentType: "image/webp" },
  { label: "PNG Image", file: "sample.png", contentType: "image/png" },
  { label: "JPEG Image", file: "sample.jpg", contentType: "image/jpg" },
  { label: "MP4 Video", file: "sample.mp4", contentType: "video/mp4" },
  { label: "MOV Video", file: "sample.mov", contentType: "video/mov" },
  { label: "MKV Video", file: "sample.mkv", contentType: "video/x-matroska" },
  { label: "WAV Audio", file: "sample.wav", contentType: "audio/wav" },
  { label: "FLAC Audio", file: "sample.flac", contentType: "audio/flac" },
  { label: "MP3 Audio", file: "sample.mp3", contentType: "audio/mp3" },
  {
    label: "Word Document",
    file: "sample.docx",
    contentType:
      "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
  },
  {
    label: "Excel Spreadsheet",
    file: "sample.xlsx",
    contentType:
      "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
  },
  { label: "CSV File", file: "sample.csv", contentType: "text/csv" },
  { label: "PDF Document", file: "sample.pdf", contentType: "application/pdf" },
];

function loadFixture(filename: string): Uint8Array {
  return new Uint8Array(readFileSync(join(FIXTURES_DIR, filename)));
}

/**
 * Decode the exact MajikBytes v1 PNG payload used by the desktop
 * DropImportContact component:
 * PNG RGBA data -> embedded prefixed bytes -> raw UTF-8 invite string.
 *
 * MajikBytes' PNG encoder uses filter type 0 and authenticates the complete
 * prefixed payload with SHA3-512 in its final row.
 */
function decodeMajikBytesPngInvite(png: Uint8Array): string {
  const pngSignature = new Uint8Array([137, 80, 78, 71, 13, 10, 26, 10]);
  if (
    png.byteLength < 33 ||
    !pngSignature.every((byte, index) => png[index] === byte)
  ) {
    throw new Error("Invalid PNG signature");
  }

  const view = new DataView(png.buffer, png.byteOffset, png.byteLength);
  const width = view.getUint32(16);
  const height = view.getUint32(20);
  if (view.getUint8(24) !== 8 || view.getUint8(25) !== 6 || width === 0 || height < 3) {
    throw new Error("Unsupported MajikBytes PNG format");
  }

  const idatChunks: Uint8Array[] = [];
  let offset = 8;
  let foundIend = false;
  while (offset + 12 <= png.byteLength) {
    const length = view.getUint32(offset);
    const type = new TextDecoder().decode(png.subarray(offset + 4, offset + 8));
    const dataStart = offset + 8;
    const dataEnd = dataStart + length;
    const chunkEnd = dataEnd + 4;
    if (chunkEnd > png.byteLength) throw new Error("Truncated PNG chunk");

    if (type === "IDAT") idatChunks.push(png.slice(dataStart, dataEnd));
    if (type === "IEND") {
      foundIend = true;
      break;
    }
    offset = chunkEnd;
  }
  if (!foundIend || idatChunks.length === 0) {
    throw new Error("PNG is missing IDAT or IEND chunks");
  }

  const compressedLength = idatChunks.reduce((sum, chunk) => sum + chunk.length, 0);
  const compressed = new Uint8Array(compressedLength);
  let compressedOffset = 0;
  for (const chunk of idatChunks) {
    compressed.set(chunk, compressedOffset);
    compressedOffset += chunk.length;
  }

  const scanlines = unzlibSync(compressed);
  const rowBytes = width * 4;
  const expectedScanlineBytes = height * (rowBytes + 1);
  if (scanlines.byteLength !== expectedScanlineBytes) {
    throw new Error("Invalid MajikBytes PNG scanline length");
  }

  const rgba = new Uint8Array(height * rowBytes);
  for (let y = 0; y < height; y++) {
    const sourceStart = y * (rowBytes + 1);
    if (scanlines[sourceStart] !== 0) {
      throw new Error("Unexpected PNG filter in MajikBytes contact fixture");
    }
    rgba.set(
      scanlines.subarray(sourceStart + 1, sourceStart + 1 + rowBytes),
      y * rowBytes,
    );
  }

  const readRgb = (pixelOffset: number, byteCount: number): Uint8Array => {
    const output = new Uint8Array(byteCount);
    let sourceOffset = pixelOffset * 4;
    let outputOffset = 0;
    while (outputOffset < byteCount) {
      output[outputOffset++] = rgba[sourceOffset++];
      if (outputOffset < byteCount) output[outputOffset++] = rgba[sourceOffset++];
      if (outputOffset < byteCount) output[outputOffset++] = rgba[sourceOffset++];
      sourceOffset++;
    }
    return output;
  };

  let sentinelRow = -1;
  let payloadLength = 0;
  for (let y = height - 2; y >= 0; y--) {
    const rowStart = y * rowBytes;
    const length =
      (rgba[rowStart] << 16) |
      (rgba[rowStart + 1] << 8) |
      rgba[rowStart + 2];
    if (length === 0) continue;

    let isSentinel = true;
    for (let x = 1; x < width; x++) {
      const pixel = rowStart + x * 4;
      if (rgba[pixel] !== 0 || rgba[pixel + 1] !== 0 || rgba[pixel + 2] !== 0) {
        isSentinel = false;
        break;
      }
    }
    if (isSentinel) {
      sentinelRow = y;
      payloadLength = length;
      break;
    }
  }
  if (sentinelRow < 0 || payloadLength < 3) {
    throw new Error("MajikBytes sentinel row not found");
  }

  const prefixed = readRgb(0, payloadLength);
  const storedHash = readRgb((sentinelRow + 1) * width, 64);
  const actualHash = sha3_512(prefixed);
  if (!actualHash.every((byte, index) => byte === storedHash[index])) {
    throw new Error("MajikBytes PNG payload integrity check failed");
  }
  if (prefixed[0] !== 0 || prefixed[1] !== 1) {
    throw new Error("PNG payload is not a MajikBytes v1 string");
  }

  return new TextDecoder("utf-8", { fatal: true }).decode(prefixed.subarray(2));
}

function blobFromText(text: string, type = "text/plain"): Blob {
  return new Blob([text], { type });
}

async function flushAsyncWork(): Promise<void> {
  await new Promise<void>((resolve) => setTimeout(resolve, 0));
}

/**
 * Build a real MajikContact from a real MajikKey.
 *
 * This intentionally uses MajikContact.create() rather than a cast/fake object.
 * The signing public-key strings come from the real expected-signer representation
 * produced by MajikSignatureRecordV1.
 */
function contactFromKey(key: MajikKey, label: string): MajikContact {
  const expected = MajikSignatureRecordV1.expectedSignerFromKey(key);

  return MajikContact.create(
    key.id,
    key.publicKey,
    arrayToBase64(key.mlKemPublicKey),
    key.fingerprint,
    {
      label,
      notes: "",
      blocked: false,
    },
    expected.edPublicKey,
    expected.mlDsaPublicKey,
  );
}

/**
 * Put a real key into the real keystore and register its real contact as
 * an own account. No mocks, spies, or fake key/contact objects are involved.
 */
async function installOwnAccount(
  client: MajikSignatureClient,
  key: MajikKey,
  label: string,
): Promise<MajikContact> {
  await client.keyManager.save(key);

  const contact = contactFromKey(key, label);
  client.addOwnAccount(contact);
  //   await client.addContact(contact);
  await client.setActiveAccount(key.id, true);

  return contact;
}

async function installExternalContact(
  client: MajikSignatureClient,
  key: MajikKey,
  label: string,
): Promise<MajikContact> {
  const contact = contactFromKey(key, label);
  await client.addContact(contact);
  return contact;
}

async function getFirstSignature(
  client: MajikSignatureClient,
  signedFile: Blob,
): Promise<MajikSignatureRecordV1 | MajikSignatureRecordV2> {
  const signatures = await client.extractSignature(signedFile);
  expect(signatures.length).toBeGreaterThan(0);
  return signatures[0];
}

describe("MajikSignatureClient — comprehensive real-crypto unit/integration suite", () => {
  let keyA: MajikKey;
  let keyB: MajikKey;
  let keyC: MajikKey;
  let keyD: MajikKey;

  beforeAll(async () => {
    [keyA, keyB, keyC, keyD] = await Promise.all([
      getTestKey(),
      getTestKey(),
      getTestKey(),
      getTestKey(),
    ]);
  }, 120000);

  describe("Initialization, hydration, managers & events", () => {
    it("creates and hydrates with default in-memory adapters", async () => {
      const client = await MajikSignatureClient.create({});

      expect(client).toBeInstanceOf(MajikSignatureClient);
      expect(client.keyManager).toBeDefined();
      expect(client.stateManager).toBeDefined();
      expect(client.stampManager).toBeDefined();
      expect(client.historyManager).toBeDefined();
      expect(client.activityManager).toBeDefined();
      expect(await client.getUserAppPreferences()).toBeDefined();
    });

    it("hydrates an already-constructed client without throwing", async () => {
      const client = new MajikSignatureClient({});

      await expect(client.hydrate()).resolves.toBeUndefined();
    });

    it("registers and removes typed domain events through the real event system", async () => {
      const client = await MajikSignatureClient.create({});
      const seen: Array<{ event: string; payload: unknown }> = [];

      client.on("new-contact", (contact) =>
        seen.push({ event: "new-contact", payload: contact }),
      );
      client.on("new-contact-group", (group) =>
        seen.push({ event: "new-contact-group", payload: group }),
      );
      client.on("contact-group-change", (group) =>
        seen.push({ event: "contact-group-change", payload: group }),
      );
      client.on("removed-contact-group", (group) =>
        seen.push({ event: "removed-contact-group", payload: group }),
      );
      client.on("sign", (result) =>
        seen.push({ event: "sign", payload: result }),
      );
      client.on("verify", (result) =>
        seen.push({ event: "verify", payload: result }),
      );

      const contact = await installExternalContact(client, keyD, DAVE_LABEL);
      await client.createGroup("events-group", "Events");
      await client.addContactToGroup("events-group", contact.id);
      await client.removeContactFromGroup("events-group", contact.id);
      await client.removeGroup("events-group");

      expect(seen.map((entry) => entry.event)).toEqual(
        expect.arrayContaining([
          "new-contact",
          "new-contact-group",
          "contact-group-change",
          "removed-contact-group",
        ]),
      );

      await installOwnAccount(client, keyA, ALICE_LABEL);

      await client.sign(DUMMY_CONTENT, { contentType: "text/plain" });
      const signature = await client.signContent(DUMMY_CONTENT, {
        contentType: "text/plain",
      });
      await client.verify(DUMMY_CONTENT, signature);

      expect(seen.map((entry) => entry.event)).toEqual(
        expect.arrayContaining(["sign", "verify"]),
      );

      const signEvent = seen.find((entry) => entry.event === "sign");
      expect(signEvent?.payload).toBeDefined();
    });

    it("supports off(event, callback) and off(event) without spies", async () => {
      const client = await MajikSignatureClient.create({});
      let callbackCount = 0;

      const callback = () => {
        callbackCount += 1;
      };

      client.on("new-contact", callback);
      await installExternalContact(client, keyB, BOB_LABEL);
      expect(callbackCount).toBe(1);

      client.off("new-contact", callback);
      await installExternalContact(client, keyC, CAROL_LABEL);
      expect(callbackCount).toBe(1);

      const otherCallback = () => {
        callbackCount += 1;
      };
      client.on("new-contact", otherCallback);
      client.off("new-contact");
      await installExternalContact(client, keyD, DAVE_LABEL);
      expect(callbackCount).toBe(1);
    });
  });

  describe("Account and identity management inherited from MajikKeyClient", () => {
    let client: MajikSignatureClient;

    beforeEach(async () => {
      client = await MajikSignatureClient.create({});
    });

    it("generates a real mnemonic", async () => {
      const mnemonic = await client.generateMnemonic(128, "en");

      expect(typeof mnemonic).toBe("string");
      expect(mnemonic.trim().split(/\s+/)).toHaveLength(12);
    });

    it("creates a real account, exports its mnemonic backup, locks, verifies, and unlocks", async () => {
      const mnemonic = await client.generateMnemonic(128, "en");
      const passphrase = "client-test-passphrase";

      const created = await client.createAccount(
        mnemonic,
        passphrase,
        "Generated Account",
      );

      await client.setActiveAccount(created.id, true);

      expect(created.id).toBeTruthy();
      expect(created.fingerprint).toBeTruthy();
      expect(created.backup).toBeTruthy();
      expect(await client.hasOwnIdentity(created.fingerprint)).toBe(true);

      const ownContact = client.getOwnAccountById(created.id);
      expect(ownContact?.meta.label).toBe("Generated Account");

      const exportedBackup = await client.exportAccountMnemonicBackup(
        created.id,
        mnemonic,
      );
      const parsedCreated = JSON.parse(atob(created.backup));
      const parsedExported = JSON.parse(atob(exportedBackup));

      expect(parsedExported.id).toBe(parsedCreated.id);
      expect(parsedExported.fingerprint).toBe(parsedCreated.fingerprint);
      expect(parsedExported.iv).not.toBe(parsedCreated.iv);

      client.lockAccount(created.id);
      expect(await client.verifyPassphrase(created.id, passphrase)).toBe(true);

      await client.unlockAccount(created.id, passphrase);
      expect(client.getActiveAccountKey()?.isLocked).toBe(false);
    });

    it("imports a mnemonic backup into the real keystore", async () => {
      const sourceClient = await MajikSignatureClient.create({});
      const mnemonic = await sourceClient.generateMnemonic(128, "en");
      const passphrase = "import-passphrase";

      const created = await sourceClient.createAccount(
        mnemonic,
        passphrase,
        "Source",
      );

      const backup = await sourceClient.exportAccountMnemonicBackup(
        created.id,
        mnemonic,
      );

      const target = await MajikSignatureClient.create({});
      const imported = await target.importAccountFromMnemonicBackup(
        backup,
        mnemonic,
        passphrase,
        "Imported",
      );

      expect(imported.id).toBe(created.id);
      expect(imported.fingerprint).toBe(created.fingerprint);
      expect(target.getOwnAccountById(imported.id)?.meta.label).toBe(
        "Imported",
      );
    });

    it("rejects duplicate imported account IDs", async () => {
      const mnemonic = await client.generateMnemonic(128, "en");
      const passphrase = "duplicate-pass";

      const created = await client.createAccount(
        mnemonic,
        passphrase,
        "Original",
      );
      const backup = await client.exportAccountMnemonicBackup(
        created.id,
        mnemonic,
      );

      await expect(
        client.importAccountFromMnemonicBackup(
          backup,
          mnemonic,
          passphrase,
          "Duplicate",
        ),
      ).rejects.toThrow("Account already exists in the keystore");
    });

    it("updates own-account metadata through the contact directory and keystore", async () => {
      const contact = await installOwnAccount(client, keyA, ALICE_LABEL);

      await client.updateOwnAccountMeta(contact.id, {
        label: "Alice Updated",
        notes: "Updated from test",
      });

      expect(client.getOwnAccountById(contact.id)?.meta.label).toBe(
        "Alice Updated",
      );
      expect(client.getContactByID(contact.id)?.meta.notes).toBe(
        "Updated from test",
      );
    });

    it("rejects metadata updates for missing own accounts", async () => {
      await expect(
        client.updateOwnAccountMeta("missing-account", { label: "Nope" }),
      ).rejects.toThrow('Account not found in own accounts: "missing-account"');
    });

    it("resolves own identity existence by fingerprint", async () => {
      await installOwnAccount(client, keyA, ALICE_LABEL);

      expect(await client.hasOwnIdentity(keyA.fingerprint)).toBe(true);
      expect(await client.hasOwnIdentity("missing-fingerprint")).toBe(false);
    });
  });

  describe("Contact directory", () => {
    let client: MajikSignatureClient;
    let contactA: MajikContact;
    let contactB: MajikContact;

    beforeEach(async () => {
      client = await MajikSignatureClient.create({});
      contactA = await installExternalContact(client, keyA, ALICE_LABEL);
      contactB = await installExternalContact(client, keyB, BOB_LABEL);
    });

    it("adds, finds and checks contacts by ID", () => {
      expect(client.hasContact(contactA.id)).toBe(true);
      expect(client.getContactByID(contactA.id)).toBe(contactA);
      expect(client.getContactByID("missing")).toBeNull();
    });

    it("finds contacts by address and public keys", async () => {
      const address = await contactA.getAddress();

      expect(await client.hasContactByAddress(address)).toBe(true);
      expect(await client.getContactByAddress(address)).toBe(contactA);

      const contacts = await client.getContactsByPublicKey([address]);
      expect(contacts.map((c) => c.id)).toContain(contactA.id);
    });

    it("finds contacts by ID list with strict and non-strict modes", () => {
      const ids = [contactA.id, contactB.id];

      expect(client.getContactsByID(ids, false).map((c) => c.id)).toEqual(
        expect.arrayContaining([contactA.id, contactB.id]),
      );

      expect(client.getContactsByID(ids, true).map((c) => c.id)).toEqual([
        contactA.id,
        contactB.id,
      ]);
    });

    it("exports and round-trips contacts through JSON", async () => {
      const json = await client.exportContactAsJSON(contactA.id);
      const serialized = await client.exportContactAsString(contactA.id);

      expect(json).toBeTruthy();
      expect(serialized).toBeTruthy();

      await client.removeContact(contactA.id);
      expect(client.hasContact(contactA.id)).toBe(false);

      const imported = await client.importContactFromJSON(json!);
      expect(imported.success).toBe(true);
      expect(client.hasContact(contactA.id)).toBe(true);

      await client.removeContact(contactA.id);

      const importedString = await client.importContactFromString(serialized!);
      expect(importedString.success).toBe(true);
      expect(client.hasContact(contactA.id)).toBe(true);
    });

    it("exports and round-trips contacts through compressed representation", async () => {
      const compressed = await client.exportContactCompressed(contactA);

      expect(compressed).toBeTruthy();

      await client.removeContact(contactA.id);
      expect(client.hasContact(contactA.id)).toBe(false);

      const imported = await client.importContactCompressed(compressed);
      expect(imported).toBeInstanceOf(MajikContact);
      expect(imported.id).toBe(contactA.id);
      expect(imported.fingerprint).toBe(contactA.fingerprint);

      // `importContactCompressed()` decodes the contact; registering it in the
      // directory is a separate operation exposed by `addContact()`.
      await client.addContact(imported);
      expect(client.hasContact(contactA.id)).toBe(true);
    });

    it("imports the legacy V1 contact-card PNG using the desktop invite flow and persists V2", async () => {
      const invite = decodeMajikBytesPngInvite(
        loadFixture("sample-contact-card.png"),
      );

      expect(invite.trim()).not.toBe("");

      const imported = await client.importContactFromString(invite);
      expect(imported.success).toBe(true);

      const contact = client.getContactByID(
        (await client.listContacts(true)).find(
          (entry) => ![contactA.id, contactB.id].includes(entry.id),
        )?.id ?? "",
      );
      expect(contact).toBeInstanceOf(MajikContact);

      const serialized = await contact!.toJSON();
      expect(serialized.schemaVersion).toBe(2);
      expect(serialized.keys.length).toBeGreaterThan(0);

      const card = await contact!.toContactCard();
      expect(card.schemaVersion).toBe(2);
      expect(card.keys).toEqual(serialized.keys);

      const exportedInvite = await client.exportContactCompressed(contact!);
      const restored = await client.importContactCompressed(exportedInvite);
      expect((await restored.toJSON()).schemaVersion).toBe(2);
      expect(restored.getPublicKeysBase64()).toEqual(contact!.getPublicKeysBase64());

      const backup = await client.backupContacts();
      const fresh = await MajikSignatureClient.create({});
      await fresh.restoreContacts(backup);
      const restoredFromBackup = fresh.getContactByID(contact!.id);
      expect(restoredFromBackup).toBeInstanceOf(MajikContact);
      expect((await restoredFromBackup!.toJSON()).schemaVersion).toBe(2);
      expect(restoredFromBackup!.getPublicKeysBase64()).toEqual(
        contact!.getPublicKeysBase64(),
      );
    });

    it("upgrades a persisted V1 contact record to V2 during directory hydration", async () => {
      const legacyRecord: SerializedMajikContactV1 = {
        id: contactA.id,
        fingerprint: contactA.fingerprint,
        meta: { ...contactA.meta },
        publicKeyBase64: arrayToBase64(contactA.publicKey.raw),
        mlKey: contactA.mlKey,
        edPublicKeyBase64: contactA.edPublicKeyBase64,
        mlDsaPublicKeyBase64: contactA.mlDsaPublicKeyBase64,
      };

      const manager = new MajikContactManager();
      await manager.contactAdapter.save(legacyRecord);
      await manager.hydrate();

      const hydrated = manager.getContact(contactA.id);
      expect(hydrated).toBeInstanceOf(MajikContact);
      expect(hydrated!.getPublicKeysBase64()).toEqual(
        contactA.getPublicKeysBase64(),
      );

      const persisted = await manager.contactAdapter.getById(contactA.id);
      expect(persisted).toMatchObject({ schemaVersion: 2 });
      expect((persisted as { keys: unknown[] }).keys.length).toBe(
        contactA.getPublicKeys().length,
      );
    });

    it("verifies a V2 signature with an indexed contact that has no X25519 key and excludes KEM keys", async () => {
      const legacyExpected = MajikSignatureRecordV1.expectedSignerFromKey(keyB);
      const contact = new MajikContact({
        id: "indexed-signing-contact",
        fingerprint: keyB.fingerprint,
        meta: { label: "Indexed signer" },
        keys: [
          {
            id: KeyId.ED25519,
            publicKey: base64ToUint8Array(legacyExpected.edPublicKey),
          },
          {
            id: KeyId.ML_DSA_87,
            publicKey: base64ToUint8Array(legacyExpected.mlDsaPublicKey),
          },
          {
            id: KeyId.ML_KEM_768,
            publicKey: keyB.mlKemPublicKey,
          },
        ],
      });

      await client.addContact(contact);

      const signature = await MajikSignatureRecordV2.sign(
        DUMMY_CONTENT,
        keyB,
        { algorithms: [KeyId.ED25519, KeyId.ML_DSA_87] },
      );
      const verification = await client.verifyWithContact(
        DUMMY_CONTENT,
        signature,
        contact.id,
      );

      expect(verification.valid).toBe(true);
      expect(contact.hasPublicKey(KeyId.X25519)).toBe(false);
      expect(contact.hasPublicKey(KeyId.ML_KEM_768)).toBe(true);

      const expectedSigner = client.buildExpectedSignersV2([
        { contactId: contact.id },
      ])[0];
      expect(expectedSigner.keys.map((entry) => entry.id)).toEqual([
        KeyId.ED25519,
        KeyId.ML_DSA_87,
      ]);
    });

    it("updates contact metadata", async () => {
      await client.updateContactMeta(contactA.id, {
        label: "Renamed Alice",
        notes: "trusted",
      });

      const updated = client.getContactByID(contactA.id)!;
      expect(updated.meta.label).toBe("Renamed Alice");
      expect(updated.meta.notes).toBe("trusted");
    });

    it("lists contacts with and without own accounts", async () => {
      const ownClient = await MajikSignatureClient.create({});
      await installOwnAccount(ownClient, keyC, CAROL_LABEL);
      await installExternalContact(ownClient, keyD, DAVE_LABEL);

      expect(ownClient.listContacts(false).map((c) => c.id)).toEqual([keyD.id]);
      expect(ownClient.listContacts(true).map((c) => c.id)).toEqual(
        expect.arrayContaining([keyC.id, keyD.id]),
      );
    });

    it("rejects invalid contact arguments", async () => {
      expect(() => client.getContactByID(" ")).toThrow("Invalid contact ID");
      expect(() => client.hasContact(" ")).toThrow("Invalid contact ID");

      await expect(client.getContactByAddress(" ")).rejects.toThrow(
        "Invalid public key address",
      );
      await expect(client.hasContactByAddress(" ")).rejects.toThrow(
        "Invalid contact public key address",
      );
      expect(() => client.getContactsByID([])).toThrow(
        "At least 1 id is required",
      );
      await expect(client.getContactsByPublicKey([])).rejects.toThrow(
        "At least 1 public key is required",
      );
      await expect(client.importContactFromString("")).rejects.toThrow(
        "Invalid contact string",
      );
      await expect(client.importContactCompressed("")).rejects.toThrow(
        "Invalid contact string",
      );
    });

    it("removes contacts and clears the directory", async () => {
      await client.removeContact(contactA.id);
      expect(client.hasContact(contactA.id)).toBe(false);

      await client.clearDirectory();
      expect(client.listContacts(true)).toHaveLength(0);
    });
  });

  describe("Contact groups, favorites and blocked directory", () => {
    let client: MajikSignatureClient;
    let contactA: MajikContact;
    let contactB: MajikContact;

    beforeEach(async () => {
      client = await MajikSignatureClient.create({});
      contactA = await installExternalContact(client, keyA, ALICE_LABEL);
      contactB = await installExternalContact(client, keyB, BOB_LABEL);
    });

    it("creates, adds and queries user groups", async () => {
      const returned = await client.createGroup(
        "engineering",
        "Engineering",
        { description: "Developers" },
        [contactA.id],
      );

      expect(returned).toBe(client);
      expect(client.hasGroup("engineering")).toBe(true);
      expect(client.getContactGroup("engineering")?.meta.name).toBe(
        "Engineering",
      );
      expect(
        client.getContactsInGroup("engineering").map((c) => c.id),
      ).toContain(contactA.id);
      expect(
        client.getContactsInGroupSorted("engineering").map((c) => c.id),
      ).toContain(contactA.id);
    });

    it("adds and removes group membership through all public helpers", async () => {
      await client.createGroup("engineering-2", "Engineering 2");

      await client.addContactToGroup("engineering-2", contactA.id);
      await client.addContactsToGroup("engineering-2", [contactB.id]);

      expect(client.isContactInGroup("engineering-2", contactA.id)).toBe(true);
      expect(client.isContactInGroup("engineering-2", contactB.id)).toBe(true);
      expect(
        client.getGroupsForContact(contactA.id).map((g) => g.id),
      ).toContain("engineering-2");
      expect(client.getGroupIdsForContact(contactA.id)).toContain(
        "engineering-2",
      );

      await client.removeContactFromGroup("engineering-2", contactA.id);
      expect(client.isContactInGroup("engineering-2", contactA.id)).toBe(false);

      await client.createGroup("engineering-3", "Engineering 3");
      await client.moveContactBetweenGroups(
        contactB.id,
        "engineering-2",
        "engineering-3",
      );

      expect(client.isContactInGroup("engineering-3", contactB.id)).toBe(true);
      expect(client.isContactInGroup("engineering-2", contactB.id)).toBe(false);
    });

    it("adds/removes arbitrary groups", async () => {
      await client.createGroup("group-4", "Group 4");
      const group = client.getContactGroup("group-4");
      expect(group).toBeDefined();

      await client.removeGroup("group-4");
      expect(client.hasGroup("group-4")).toBe(false);

      await client.addGroup(group!);
      expect(client.hasGroup("group-4")).toBe(true);

      const response = await client.removeGroup("group-4");
      expect(response.success).toBe(true);
      expect(client.hasGroup("group-4")).toBe(false);
    });

    it("updates and lists groups", async () => {
      await client.createGroup("group-5", "Old Name");

      await client.updateGroupMeta("group-5", {
        name: "New Name",
        description: "New Description",
        color: "#EA7F05",
      });

      expect(client.getGroupOrThrow("group-5").meta.name).toBe("New Name");
      expect(
        client.listUserGroups().some((group) => group.id === "group-5"),
      ).toBe(true);
      expect(
        client.listContactGroups().some((group) => group.id === "group-5"),
      ).toBe(true);
      expect(client.listSystemGroups().every((group) => group.isSystem)).toBe(
        true,
      );
    });

    it("manages favorites and blocked contacts", async () => {
      await client.addContactToFavorites(contactA.id);
      expect(client.isContactFavorite(contactA.id)).toBe(true);
      expect(client.getFavoritesGroup().listMemberIds()).toContain(contactA.id);
      expect(client.getFavoriteContacts().map((c) => c.id)).toContain(
        contactA.id,
      );

      await client.removeContactFromFavorites(contactA.id);
      expect(client.isContactFavorite(contactA.id)).toBe(false);

      const blockedContact = MajikContact.create(
        "blocked-contact",
        keyB.publicKey,
        arrayToBase64(keyB.mlKemPublicKey),
        keyB.fingerprint,
        { label: "Blocked", blocked: true },
        MajikSignature.expectedSignerFromKey(keyB).edPublicKey,
        MajikSignature.expectedSignerFromKey(keyB).mlDsaPublicKey,
      );
      await client.addContact(blockedContact);

      const blockedGroup = client.getBlockedGroup();
      expect(blockedGroup.id).toBeDefined();

      // Block status is represented by membership in the system blocked group.
      await client.addContactToGroup(blockedGroup.id, blockedContact.id);

      expect(client.isContactBlocked(blockedContact.id)).toBe(true);
      expect(client.getBlockedContacts().map((c) => c.id)).toContain(
        blockedContact.id,
      );

      await client.removeContactFromGroup(blockedGroup.id, blockedContact.id);
      expect(client.isContactBlocked(blockedContact.id)).toBe(false);
    });
  });

  describe("User app preferences", () => {
    it("persists preference values and exposes all convenience getters", async () => {
      const client = await MajikSignatureClient.create({});

      const defaults = {
        analytics: await client.isAnalyticsEnabled(),
        autoSeal: await client.isAutoSealEnabled(),
        defaultToTSA: await client.isDefaultToTSAEnabled(),
        defaultToDetached: await client.isDefaultToDetachedEnabled(),
        autoLockOnMinimize: await client.isAutoLockOnMinimizeEnabled(),
        autoLockInterval: await client.autoLockInterval(),
        onetimeUnlock: await client.isOnetimeUnlockEnabled(),
        autoSaveAfterSign: await client.isAutoSaveAfterSignEnabled(),
        autoSaveAfterSeal: await client.isAutoSaveAfterSealEnabled(),
        autoSaveAfterNotarize: await client.isAutoSaveAfterNotarizeEnabled(),
      };

      const preferences = await client.getUserAppPreferences();

      preferences.privacy.shareAnalytics = true;
      preferences.signing.autoSeal = true;
      preferences.signing.defaultToTSA = true;
      preferences.signing.defaultToDetached = true;
      preferences.security ??= {};
      preferences.security.key ??= {};
      preferences.security.key.autoLockOnMinimize = true;
      preferences.security.key.autoLockInterval = 30;
      preferences.security.key.onetimeUnlock = false;
      preferences.signing.autosave = {
        afterSign: { enabled: true },
        afterSeal: { enabled: true },
        afterNotary: { enabled: true },
      };

      await client.setUserAppPreferences(preferences);

      expect(await client.isAnalyticsEnabled()).toBe(true);
      expect(await client.isAutoSealEnabled()).toBe(true);
      expect(await client.isDefaultToTSAEnabled()).toBe(true);
      expect(await client.isDefaultToDetachedEnabled()).toBe(true);
      expect(await client.isAutoLockOnMinimizeEnabled()).toBe(true);
      expect(await client.autoLockInterval()).toBe(30);
      expect(await client.isOnetimeUnlockEnabled()).toBe(false);
      expect(await client.isAutoSaveAfterSignEnabled()).toBe(true);
      expect(await client.isAutoSaveAfterSealEnabled()).toBe(true);
      expect(await client.isAutoSaveAfterNotarizeEnabled()).toBe(true);

      await client.removeUserAppPreferences();
      expect(await client.getUserAppPreferences()).toBeDefined();

      await client.resetUserAppPreferences();

      expect(await client.isAnalyticsEnabled()).toBe(defaults.analytics);
      expect(await client.isAutoSealEnabled()).toBe(defaults.autoSeal);
      expect(await client.isDefaultToTSAEnabled()).toBe(defaults.defaultToTSA);
      expect(await client.isDefaultToDetachedEnabled()).toBe(
        defaults.defaultToDetached,
      );
      expect(await client.isAutoLockOnMinimizeEnabled()).toBe(
        defaults.autoLockOnMinimize,
      );
      expect(await client.autoLockInterval()).toBe(defaults.autoLockInterval);
      expect(await client.isOnetimeUnlockEnabled()).toBe(
        defaults.onetimeUnlock,
      );
      expect(await client.isAutoSaveAfterSignEnabled()).toBe(
        defaults.autoSaveAfterSign,
      );
      expect(await client.isAutoSaveAfterSealEnabled()).toBe(
        defaults.autoSaveAfterSeal,
      );
      expect(await client.isAutoSaveAfterNotarizeEnabled()).toBe(
        defaults.autoSaveAfterNotarize,
      );
    });
  });

  describe("History and activity logs", () => {
    let client: MajikSignatureClient;

    beforeEach(async () => {
      client = await MajikSignatureClient.create({});
      await installOwnAccount(client, keyA, ALICE_LABEL);
    });

    it("records history and activity through real signing/contact actions", async () => {
      const external = await installExternalContact(client, keyB, BOB_LABEL);

      await client.sign(DUMMY_CONTENT, { contentType: "text/plain" });
      await client.addContactToFavorites(external.id);

      await flushAsyncWork();

      const history = client.listHistoryForActiveAccount();
      const activity = client.listActivityForActiveAccount();

      expect(history.length).toBeGreaterThan(0);
      expect(activity.length).toBeGreaterThan(0);
      expect(
        history.some((entry) => entry.historyType === HistoryTypes.SIGN),
      ).toBe(true);
      expect(
        history.some((entry) => entry.status === HistoryStatuses.SUCCESS),
      ).toBe(true);
    });

    it("round-trips tagged V2 digests while preserving legacy V1 history", async () => {
      const v2 = await client.sign("history hash v2");
      const v1 = await client.sign("history hash v1", {
        protocolVersion: 1,
      });
      await flushAsyncWork();

      const v2Reference = `${v2.contentHashAlgorithm}:${v2.contentHash}`;
      const logs = client.listHistoryForActiveAccount();
      const v2Entry = logs.find((entry) => entry.reference_id === v2Reference);
      const v1Entry = logs.find((entry) => entry.reference_id === v1.contentHash);

      expect(v2Entry?.operation.digest).toBe(v2.contentHash);
      expect(v2Entry?.operation.digestAlgorithm).toBe(v2.contentHashAlgorithm);
      expect(v2Entry?.operation.digestEntry).toEqual(v2.contentHashEntry);
      expect(v1Entry?.operation.digest).toBe(v1.contentHash);
      expect(v1Entry?.operation.digestAlgorithm).toBeUndefined();
      expect(v1Entry?.operation.digestEntry).toBeUndefined();

      await client.hydrateLogsForActiveAccount();
      const hydratedLogs = client.listHistoryForActiveAccount();
      const restoredV2 = hydratedLogs.find(
        (entry) => entry.reference_id === v2Reference,
      );
      const restoredV1 = hydratedLogs.find(
        (entry) => entry.reference_id === v1.contentHash,
      );

      expect(restoredV2?.operation.digest).toBe(v2.contentHash);
      expect(restoredV2?.operation.digestAlgorithm).toBe(v2.contentHashAlgorithm);
      expect(restoredV2?.operation.digestEntry).toEqual(v2.contentHashEntry);
      expect(restoredV1?.reference_id).toBe(v1.contentHash);
      expect(restoredV1?.operation.digest).toBe(v1.contentHash);
      expect(restoredV1?.operation.digestAlgorithm).toBeUndefined();
      expect(restoredV1?.operation.digestEntry).toBeUndefined();
    });

    it("clears and restarts logs for the active account", async () => {
      await client.sign(DUMMY_CONTENT);
      await flushAsyncWork();

      expect(client.listHistoryForActiveAccount().length).toBeGreaterThan(0);

      await client.clearHistoryLogsForActiveAccount();
      await client.clearActivityLogsForActiveAccount();

      expect(client.listHistoryForActiveAccount()).toHaveLength(0);
      expect(client.listActivityForActiveAccount()).toHaveLength(0);

      await client.restartLogsForActiveAccount();
      await flushAsyncWork();

      const activity = client.listActivityForActiveAccount();
      expect(activity).toHaveLength(1);
      expect(activity[0].reference_id).toBe("logs-restarted");
    });

    it("hydrates account-scoped logs after explicit hydration", async () => {
      await client.sign("hydrate logs");
      await flushAsyncWork();

      await expect(
        client.hydrateLogsForActiveAccount(),
      ).resolves.toBeUndefined();
      expect(client.listHistoryForActiveAccount().length).toBeGreaterThan(0);
    });

    it("rejects account-scoped log operations without an active account", async () => {
      const emptyClient = await MajikSignatureClient.create({});

      await expect(emptyClient.hydrateLogsForActiveAccount()).rejects.toThrow(
        "No active account — call setActiveAccount() first",
      );
      await expect(
        emptyClient.clearHistoryLogsForActiveAccount(),
      ).rejects.toThrow("No active account — call setActiveAccount() first");
      await expect(
        emptyClient.clearActivityLogsForActiveAccount(),
      ).rejects.toThrow("No active account — call setActiveAccount() first");
    });
  });

  describe("Core signing", () => {
    let client: MajikSignatureClient;

    beforeEach(async () => {
      client = await MajikSignatureClient.create({});
      await installOwnAccount(client, keyA, ALICE_LABEL);
      await installOwnAccount(client, keyB, BOB_LABEL);
      await client.setActiveAccount(keyA.id, true);
    });

    it("signs string content with real Ed25519 + ML-DSA signatures", async () => {
      const result = await client.sign(DUMMY_CONTENT, {
        contentType: "text/plain",
      });

      expect(result.signature).toBeInstanceOf(MajikSignatureRecordV3);
      expect(result.signerId).toBe(keyA.fingerprint);
      expect(result.contentHash).toBeTruthy();
      expect(result.timestamp).toBeTruthy();
      if (!(result.signature instanceof MajikSignatureRecordV3)) {
        throw new Error("Expected a V3 signature record");
      }
      expect(result.signature.keys).toHaveLength(2);
      expect(result.signature.algorithms).toEqual(
        expect.arrayContaining(["classic:ed25519", "pq:ml-dsa-87"]),
      );
    });

    it("supports signText, signAndSerialize and signToJSON", async () => {
      const textSignature = await client.signText("Hello text");
      expect(textSignature).toBeInstanceOf(MajikSignatureRecordV3);

      const serialized = await client.signAndSerialize("Hello serialized");
      expect(typeof serialized).toBe("string");

      const json = await client.signToJSON("Hello JSON");
      expect(json.signerId).toBe(keyA.fingerprint);

      await expect(client.signText("  ")).rejects.toThrow(
        "signText: text must be a non-empty string",
      );
    });

    it("supports signAndDetach and metadata/deserialize helpers", async () => {
      const detached = await client.signAndDetach("Detached payload");
      expect(detached.signature).toBeInstanceOf(MajikSignatureRecordV3);
      expect(typeof detached.serialized).toBe("string");

      const restored = client.deserializeSignature(detached.serialized);
      expect(restored).toBeInstanceOf(MajikSignatureRecordV3);
      expect(restored.signerId).toBe(keyA.fingerprint);

      const metadata = client.getSignatureMetadata(detached.serialized);
      expect(metadata?.signerId).toBe(keyA.fingerprint);
      expect(metadata?.contentHashEntry).toEqual(detached.signature.contentHash.toJSON());
      expect(client.getSignatureMetadata("not-a-signature")).toBeNull();
    });

    it("signs content with an explicitly selected account", async () => {
      const result = await client.signContent("Signed by Bob", {
        accountId: keyB.id,
        contentType: "text/plain",
      });

      expect(result.signerId).toBe(keyB.fingerprint);
    });

    it("signs a file, extracts metadata, detects signing, and strips the signature", async () => {
      const source = blobFromText("File content", "text/plain");
      const { blob: signedBlob, signature } = await client.signFile(source, {
        contentType: "text/plain",
      });

      expect(signature.signerId).toBe(keyA.fingerprint);
      expect(
        await client.isFileSigned(signedBlob, { mimeType: "text/plain" }),
      ).toBe(true);

      const extracted = await client.extractSignature(signedBlob, {
        mimeType: "text/plain",
      });
      expect(extracted).toHaveLength(1);
      expect(extracted[0].contentHash.toJSON()).toEqual(signature.contentHash.toJSON());

      const info = await client.getFileSignatureInfo(signedBlob, {
        mimeType: "text/plain",
      });
      expect(info[0].signerId).toBe(keyA.fingerprint);

      const strippedV2 = await client.stripSignature(signedBlob, {
        mimeType: "text/plain",
      });
      expect(
        await client.isFileSigned(strippedV2, { mimeType: "text/plain" }),
      ).toBe(false);
      expect(await strippedV2.text()).toBe("File content");

      const legacySigned = await client.signFile(source, {
        protocolVersion: 1,
        contentType: "text/plain",
      });
      expect(await client.getV2Envelope(legacySigned.blob)).toBeNull();
      expect(await client.extractSignature(legacySigned.blob)).toHaveLength(1);
      const stripped = await client.stripSignature(legacySigned.blob, {
        mimeType: "text/plain",
      });
      expect(
        await client.isFileSigned(stripped, { mimeType: "text/plain" }),
      ).toBe(false);
      expect(await stripped.text()).toBe("File content");
    });

    it("resigns an existing signed file", async () => {
      const original = blobFromText("Resign me");
      const first = await client.signFile(original, {
        contentType: "text/plain",
      });

      const second = await client.resignFile(first.blob, {
        contentType: "text/plain",
      });

      const signatures = await client.extractSignature(second.blob);
      expect(signatures).toHaveLength(1);
      expect(signatures[0].signerId).toBe(keyA.fingerprint);
      expect(second.envelope.policy).toEqual(first.envelope.policy);
    });

    it("rejects embedded verification after file bytes are tampered", async () => {
      const signed = await client.signFile(blobFromText("Tamper embedded"));

      const bytes = new Uint8Array(await signed.blob.arrayBuffer());
      bytes[0] ^= 0xff;

      const tampered = new Blob([bytes], { type: signed.blob.type });
      const results = await client.verifyFile(tampered, {
        key: keyA,
        mimeType: "text/plain",
      });

      //   expect(results.valid.length).toBeGreaterThan(0);
      expect(results.valid).toBe(false);
    });

    it("batch-signs files and returns isolated results for each file", async () => {
      const fixture1 = FILE_FIXTURES[0];
      const fixture2 = FILE_FIXTURES[4];
      const fixture3 = FILE_FIXTURES[5];

      const fileContent1 = loadFixture(fixture1.file);
      const fileContent2 = loadFixture(fixture2.file);
      const fileContent3 = loadFixture(fixture3.file);

      const blob1 = new Blob([fileContent1 as BlobPart], {
        type: fixture1.contentType,
      });

      const blob2 = new Blob([fileContent2 as BlobPart], {
        type: fixture2.contentType,
      });

      const blob3 = new Blob([fileContent3 as BlobPart], {
        type: fixture3.contentType,
      });

      const files = [
        {
          file: blob1,
          contentType: fixture1.contentType,
        },
        {
          file: blob2,
          contentType: fixture2.contentType,
        },
        {
          file: blob3,
          contentType: fixture3.contentType,
        },
      ];

      const results = await client.batchSignFiles(files);

      expect(results).toHaveLength(3);
      expect(results.every((result) => result.error === null)).toBe(true);
      expect(results.every((result) => result.signature)).toBe(true);

      for (const result of results) {
        expect(result.blob).toBeInstanceOf(Blob);
        expect(result.serialized).toBeTruthy();
      }
    });

    describe("File type signing", () => {
      it.each(FILE_FIXTURES)(
        "should sign $label ($file) content correctly",
        async ({ file, contentType }) => {
          const fileContent = loadFixture(file);
          const blob = new Blob([fileContent as BlobPart], {
            type: contentType,
          });
          const { signature } = await client.signFile(blob, {
            contentType,
          });

          expect(signature).toBeInstanceOf(MajikSignatureRecordV3);
          expect(signature.version).toBe(3);
          expect(signature.signerId).toBe(keyA.fingerprint);
          expect(signature.contentType).toBe(contentType);
          expect(signature.contentHash).toBeDefined();
          expect(signature.keys).toHaveLength(2);
          expect(signature.signatures.map((entry) => entry.alg)).toEqual(expect.arrayContaining(["classic:ed25519", "pq:ml-dsa-87"]));
        },
      );
    });
  });

  describe("Verification and trusted signer resolution", () => {
    let client: MajikSignatureClient;

    beforeEach(async () => {
      client = await MajikSignatureClient.create({});
      await installOwnAccount(client, keyA, ALICE_LABEL);
      await installExternalContact(client, keyB, BOB_LABEL);
      await client.setActiveAccount(keyA.id, true);
    });

    it("verifies valid content and rejects tampered content", async () => {
      const signature = await client.signContent(DUMMY_CONTENT);

      const valid = await client.verify(DUMMY_CONTENT, signature);
      expect(valid.valid).toBe(true);
      expect(valid.signerId).toBe(keyA.fingerprint);

      const invalid = await client.verify("Tampered content", signature);
      expect(invalid.valid).toBe(false);
    });

    it("rejects malformed and unsupported signature records without cross-version fallback", () => {
      expect(() => client.deserializeSignature("not valid base64!")).toThrow();
      expect(() =>
        client.deserializeSignature(JSON.stringify({ version: 99 })),
      ).toThrow(/version|unsupported/i);
    });

    it("round-trips V1 and V2 signature records through core CBOR dispatch", async () => {
      const v2 = await client.signContent(DUMMY_CONTENT, { protocolVersion: 2 });
      const restoredV2 = client.deserializeSignatureCBOR(v2.toCBOR());

      expect(restoredV2).toBeInstanceOf(MajikSignatureRecordV2);
      expect(client.getSignatureProtocolVersion(restoredV2)).toBe(2);
      expect((await client.verify(DUMMY_CONTENT, restoredV2)).valid).toBe(true);

      const v1 = await client.signContent(DUMMY_CONTENT, {
        protocolVersion: 1,
      });
      const restoredV1 = client.deserializeSignatureCBOR(v1.toCBOR());

      expect(restoredV1).toBeInstanceOf(MajikSignatureRecordV1);
      expect(client.getSignatureProtocolVersion(restoredV1)).toBe(1);
      expect((await client.verify(DUMMY_CONTENT, restoredV1)).valid).toBe(true);
    });

    it("keeps V1 raw signing and verification available by explicit version", async () => {
      const signature = await client.signContent(DUMMY_CONTENT, {
        protocolVersion: 1,
      });

      expect(signature).toBeInstanceOf(MajikSignatureRecordV1);
      expect(signature.version).toBe(1);
      const result = await client.verify(DUMMY_CONTENT, signature);
      expect(result.valid).toBe(true);
      expect(result.signerId).toBe(keyA.fingerprint);

      const restored = client.deserializeSignature(signature.serialize());
      expect(restored).toBeInstanceOf(MajikSignatureRecordV1);
    });

    it("verifies content through the higher-level verifyContent helper", async () => {
      const signature = await client.signContent("verifyContent payload");

      const result = await client.verifyContent(
        "verifyContent payload",
        signature,
        { contactId: keyA.id },
      );

      expect(result.valid).toBe(true);
      expect(result.signerId).toBe(keyA.fingerprint);
    });

    it("verifies with the local account's trusted public keys", async () => {
      const signature = await client.signContent(DUMMY_CONTENT);

      const result = await client.verifyWithAccount(
        DUMMY_CONTENT,
        signature,
        keyA.id,
      );

      expect(result.valid).toBe(true);
      expect(result.signerId).toBe(keyA.fingerprint);
    });

    it("verifies with a real contact and resolves its label", async () => {
      const signature = await MajikSignature.sign(DUMMY_CONTENT, keyB, {
        contentType: "text/plain",
      });

      const result = await client.verifyWithContact(
        DUMMY_CONTENT,
        signature,
        keyB.id,
      );

      expect(result.valid).toBe(true);
      expect(result.signerId).toBe(keyB.fingerprint);
      expect(result.signerLabel).toBe(BOB_LABEL);
    });

    it("rejects a contact verification when envelope signer and contact fingerprint differ", async () => {
      const signature = await MajikSignature.sign(DUMMY_CONTENT, keyB);

      const mismatched = MajikContact.create(
        "mismatched-contact",
        keyA.publicKey,
        arrayToBase64(keyA.mlKemPublicKey),
        keyA.fingerprint,
        { label: "Mismatched" },
        MajikSignatureRecordV1.expectedSignerFromKey(keyA).edPublicKey,
        MajikSignatureRecordV1.expectedSignerFromKey(keyA).mlDsaPublicKey,
      );

      await client.addContact(mismatched);

      const result = await client.verifyWithContact(
        DUMMY_CONTENT,
        signature,
        mismatched.id,
      );

      expect(result.valid).toBe(false);
      expect(result.reason).toBe("Signer does not match contact");
    });

    it("verifies text and detached signatures", async () => {
      const signature = await client.signText("Detached text");

      const textResult = await client.verifyText("Detached text", signature, {
        contactId: keyA.id,
      });
      expect(textResult.valid).toBe(true);

      const serialized = signature.serialize();
      const detachedResult = await client.verifyDetached(
        "Detached text",
        serialized,
        { contactId: keyA.id },
      );
      expect(detachedResult.valid).toBe(true);

      await expect(client.verifyText("", serialized)).rejects.toThrow(
        "verifyText: text must be a non-empty string",
      );
      await expect(client.verifyDetached("content", "")).rejects.toThrow(
        "verifyDetached: serializedSignature must be a non-empty string",
      );
    });

    it("batch-verifies signatures and supports per-file verification inputs", async () => {
      const signed1 = await client.signFile(blobFromText("Batch 1"));
      const signed2 = await client.signFile(blobFromText("Batch 2"));

      const results = await client.batchVerifyFiles(
        [
          signed1.blob,
          {
            file: signed2.blob,
            mimeType: "text/plain",
            expectedSignerId: keyA.fingerprint,
          },
        ],
        { contactId: keyA.id },
      );

      expect(results).toHaveLength(2);
      expect(results.every((result) => result.valid)).toBe(true);
      expect(results.every((result) => result.error === null)).toBe(true);
    });

    it("verifies an embedded signed file through verifyFile", async () => {
      const signed = await client.signFile(blobFromText("direct verifyFile"));

      const results = await client.verifyFile(signed.blob, {
        contactId: keyA.id,
        mimeType: "text/plain",
      });

      //   expect(results.length).toBeGreaterThan(0);
      expect(results.valid).toBe(true);
      expect(results.signerId).toBe(keyA.fingerprint);
    });

    it("preserves the complete V2 file verification result and trusted key source", async () => {
      const signed = await client.signFile(blobFromText("V2 file verification"), { protocolVersion: 2 });
      const result = await client.verifyFile(signed.blob, {
        key: keyA,
        mimeType: "text/plain",
      });

      expect(result.valid).toBe(true);
      expect(result.contentHashEntry?.alg).toBeTruthy();
      expect(result.fileVerification?.results[0]?.keySource).toBe("caller");
      expect(result.fileVerification?.policyIntegrity.valid).toBe(true);
      expect(result.fileVerification?.versionChainIntegrity.valid).toBe(true);
      expect(result.fileVerification?.sealIntegrity.valid).toBe(true);
    });

    it("returns useful results from verifyBatch", async () => {
      const sig1 = await client.signContent("one");
      const sig2 = await client.signContent("two");

      const results = await client.verifyBatch("one", [sig1, sig2]);

      expect(results).toHaveLength(2);
      expect(results[0].valid).toBe(true);
      expect(results[1].valid).toBe(false);
    });

    it("gets signing public keys from the real account", async () => {
      const publicKeys = await client.getSigningPublicKeys(keyA.id);

      expect(publicKeys.signerId).toBe(keyA.fingerprint);
      expect(publicKeys.edPublicKey).toBeInstanceOf(Uint8Array);
      expect(publicKeys.mlDsaPublicKey).toBeInstanceOf(Uint8Array);
    });

    it("resolves signer labels from own accounts and external contacts", async () => {
      expect(client.resolveSignerLabel(keyA.id)).toBe(ALICE_LABEL);
      expect(client.resolveSignerLabel(keyB.id)).toBe(BOB_LABEL);
      expect(client.resolveSignerLabel("12345678901234567890")).toBe(
        "1234567890123456…",
      );
    });
  });

  describe("Detached file signing and verification", () => {
    let client: MajikSignatureClient;

    beforeEach(async () => {
      client = await MajikSignatureClient.create({});
      await installOwnAccount(client, keyA, ALICE_LABEL);
      await installOwnAccount(client, keyB, BOB_LABEL);
      await client.setActiveAccount(keyA.id, true);
    });

    it("signs and verifies a detached text file", async () => {
      const file = blobFromText("Detached file");

      const signed = await client.signFileDetached(file, {
        contentType: "text/plain",
      });

      expect(signed.blob).toBeInstanceOf(Blob);
      expect(signed.envelope).toBeInstanceOf(MajikSignatureEnvelopeV3);
      expect(signed.signature.signerId).toBe(keyA.fingerprint);

      const result = await client.verifyFileDetached(
        signed.blob,
        signed.envelope,
        { key: keyA },
      );

      expect(result.valid).toBe(true);
    });

    it("preserves exact ODT bytes for new detached signatures and verifies through the client", async () => {
      const mimeType = "application/vnd.oasis.opendocument.text";
      const originalBytes = zipSync(
        {
          mimetype: strToU8(mimeType),
          "content.xml": strToU8("<office:document-content/>"),
          "META-INF/manifest.xml": strToU8("<manifest:manifest/>"),
        },
        { level: 0 },
      );
      const file = new Blob([originalBytes], { type: mimeType });

      const signed = await client.signFileDetached(file, {
        contentType: mimeType,
      });

      expect(new Uint8Array(await signed.blob.arrayBuffer())).toEqual(originalBytes);

      const verification = await client.verifyFileDetached(
        signed.blob,
        signed.envelope,
        { key: keyA },
      );

      expect(verification.valid).toBe(true);
      expect(verification.contentVerified).toBe(true);
    });

    it("retains compatibility with legacy canonicalized-ZIP detached ODT signatures", async () => {
      const mimeType = "application/vnd.oasis.opendocument.text";
      const originalBytes = zipSync(
        {
          mimetype: strToU8(mimeType),
          "content.xml": strToU8("<office:document-content/>"),
          "META-INF/manifest.xml": strToU8("<manifest:manifest/>"),
        },
        { level: 0 },
      );
      const file = new Blob([originalBytes], { type: mimeType });
      const legacyCanonicalBytes = await new OfficeHandler().strip(originalBytes);
      const legacySignature = await MajikSignatureRecordV2.sign(
        legacyCanonicalBytes,
        keyA,
        { contentType: mimeType },
      );
      const legacyEnvelope = MajikSignatureEnvelopeV2.empty().withSignature(
        legacySignature,
      );

      const verification = await client.verifyFileDetached(
        file,
        legacyEnvelope,
        { key: keyA },
      );

      expect(verification.valid).toBe(true);
      expect(verification.fileVerification?.fileContentValid).toBe(true);
    });

    it("supports detached multi-signature composition with an existing envelope", async () => {
      const file = blobFromText("Detached multi-sig");

      const first = await client.signFileDetached(file, {
        contentType: "text/plain",
      });

      const second = await client.signFileDetached(first.blob, {
        accountId: keyB.id,
        contentType: "text/plain",
        existingEnvelope: first.envelope,
      });

      expect(second.envelope.signatures).toHaveLength(2);

      const resultsA = await client.verifyFileDetached(
        second.blob,
        second.envelope,
        {
          key: keyA,
          expectedSignerId: keyA.fingerprint,
          allowEmbeddedSigners: true,
        },
      );
      const resultsB = await client.verifyFileDetached(
        second.blob,
        second.envelope,
        {
          key: keyB,
          expectedSignerId: keyB.fingerprint,
          allowEmbeddedSigners: true,
        },
      );

      expect(resultsA.valid).toBe(true);
      expect(resultsA.keySource).toBe("caller");
      const otherSigner = resultsA.fileVerification?.results.find(
        (entry) =>
          "verification" in entry &&
          entry.verification.signerId === keyB.fingerprint,
      );
      expect(
        otherSigner && "keySource" in otherSigner
          ? otherSigner.keySource
          : undefined,
      ).toBe("embedded");
      expect(resultsB.valid).toBe(true);
      expect(resultsB.keySource).toBe("caller");
    });

    it("rejects detached verification after content tampering", async () => {
      const file = blobFromText("Tamper detached");

      const signed = await client.signFileDetached(file, {
        contentType: "text/plain",
      });

      const original = new Uint8Array(await signed.blob.arrayBuffer());
      original[0] ^= 0xff;

      const result = await client.verifyFileDetached(
        new Blob([original], { type: signed.blob.type }),
        signed.envelope,
        { key: keyA },
      );

      expect(result.valid).toBe(false);
    });

    it("extracts and verifies every detached signature", async () => {
      const first = await client.signFileDetached(blobFromText("all sigs"), {
        contentType: "text/plain",
      });
      const second = await client.signFileDetached(first.blob, {
        accountId: keyB.id,
        contentType: "text/plain",
        existingEnvelope: first.envelope,
      });

      const all = await client.verifyFileDetachedAllSignatures(
        second.blob,
        second.envelope,
      );

      expect(all).toHaveLength(2);
      expect(all.every((result) => result.valid)).toBe(true);
      expect(all.map((result) => result.signerId)).toEqual(
        expect.arrayContaining([keyA.fingerprint, keyB.fingerprint]),
      );
    });
  });

  describe("File verification helpers, revisions and multi-signature inspection", () => {
    let client: MajikSignatureClient;

    beforeEach(async () => {
      client = await MajikSignatureClient.create({});
      await installOwnAccount(client, keyA, ALICE_LABEL);
      await installOwnAccount(client, keyB, BOB_LABEL);
      await installOwnAccount(client, keyC, CAROL_LABEL);
      await client.setActiveAccount(keyA.id, true);
    });

    it("verifies every embedded signature and labels known signers", async () => {
      const base = blobFromText("embedded all signatures");
      const first = await client.signFile(base, {
        contentType: "text/plain",
        expectedSigners: [
          MajikSignatureClient.expectedSignerFromKey(keyA),
          MajikSignatureClient.expectedSignerFromKey(keyB),
        ],
      });

      const second = await client.signFile(first.blob, {
        accountId: keyB.id,
        contentType: "text/plain",
      });

      const results = await client.verifyFileAllSignatures(second.blob, {
        mimeType: "text/plain",
      });

      expect(results).toHaveLength(2);
      expect(results.every((result) => result.valid)).toBe(true);
      expect(results.map((r) => r.signerLabel)).toEqual(
        expect.arrayContaining([ALICE_LABEL, BOB_LABEL]),
      );
    });

    it("supports file revision chains and verifies supplied revisions", async () => {
      const v1 = await client.signFile(blobFromText("version one"), {
        protocolVersion: 2,
        contentType: "text/plain",
      });

      const v2Source = blobFromText("version two");
      const v2 = await client.signFile(v2Source, {
        protocolVersion: 2,
        contentType: "text/plain",
        priorSignedFile: v1.blob,
        accountId: keyB.id,
      });

      const v3 = await client.signFile(blobFromText("version three"), {
        protocolVersion: 2,
        contentType: "text/plain",
        priorSignedFile: v2.blob,
        accountId: keyC.id,
      });

      const chainResult = await client.verifyFileChain(v3.blob, {
        protocolVersion: 2,
        mimeType: "text/plain",
      });

      expect("version" in chainResult).toBe(true);
      if (!("version" in chainResult)) {
        throw new Error("Expected the V2 chain-verification result");
      }
      expect(chainResult.chainValid).toBe(true);
      expect(chainResult.latest?.valid).toBe(true);
      expect(chainResult.history.length).toBeGreaterThan(0);
      expect(chainResult.versionChainIntegrity.valid).toBe(true);
    });

    it("reports file signature metadata and unsigned state correctly", async () => {
      const unsigned = blobFromText("not signed");

      expect(await client.isFileSigned(unsigned)).toBe(false);
      expect(await client.extractSignature(unsigned)).toEqual([]);

      const signed = await client.signFile(unsigned);
      expect(await client.isFileSigned(signed.blob)).toBe(true);

      const signatures = await client.getFileSignatureInfo(signed.blob);
      expect(signatures[0].signerId).toBe(keyA.fingerprint);
    });

    it("builds expected signers from real keys and contacts", async () => {
      const contactC = await installExternalContact(client, keyD, DAVE_LABEL);

      const expectedFromKey = client.buildExpectedSigners([keyA, keyB]);
      expect(expectedFromKey.map((s) => s.signerId)).toEqual([
        keyA.fingerprint,
        keyB.fingerprint,
      ]);

      const expectedFromContact = client.buildExpectedSigners([
        { contactId: contactC.id },
      ]);
      expect(expectedFromContact[0].signerId).toBe(keyD.fingerprint);
    });

    it("builds allowlists and exposes multi-signature status and signatories", async () => {
      const base = blobFromText("allowlist inspection");
      const expectedSigners = [
        MajikSignatureClient.expectedSignerFromKey(keyA),
        MajikSignatureClient.expectedSignerFromKey(keyB),
        MajikSignatureClient.expectedSignerFromKey(keyC),
      ];

      const first = await client.signFile(base, {
        protocolVersion: 2,
        contentType: "text/plain",
        expectedSigners: expectedSigners.map((signer) => MajikSignatureClient.expectedSignerV2FromKey(
          [keyA, keyB, keyC].find((key) => key.fingerprint === signer.signerId)!,
        )),
      });

      expect(await client.isMultiSig(first.blob)).toBe(true);
      expect(await client.getAllowlist(first.blob)).toHaveLength(3);
      expect((await client.canSign(first.blob, keyB)).permitted).toBe(true);
      expect((await client.canSign(first.blob, keyD)).permitted).toBe(false);

      const signatories = await client.getSignatories(first.blob);
      expect(signatories).toBeDefined();

      const signed = await client.signFile(first.blob, {
        protocolVersion: 2,
        accountId: keyB.id,
        contentType: "text/plain",
      });

      const signedSignatories = await client.getSignedSignatories(signed.blob);
      const pendingSignatories = await client.getPendingSignatories(
        signed.blob,
      );
      const allSignatories = await client.getAllSignatories(signed.blob);
      const issuer = await client.getIssuer(signed.blob);

      expect(
        signedSignatories?.signed.some((s) => s.signerId === keyB.fingerprint),
      ).toBe(true);
      expect(
        pendingSignatories?.pending.some(
          (s) => s.signerId === keyC.fingerprint,
        ),
      ).toBe(true);
      expect(allSignatories?.all.length).toBe(3);
      expect(issuer?.signerId).toBe(keyA.fingerprint);
    });

    it("gets envelope info for a signed file", async () => {
      const signed = await client.signFile(blobFromText("envelope info"));
      const info = await client.getEnvelopeInfo(signed.blob);

      expect(info).toBeDefined();
      expect(info?.signatureCount).toBe(1);
      expect(info?.issuer?.signerId).toBe(keyA.fingerprint);
    });
  });

  describe("V2 SignRoom and TSA", () => {
    let client: MajikSignatureClient;

    beforeEach(async () => {
      client = await MajikSignatureClient.create({});
      await installOwnAccount(client, keyA, ALICE_LABEL);
      await installOwnAccount(client, keyB, BOB_LABEL);
      await client.setActiveAccount(keyA.id, true);
    });

    it("signs and verifies a V2 SignRoom session-context-bound file", async () => {
      const sessionContext = {
        sessionId: "session-v2-1",
        challengeId: "challenge-v2-1",
        policyHash: arrayToBase64(new Uint8Array(32)),
      };
      const signed = await client.signSessionFileV2(
        blobFromText("SignRoom V2 payload"),
        { sessionContext },
      );
      const expectedSigner = MajikSignatureClient.expectedSignerFromKey(keyA);

      const verified = await client.verifySessionFileV2(
        signed.blob,
        signed.mjksig,
        {
          expectedSessionContexts: {
            [keyA.fingerprint]: sessionContext,
          },
          expectedSignerPublicKeys: {
            [keyA.fingerprint]: expectedSigner,
          },
        },
      );
      expect(verified.valid).toBe(true);
      expect(verified.results).toHaveLength(1);
      expect(verified.results[0].valid).toBe(true);

      const mismatched = await client.verifySessionFileV2(
        signed.blob,
        signed.mjksig,
        {
          expectedSessionContexts: {
            [keyA.fingerprint]: {
              ...sessionContext,
              challengeId: "different-challenge",
            },
          },
          expectedSignerPublicKeys: {
            [keyA.fingerprint]: expectedSigner,
          },
        },
      );
      expect(mismatched.valid).toBe(false);
    });

    it("issues, attaches, and verifies a trusted V2 TSA token", async () => {
      const signed = await client.sign(DUMMY_CONTENT, { protocolVersion: 2 });
      if (!(signed.signature instanceof MajikSignatureRecordV2)) {
        throw new Error("Expected a V2 signature record");
      }
      const request = signed.signature.buildTSARequestPayload();
      const tsaSigner = MajikSignatureClient.expectedSignerV2FromKey(keyB);
      const timestamp = await client.signTSAV2(
        request,
        {
          id: "test-tsa",
          signerFingerprint: keyB.fingerprint,
        },
        { accountId: keyB.id },
      );
      const attested = await client.attachTSA(
        signed.signature,
        timestamp,
        tsaSigner,
      );
      const verification = await client.verifyTSAV2(attested, tsaSigner);

      expect(verification.valid).toBe(true);
      expect(verification.trusted).toBe(true);
    });
  });

  describe("Sealing", () => {
    let client: MajikSignatureClient;

    beforeEach(async () => {
      client = await MajikSignatureClient.create({});
      await installOwnAccount(client, keyA, ALICE_LABEL);
      await installOwnAccount(client, keyB, BOB_LABEL);
      await client.setActiveAccount(keyA.id, true);
    });

    it("seals a completed restricted envelope and verifies the seal", async () => {
      const base = blobFromText("seal me");
      const first = await client.signFile(base, {
        contentType: "text/plain",
        expectedSigners: [
          MajikSignatureClient.expectedSignerFromKey(keyA),
          MajikSignatureClient.expectedSignerFromKey(keyB),
        ],
      });

      const second = await client.signFile(first.blob, {
        accountId: keyB.id,
        contentType: "text/plain",
      });

      const sealed = await client.seal(second.blob, {
        accountId: keyA.id,
        mimeType: "text/plain",
      });

      expect(await client.isSealed(sealed.blob)).toBe(true);

      const sealInfo = await client.getSealInfo(sealed.blob);
      expect(sealInfo?.sealedBy).toBe(keyA.fingerprint);
      expect(sealInfo?.sealHash).toBe(sealed.sealInfo.sealHash);

      const verification = await client.verifySeal(sealed.blob, {
        mimeType: "text/plain",
      });
      expect(verification.valid).toBe(true);

      await expect(
        client.signFile(sealed.blob, { accountId: keyB.id }),
      ).rejects.toThrow(/Cannot co-sign a sealed V3 envelope/);
    });

    it("returns a non-sealed result for an ordinary signed file", async () => {
      const signed = await client.signFile(blobFromText("not sealed"));

      expect(await client.isSealed(signed.blob)).toBe(false);
      expect(await client.getSealInfo(signed.blob)).toBeNull();
    });
  });

  describe("Chronological signature order", () => {
    let client: MajikSignatureClient;

    beforeEach(async () => {
      client = await MajikSignatureClient.create({});
      await installOwnAccount(client, keyA, ALICE_LABEL);
      await installOwnAccount(client, keyB, BOB_LABEL);
      await client.setActiveAccount(keyA.id, true);
    });

    it("verifies embedded signature order using trusted key material", async () => {
      const v1 = await client.signFile(blobFromText("ordered"), {
        protocolVersion: 1,
        contentType: "text/plain",
        timestamp: "2026-08-01T10:00:00.000Z",
      });

      const v2 = await client.signFile(v1.blob, {
        protocolVersion: 1,
        accountId: keyB.id,
        contentType: "text/plain",
        timestamp: "2026-08-01T10:05:00.000Z",
      });

      const result = await client.verifyFileOrder(v2.blob, [keyA, keyB], {
        mimeType: "text/plain",
        strict: true,
      });

      expect(result.valid).toBe(true);
      expect(result.allValid).toBe(true);
    });

    it("verifies detached signature order using an envelope", async () => {
      const v1 = await client.signFileDetached(
        blobFromText("ordered detached"),
        {
          protocolVersion: 1,
          contentType: "text/plain",
          timestamp: "2026-08-01T10:00:00.000Z",
        },
      );

      const v2 = await client.signFileDetached(v1.blob, {
        protocolVersion: 1,
        accountId: keyB.id,
        contentType: "text/plain",
        timestamp: "2026-08-01T10:05:00.000Z",
        existingEnvelope: v1.envelope,
      });

      const result = await client.verifyFileDetachedOrder(
        v2.blob,
        v2.envelope,
        [keyA, keyB],
        { protocolVersion: 1, mimeType: "text/plain", strict: true },
      );

      expect(result.valid).toBe(true);
      expect(result.allValid).toBe(true);
    });

    it("verifies embedded V2 signing order with caller-trusted algorithm-indexed keys", async () => {
      const first = await client.signFile(blobFromText("V2 order first revision"), {
        protocolVersion: 2, contentType: "text/plain", timestamp: "2026-08-01T10:00:00.000Z",
      });
      const second = await client.signFile(blobFromText("V2 order final revision"), {
        protocolVersion: 2, accountId: keyB.id, contentType: "text/plain",
        timestamp: "2026-08-01T10:05:00.000Z", existingEnvelope: first.envelope,
      });
      const result = await client.verifyFileOrder(second.blob, [keyA, keyB], {
        mimeType: "text/plain", strict: true,
      });
      expect(result.valid).toBe(true);
      expect("integrityValid" in result && result.integrityValid).toBe(true);
      expect("fileContentValid" in result && result.fileContentValid).toBe(true);
      expect("latestKeySource" in result && result.latestKeySource).toBe("caller");
      const reversed = await client.verifyFileOrder(second.blob, [keyB, keyA], {
        mimeType: "text/plain", strict: true,
      });
      expect(reversed.valid).toBe(false);
      expect(reversed.orderRespected).toBe(false);
      expect(reversed.violations).toHaveLength(1);
    });

    it("verifies detached V2 signing order and keeps V1 protocol selection explicit", async () => {
      const first = await client.signFileDetached(blobFromText("V2 detached first revision"), {
        protocolVersion: 2, contentType: "text/plain", timestamp: "2026-08-01T11:00:00.000Z",
      });
      const second = await client.signFileDetached(blobFromText("V2 detached final revision"), {
        protocolVersion: 2, accountId: keyB.id, contentType: "text/plain",
        timestamp: "2026-08-01T11:05:00.000Z", existingEnvelope: first.envelope,
      });
      const result = await client.verifyFileDetachedOrder(second.blob, second.envelope, [keyA, keyB], { strict: true });
      expect(result.valid).toBe(true);
      expect("integrityValid" in result && result.integrityValid).toBe(true);
      await expect(client.verifyFileDetachedOrder(
        second.blob, second.envelope, [keyA, keyB], { protocolVersion: 1 },
      )).rejects.toThrow(/V2 detached envelope/i);
    });
  });

  describe("V2 archive-assisted revision verification", () => {
    let client: MajikSignatureClient;
    beforeEach(async () => {
      client = await MajikSignatureClient.create({});
      await installOwnAccount(client, keyA, ALICE_LABEL);
      await installOwnAccount(client, keyB, BOB_LABEL);
      await client.setActiveAccount(keyA.id, true);
    });
    it("verifies every supplied embedded V2 historical revision using trusted keys", async () => {
      const first = await client.signFile(blobFromText("archive revision one"), {
        protocolVersion: 2, contentType: "text/plain", timestamp: "2026-08-01T12:00:00.000Z",
      });
      const second = await client.signFile(blobFromText("archive revision two"), {
        protocolVersion: 2, accountId: keyB.id, contentType: "text/plain",
        timestamp: "2026-08-01T12:05:00.000Z", existingEnvelope: first.envelope,
      });
      const result = await client.verifyFileRevisions(second.blob, [first.blob], {
        mimeType: "text/plain", expectedSigners: [keyA, keyB],
      });
      expect("version" in result && result.version).toBe(2);
      expect(result.allValid).toBe(true);
      expect(result.isCompleteSet).toBe(true);
      expect(result.results.map((entry) => entry.status)).toEqual(["verified", "verified"]);
      expect(result.results.every((entry) => "keySource" in entry && entry.keySource === "caller")).toBe(true);
    });
    it("rejects tampered archived bytes even when the final revision is intact", async () => {
      const first = await client.signFile(blobFromText("original archive bytes"), {
        protocolVersion: 2, contentType: "text/plain", timestamp: "2026-08-01T13:00:00.000Z",
      });
      const second = await client.signFile(blobFromText("current revision bytes"), {
        protocolVersion: 2, accountId: keyB.id, contentType: "text/plain",
        timestamp: "2026-08-01T13:05:00.000Z", existingEnvelope: first.envelope,
      });
      const result = await client.verifyFileRevisions(second.blob, [blobFromText("tampered archive bytes")], {
        expectedSigners: [keyA, keyB], mimeType: "text/plain",
      });
      expect(result.allValid).toBe(false);
      expect(result.isCompleteSet).toBe(false);
      expect(result.results[0].status).toBe("unmatched");
      expect(result.results[1].status).toBe("verified");
    });
    it("verifies every supplied detached V2 historical revision", async () => {
      const first = await client.signFileDetached(blobFromText("detached archive revision one"), {
        protocolVersion: 2, contentType: "text/plain", timestamp: "2026-08-01T14:00:00.000Z",
      });
      const second = await client.signFileDetached(blobFromText("detached archive revision two"), {
        protocolVersion: 2, accountId: keyB.id, contentType: "text/plain",
        timestamp: "2026-08-01T14:05:00.000Z", existingEnvelope: first.envelope,
      });
      const result = await client.verifyFileRevisionsDetached(
        second.blob, [first.blob], second.envelope,
        { expectedSigners: [keyA, keyB], mimeType: "text/plain" },
      );
      expect("version" in result && result.version).toBe(2);
      expect(result.allValid).toBe(true);
      expect(result.isCompleteSet).toBe(true);
      expect(result.results.map((entry) => entry.status)).toEqual(["verified", "verified"]);
    });
  });

  describe("Encrypted reusable stamps", () => {
    let client: MajikSignatureClient;

    beforeEach(async () => {
      client = await MajikSignatureClient.create({});
      await installOwnAccount(client, keyA, ALICE_LABEL);
      await client.setActiveAccount(keyA.id, true);
    });

    it("creates, lists, decrypts, renames, replaces and removes a stamp", async () => {
      const source = new TextEncoder().encode("stamp bytes");

      const created = await client.createStamp(
        source,
        "image",
        "Primary Signature",
        { mimeType: "image/png" },
      );

      expect(created.id).toBeTruthy();
      expect(created.name).toBe("Primary Signature");
      expect(client.listStamps()).toHaveLength(1);
      expect(await client.getStamp(created.id)).toBeDefined();

      const decrypted = await client.decryptStampContent(created.id);
      expect(decrypted).toEqual(source);

      const renamed = await client.renameStamp(created.id, "Renamed Signature");
      expect(renamed.name).toBe("Renamed Signature");

      const replacement = new TextEncoder().encode("replacement bytes");
      const replaced = await client.replaceStampContent(
        created.id,
        replacement,
        { mimeType: "image/png" },
      );

      const decryptedReplacement = await client.decryptStampContent(
        replaced.id,
      );

      expect(decryptedReplacement).toEqual(replacement);

      // Hydration is the operation that populates the in-memory decrypted cache.
      await client.hydrateStampsForActiveAccount();

      expect(client.getDecryptedStampBytes(replaced.id)).toEqual(replacement);

      expect(client.listStamps("image")).toHaveLength(1);
      expect(client.listStampsForActiveAccount()).toHaveLength(1);

      client.lockStamps();

      expect(client.getDecryptedStampBytes(replaced.id)).toBeUndefined();

      expect(await client.removeStamp(created.id)).toBe(true);
      expect(await client.removeStamp(created.id)).toBe(false);
      expect(await client.getStamp(created.id)).toBeNull();
    });

    it("writes new reusable stamps as MJKB V4 containers", async () => {
      const source = new TextEncoder().encode("V4 stamp payload");
      const created = await client.createStamp(
        source,
        "image",
        "V4 Signature",
        { mimeType: "image/png" },
      );

      const file = created.toMajikFile();
      const inspection = await MajikFile.inspect(file.toBinaryBytes());

      expect(inspection.version).toBe(4);
      expect(created.toJSON().fileJson.schema_version).toBeTypeOf("number");
      expect(await client.decryptStampContent(created.id)).toEqual(source);
    });

    it("restores a legacy V3 stamp whose file JSON has no schema_version", async () => {
      const source = new TextEncoder().encode("legacy V3 stamp payload");
      const legacyFile = await MajikFile.createV3({
        data: source,
        userId: keyA.fingerprint,
        identity: keyA,
        originalName: "legacy-stamp.png",
        mimeType: "image/png",
      });
      const legacyFileJson = { ...legacyFile.toJSON() };
      delete (legacyFileJson as { schema_version?: number }).schema_version;

      const now = new Date().toISOString();
      const legacyStampJSON: MajikSignatureStampJSON = {
        id: legacyFile.id,
        kind: "image",
        name: "Legacy Signature",
        mimeType: "image/png",
        sizeBytes: source.byteLength,
        fingerprint: keyA.fingerprint,
        data: arrayToBase64(legacyFile.toBinaryBytes()),
        timestamp: now,
        lastUpdate: now,
        fileJson: legacyFileJson as MajikSignatureStampJSON["fileJson"],
      };

      const restored = MajikSignatureStamp.fromJSON(legacyStampJSON);
      const inspection = await MajikFile.inspect(restored.toMajikFile().toBinaryBytes());

      expect(inspection.version).toBe(3);
      expect(await restored.decryptContent(keyA)).toEqual(source);

      await restored.toMajikFile().decryptHydrate(keyA);
      expect(restored.decryptedBytes).toEqual(source);
      restored.toMajikFile().secureLock();
      expect(restored.decryptedBytes).toBeUndefined();
    });

    it("hydrates account-scoped stamps after they are persisted", async () => {
      const created = await client.createStamp(
        new TextEncoder().encode("hydrate stamp"),
        "text",
        "Hydrate Me",
        { mimeType: "text/plain" },
      );

      client.lockStamps();
      expect(client.getDecryptedStampBytes(created.id)).toBeUndefined();

      await client.hydrateStampsForActiveAccount();
      const decrypted = await client.decryptStampContent(created.id);

      expect(decrypted).toEqual(new TextEncoder().encode("hydrate stamp"));
    });

    it("throws for stamp hydration/decryption without an active account", async () => {
      const empty = await MajikSignatureClient.create({});

      await expect(empty.hydrateStampsForActiveAccount()).rejects.toThrow(
        "No active account — call setActiveAccount() first",
      );
    });
  });

  describe("MJKS map batch operations", () => {
    let client: MajikSignatureClient;
    let files: Array<{ path: string; blob: Blob }>;

    beforeEach(async () => {
      client = await MajikSignatureClient.create({});
      await installOwnAccount(client, keyA, ALICE_LABEL);
      await installOwnAccount(client, keyB, BOB_LABEL);
      await client.setActiveAccount(keyA.id, true);

      files = [
        {
          path: "docs/one.txt",
          blob: blobFromText("one", "text/plain"),
        },
        {
          path: "docs/two.txt",
          blob: blobFromText("two", "text/plain"),
        },
      ];
    });

    it("creates, reads, and describes authenticated V3 MJKSMAP batches by default", async () => {
      const result = await client.signBatchDetached(files);

      expect(result.manifest).toBeInstanceOf(MajikSignatureMapV3);
      expect(result.manifest.size).toBe(2);
      expect(result.manifest.toJSON().version).toBe(3);
      expect(result.files).toHaveLength(2);
      expect(await client.isMjksMap(result.manifest.toMJKSMAP())).toBe(true);

      const map = await client.readMjksMap(result.manifest.toMJKSMAP());
      expect(map).toBeInstanceOf(MajikSignatureMapV3);
      expect(map.size).toBe(2);

      const described = await client.describeMjksMap(result.manifest);
      expect(described.version).toBe(3);
      expect(described.size).toBe(2);
      expect(described.files).toHaveLength(2);
    });

    it("keeps V1 batch output and reads legacy maps without upgrading their schema", async () => {
      const legacy = await client.signBatchDetached(files, {
        protocolVersion: 1,
      });
      expect(legacy.mode).toBe("map");
      if (legacy.mode !== "map") {
        throw new Error("Expected legacy V1 MJKSMAP output");
      }

      const v1Map = await client.readMjksMap(legacy.mapBlob, {
        protocolVersion: 1,
      });
      expect(v1Map.size).toBe(2);

      const preserved = await client.readMjksMap(legacy.mapBlob);
      expect(preserved.toJSON().version).toBe(1);
      expect(preserved.size).toBe(2);
      await expect(client.readMjksMap(legacy.mapBlob, { protocolVersion: 2 })).rejects.toThrow(/declares V1/i);

      const checked = await client.verifyMjksMap(
        legacy.mapBlob,
        files,
        {
          protocolVersion: 1,
          key: keyA,
          requireAllPresent: true,
        },
      );
      expect(checked.trustedKeys).toBe(true);
      expect(checked.results.every((entry) => entry.status === "verified")).toBe(true);
    });

    it("supports separate detached batch output", async () => {
      const result = await client.signBatchDetached(files, {
        protocolVersion: 2,
        mode: "separate",
      });

      expect(result.mode).toBe("separate");

      if (result.mode !== "separate") {
        throw new Error("Expected separate batch result");
      }

      expect(result.signatures).toHaveLength(2);
      expect(result.failures).toHaveLength(0);
      expect(
        result.signatures.every((entry) => entry.blob instanceof Blob),
      ).toBe(true);
    });

    it("signs and verifies a MJKSMAP using bounded-memory streams", async () => {
      const progress: Array<{
        index: number;
        totalFiles: number;
        path: string;
        bytesProcessed: number;
        totalBytes?: number;
      }> = [];

      const signed = await client.signBatchDetachedStream(
        files.map((file) => ({
          path: file.path,
          source: file.blob.stream(),
          totalBytes: file.blob.size,
          mimeType: file.blob.type,
        })),
        {
          protocolVersion: 2,
          mode: "map",
          onProgress: (update) => progress.push(update),
        },
      );

      expect(signed.mode).toBe("map");
      if (signed.mode !== "map") throw new Error("Expected map output");
      expect(signed.map.size).toBe(2);
      expect(signed.mapBlob.size).toBeGreaterThan(0);
      expect(progress).toHaveLength(2);
      expect(progress.map((update) => update.path)).toEqual([
        "docs/one.txt",
        "docs/two.txt",
      ]);

      const verified = await client.verifyMjksMapStream(
        signed.mapBlob,
        [
          {
            path: "docs/one.txt",
            source: files[0].blob.stream(),
            totalBytes: files[0].blob.size,
          },
          {
            path: "moved/two.txt",
            source: files[1].blob.stream(),
            totalBytes: files[1].blob.size,
          },
        ],
        { key: keyA, requireAllPresent: true },
      );

      expect(verified.trustedKeys).toBe(true);
      expect(verified.results.map((entry) => entry.status)).toEqual([
        "verified",
        "verified",
      ]);
      expect(verified.results[1].relocatedFrom).toBe("docs/two.txt");
      expect(verified.missingFromBatch).toHaveLength(0);
    });

    it("supports separate MJKSIG outputs for streaming batches", async () => {
      const result = await client.signBatchDetachedStream(
        files.map((file) => ({
          path: file.path,
          source: file.blob.stream(),
          totalBytes: file.blob.size,
          mimeType: file.blob.type,
        })),
        { protocolVersion: 2, mode: "separate" },
      );

      expect(result.mode).toBe("separate");
      if (result.mode !== "separate") {
        throw new Error("Expected separate streaming outputs");
      }
      expect(result.signatures).toHaveLength(2);
      expect(result.signatures.every((entry) => entry.blob.size > 0)).toBe(
        true,
      );
    });

    it("isolates an interrupted V2 stream and continues the remaining files", async () => {
      const interrupted = new ReadableStream<Uint8Array>({
        start(controller) {
          controller.enqueue(new Uint8Array([1, 2, 3]));
          controller.error(new Error("simulated stream interruption"));
        },
      });
      const result = await client.signBatchDetachedStream(
        [
          {
            path: "docs/interrupted.bin",
            source: interrupted,
            totalBytes: 8,
          },
          {
            path: "docs/complete.bin",
            source: new Uint8Array([4, 5, 6]),
            totalBytes: 3,
          },
        ],
        { protocolVersion: 2, continueOnError: true },
      );
      expect(result.mode).toBe("map");
      if (result.mode !== "map") throw new Error("Expected V2 map output");
      expect(result.failures).toHaveLength(1);
      expect(result.failures[0].path).toBe("docs/interrupted.bin");
      expect(result.map.size).toBe(1);
      expect(result.map.getByPath("docs/complete.bin")).toBeDefined();
    });

    it("rejects oversized streaming batches before consuming sources", async () => {
      const oversized = Array.from({ length: 10_001 }, (_, index) => ({
        path: `docs/${index}.bin`,
        source: new Uint8Array([1]),
        totalBytes: 1,
      }));
      await expect(client.signBatchDetachedStream(oversized)).rejects.toThrow(
        /10000-file client limit/i,
      );
    });

    it("rejects unsafe, overlong, and normalization-colliding manifest paths", async () => {
      const validSource = new Uint8Array([1]);
      const invalidPaths = [
        "../outside.bin",
        "docs/../../outside.bin",
        "bad" + String.fromCharCode(0) + "name.bin",
        "x".repeat(4_097),
      ];
      for (const path of invalidPaths) {
        await expect(
          client.signBatchDetachedStream([{ path, source: validSource, totalBytes: 1 }]),
        ).rejects.toThrow(/path/i);
      }
      await expect(
        client.signBatchDetachedStream([
          { path: "docs\\one.bin", source: validSource, totalBytes: 1 },
          { path: "docs/one.bin", source: validSource, totalBytes: 1 },
        ]),
      ).rejects.toThrow(/duplicate manifest path/i);
    });

    it("rejects malformed streaming descriptors and unbounded metadata values", async () => {
      await expect(
        client.signBatchDetachedStream([
          { path: "docs/one.bin", source: {} as never, totalBytes: 1 },
        ]),
      ).rejects.toThrow(/byte source/i);
      await expect(
        client.signBatchDetachedStream([
          { path: "docs/one.bin", source: new Uint8Array([1]), totalBytes: Number.MAX_SAFE_INTEGER + 1 },
        ]),
      ).rejects.toThrow(/safe integer/i);
      await expect(
        client.signBatchDetachedStream([
          { path: "docs/one.bin", source: new Uint8Array([1]), totalBytes: 1, mimeType: "a".repeat(1_025) },
        ]),
      ).rejects.toThrow(/mimeType/i);
      await expect(
        client.signBatchDetachedStream([{ path: "docs/one.bin", source: new Uint8Array([1]), totalBytes: 1 }], {
          streaming: { maxBytes: -1 },
        }),
      ).rejects.toThrow(/maxBytes/i);
    });

    it("validates streaming verification input before attempting manifest parsing", async () => {
      await expect(
        client.verifyMjksMapStream(
          new Uint8Array([0, 1, 2]),
          [{ path: "../escape.bin", source: new Uint8Array([1]), totalBytes: 1 }],
          { key: keyA },
        ),
      ).rejects.toThrow(/non-traversing relative path/i);
    });
    it("requires trusted signer keys for streaming MJKSMAP verification", async () => {
      const signed = await client.signBatchDetached(files, { protocolVersion: 2 });
      if (signed.mode !== "map") throw new Error("Expected map output");

      await expect(
        client.verifyMjksMapStream(
          signed.mapBlob,
          files.map((file) => ({
            path: file.path,
            source: file.blob.stream(),
            totalBytes: file.blob.size,
          })),
        ),
      ).rejects.toThrow(/requires a trusted key/i);
    });

    it("verifies an MJKS map in trusted-key mode", async () => {
      const signed = await client.signBatchDetached(files, { protocolVersion: 2 });

      if (signed.mode !== "map") {
        throw new Error("Expected map batch result");
      }

      const result: MjksMapVerifyResultV2 = await client.verifyMjksMap(
        signed.mapBlob,
        files,
        { key: keyA, requireAllPresent: true },
      );

      expect(result.trustedKeys).toBe(true);
      expect(result.missingFromBatch).toHaveLength(0);
      expect(result.results).toHaveLength(2);
      expect(result.results.every((r) => r.status === "verified")).toBe(true);
      expect(result.results[0].verification?.policyIntegrity.valid).toBe(true);
      expect(result.results[0].verification?.versionChainIntegrity.valid).toBe(true);
      expect(result.results[0].verification?.results[0].keySource).toBe("caller");
      expect(result.summary.allValid).toBe(true);
    });

    it("verifies an MJKS map in self-reported mode and reports missing files", async () => {
      const signed = await client.signBatchDetached(files, { protocolVersion: 2 });

      if (signed.mode !== "map") {
        throw new Error("Expected map batch result");
      }

      const result = await client.verifyMjksMap(signed.mapBlob, [files[0]]);

      expect(result.trustedKeys).toBe(false);
      expect(result.missingFromBatch).toEqual(["docs/two.txt"]);
      expect(result.results[0].status).toBe("verified");
    });

    it("reports map path/content tampering instead of falsely verifying", async () => {
      const signed = await client.signBatchDetached(files, { protocolVersion: 2 });

      if (signed.mode !== "map") {
        throw new Error("Expected map batch result");
      }

      const tampered = blobFromText("tampered", "text/plain");

      const result = await client.verifyMjksMap(signed.mapBlob, [
        { path: files[0].path, blob: tampered },
      ]);

      expect(result.results[0].status).toBe("tampered");
      expect(result.results[0].reason).toContain(
        "digest recorded at this manifest path",
      );
    });

    it("co-signs an existing map with another real account", async () => {
      const initial = await client.signBatchDetached(files, { protocolVersion: 2 });

      if (initial.mode !== "map") {
        throw new Error("Expected map batch result");
      }

      const result = await client.cosignMjksMap(initial.mapBlob, files, {
        accountId: keyB.id,
      });

      expect(result.failures).toHaveLength(0);
      expect(result.map.size).toBe(2);

      const verified = await client.verifyMjksMap(result.mapBlob, files, {
        key: keyB,
        expectedSignerId: keyB.fingerprint, // <--- Add expectedSignerId
        requireAllPresent: true,
      });

      expect(verified.results.every((r) => r.status === "verified")).toBe(true);
    });

    it("verifies a V2 map containing signatures with different hash algorithms", async () => {
      const initial = await client.signBatchDetached(files, {
        protocolVersion: 2,
        hashAlgorithm: "hash:sha-256",
      });
      if (initial.mode !== "map") throw new Error("Expected a V2 MJKSMAP");

      const cosigned = await client.cosignMjksMap(initial.mapBlob, files, {
        protocolVersion: 2,
        accountId: keyB.id,
        hashAlgorithm: "hash:sha3-256",
      });
      if (!("map" in cosigned)) throw new Error("Expected a V2 co-signed map");

      const verified = (await client.verifyMjksMap(
        cosigned.mapBlob,
        files,
        {
          expectedSigners: [
            MajikSignatureClient.expectedSignerV2FromKey(keyA),
            MajikSignatureClient.expectedSignerV2FromKey(keyB),
          ],
          requireAllPresent: true,
        },
      )) as MjksMapVerifyResultV2;
      expect(verified.summary.allValid).toBe(true);

      const hashes = verified.results.flatMap((entry) =>
        (entry.verification?.results ?? []).map((signature) => signature.contentHash?.alg),
      );
      expect(hashes).toContain("hash:sha-256");
      expect(hashes).toContain("hash:sha3-256");
    });

    it("verifies signing order across V2 MJKSMAP entries", async () => {
      const signed = await client.signBatchDetached(files, { protocolVersion: 2 });
      if (signed.mode !== "map") throw new Error("Expected a V2 MJKSMAP");
      const result = await client.verifyMjksMapOrder(signed.mapBlob, files, [keyA], {
        protocolVersion: 2, strict: true,
      });
      expect(result.results).toHaveLength(2);
      expect(result.results.every((entry) => entry.order?.valid === true)).toBe(true);
      expect(result.allOrdered).toBe(true);
    });

    it("round-trips map order verification", async () => {
      const first = await client.signBatchDetached(files, {
        protocolVersion: 1,
      });
      if (first.mode !== "map") {
        throw new Error("Expected V1 map batch result");
      }

      const result = await client.verifyMjksMapOrder(
        first.mapBlob,
        files,
        [keyA],
        { protocolVersion: 1, strict: true },
      );

      expect(result.results).toHaveLength(2);
      expect(result.allOrdered).toBe(true);
    });

    it("rejects invalid MJKS map input", async () => {
      const invalid = new TextEncoder().encode("not an mjks map");

      expect(await client.isMjksMap(invalid)).toBe(false);
      await expect(client.readMjksMap(invalid)).rejects.toThrow();
    });
  });

  describe("Backups and restore", () => {
    let client: MajikSignatureClient;
    let contact: MajikContact;

    beforeEach(async () => {
      client = await MajikSignatureClient.create({});
      await installOwnAccount(client, keyA, ALICE_LABEL);
      await client.setActiveAccount(keyA.id, true);

      contact = await installExternalContact(client, keyB, BOB_LABEL);
      await client.createGroup(
        "backup-group",
        "Backup Group",
        { description: "Persist me" },
        [contact.id],
      );

      const preferences = await client.getUserAppPreferences();
      preferences.privacy.shareAnalytics = true;
      preferences.signing.autoSeal = true;
      await client.setUserAppPreferences(preferences);

      await client.createStamp(
        new TextEncoder().encode("backup stamp"),
        "text",
        "Backup Stamp",
        { mimeType: "text/plain" },
      );
    });

    it("creates typed contact, stamp and app-data backups", async () => {
      const contactBackup = await client.backupContacts();
      const stampBackup = await client.backupStamps();
      const appBackup = await client.backupAppData();

      expect(await MajikSignatureClient.probeBackupType(contactBackup)).toBe(
        "contacts",
      );
      expect(await MajikSignatureClient.probeBackupType(stampBackup)).toBe(
        "stamps",
      );
      expect(await MajikSignatureClient.probeBackupType(appBackup)).toBe(
        "appData",
      );

      expect(
        await MajikSignatureClient.probeBackupType(new Blob(["not a backup"])),
      ).toBe("unknown");
    });

    it("reads backup payloads without mutating the client", async () => {
      const contactBackup = await client.backupContacts();
      const stampBackup = await client.backupStamps();
      const appBackup = await client.backupAppData();

      const contactsSnapshot = await client.readContactsBackup(contactBackup);
      const stampsSnapshot = await client.readStampsBackup(stampBackup);
      const appSnapshot = await client.readAppDataBackup(appBackup);

      expect(contactsSnapshot.contacts.length).toBeGreaterThan(0);
      expect(contactsSnapshot.groups.some((g) => g.id === "backup-group")).toBe(
        true,
      );
      expect(stampsSnapshot).toHaveLength(1);
      expect(appSnapshot.contacts.length).toBeGreaterThan(0);
      expect(appSnapshot.groups.some((g) => g.id === "backup-group")).toBe(
        true,
      );
      expect(appSnapshot.stamps).toHaveLength(1);
      expect(appSnapshot.preferences?.privacy.shareAnalytics).toBe(true);
    });

    it("restores contacts and groups from a contacts backup", async () => {
      const backup = await client.backupContacts();

      await client.clearDirectory();
      expect(client.listContacts(true)).toHaveLength(0);

      const restored = await client.restoreContacts(backup, {
        includeGroups: true,
      });

      expect(restored.contacts).toBeGreaterThan(0);
      expect(restored.groups).toBeGreaterThan(0);
      expect(client.hasContact(contact.id)).toBe(true);
      expect(client.hasGroup("backup-group")).toBe(true);
    });

    it("restores stamps from a stamp backup", async () => {
      const backup = await client.backupStamps();
      const originalIds = client.listStamps().map((stamp) => stamp.id);

      for (const id of originalIds) {
        await client.removeStamp(id);
      }

      expect(client.listStamps()).toHaveLength(0);

      const restored = await client.restoreStamps(backup);
      expect(restored.restored).toBe(1);
      expect(client.listStamps()).toHaveLength(1);
    });

    it("restores full application state and preferences", async () => {
      const backup = await client.backupAppData();

      const fresh = await MajikSignatureClient.create({});

      const restored = await fresh.restoreAppData(backup);

      expect(restored.contacts).toBeGreaterThan(0);
      expect(restored.groups).toBeGreaterThan(0);
      expect(fresh.hasContact(contact.id)).toBe(true);
      expect(fresh.hasGroup("backup-group")).toBe(true);
      expect((await fresh.getUserAppPreferences()).privacy.shareAnalytics).toBe(
        true,
      );
      expect(fresh.listStamps()).toHaveLength(1);
    });

    it("restores selected application-data sections", async () => {
      const backup = await client.backupAppData();
      const snapshot = await client.readAppDataBackup(backup);

      const fresh = await MajikSignatureClient.create({});
      const restored = await fresh.restoreAppDataSelective(snapshot, {
        contacts: true,
        groups: true,
        stamps: false,
        preferences: true,
      });

      expect(restored.contacts).toBeGreaterThan(0);
      expect(restored.groups).toBeGreaterThan(0);
      expect(restored.stamps).toBe(0);
      expect(restored.preferences).toBe(true);
      expect(fresh.hasContact(contact.id)).toBe(true);
      expect(fresh.hasGroup("backup-group")).toBe(true);
    });

    it("rejects a backup with invalid magic bytes", async () => {
      const invalid = new Blob(["not a valid backup"]);

      await expect(client.readContactsBackup(invalid)).rejects.toThrow();
      await expect(client.readStampsBackup(invalid)).rejects.toThrow();
      await expect(client.readAppDataBackup(invalid)).rejects.toThrow();
    });
  });

  describe("Reset and data lifecycle", () => {
    it("resets key/domain data while preserving the audit managers themselves", async () => {
      const client = await MajikSignatureClient.create({});
      await installOwnAccount(client, keyA, ALICE_LABEL);
      await installExternalContact(client, keyB, BOB_LABEL);
      await client.createStamp(
        new TextEncoder().encode("reset me"),
        "text",
        "Reset Stamp",
        { mimeType: "text/plain" },
      );
      await client.sign("before reset");

      await flushAsyncWork();

      expect(client.listContacts(true).length).toBeGreaterThan(0);
      expect(client.listStamps().length).toBeGreaterThan(0);

      await client.resetData();

      expect(client.listOwnAccounts()).toHaveLength(0);
      expect(client.listContacts(true)).toHaveLength(0);
      expect(client.listStamps()).toHaveLength(0);
      expect(client.historyManager).toBeDefined();
      expect(client.activityManager).toBeDefined();
    });
  });

  describe("Negative-path validation without mocks", () => {
    it("rejects signing without an active account", async () => {
      const client = await MajikSignatureClient.create({});

      await expect(client.sign("no active account")).rejects.toThrow(
        "No active account — call setActiveAccount() first",
      );
      await expect(
        client.signFile(blobFromText("no active account")),
      ).rejects.toThrow("No active account — call setActiveAccount() first");
    });

    it("rejects trusted verification against a missing account/contact", async () => {
      const client = await MajikSignatureClient.create({});
      const signature = await MajikSignature.sign(DUMMY_CONTENT, keyA);

      await expect(
        client.verifyWithAccount(DUMMY_CONTENT, signature, "missing-account"),
      ).rejects.toThrow('Account not found: "missing-account"');

      await expect(
        client.verifyWithContact(DUMMY_CONTENT, signature, "missing-contact"),
      ).rejects.toThrow('Contact not found: "missing-contact"');
    });

    it("rejects sealing when there is no active account", async () => {
      const client = await MajikSignatureClient.create({});

      await expect(client.seal(blobFromText("seal"))).rejects.toThrow(
        "No active account — call setActiveAccount() first",
      );
    });

    it("rejects stamp creation without an active account", async () => {
      const client = await MajikSignatureClient.create({});

      await expect(
        client.createStamp(
          new TextEncoder().encode("stamp"),
          "text",
          "No Account",
        ),
      ).rejects.toThrow("No active account — call setActiveAccount() first");
    });

    it("reports unsigned-file multi-sig inspection safely", async () => {
      const client = await MajikSignatureClient.create({});
      const file = blobFromText("unsigned");

      expect(await client.getAllowlist(file)).toBeNull();
      expect(await client.isMultiSig(file)).toBe(false);
      expect(await client.getSignatories(file)).toBeNull();
      expect(await client.getIssuer(file)).toBeNull();
      expect(await client.getEnvelopeInfo(file)).toBeNull();
      expect(await client.isSealed(file)).toBe(false);
    });
  });
});
