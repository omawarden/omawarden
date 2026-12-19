#!/usr/bin/env node
// Helpers for scripts/verify-bitwarden-interop.sh.
//
// Subcommands:
//   register <server> <email> <password> [iterations]
//       Registers a throwaway PBKDF2-SHA256 account on a self-hosted
//       Vaultwarden using the documented Bitwarden client-side registration
//       scheme (PBKDF2-SHA256 master key, HKDF-Expand-only stretching,
//       AesCbc256_HmacSha256_B64 user-key envelope).
//   register-argon2 <server> <email> <password> [iterations] [memory-mb] [parallelism]
//       Registers a throwaway Argon2id (kdf=1) account on Vaultwarden using
//       Bitwarden's SHA-256(lowercase(email)) Argon2id salt and Node's built-in
//       crypto.argon2Sync.
//   fixture <out.json> <private-key> <public-key> <fingerprint>
//       Writes the plaintext Bitwarden JSON fixture used as ground truth.
//   kdf-bounds-fixtures <out-dir> <valid-argon2-export.json>
//       Mutates a valid Argon2id encrypted_json export into out-of-bounds KDF
//       fixtures (iterations, memory, parallelism) for fail-closed import tests.
//   expect <json|encrypted_json|account_encrypted_json|csv> <bw|oma> <fixture.json>
//       Reads a normalized snapshot from stdin and asserts it matches the
//       fixture. `bw` snapshots are `{ "items": [...], "folders": [...] }`
//       from `bw list`; `oma` snapshots are `{ "items": [...] }` where each
//       item is the `item` object of `omawarden vault get --json`.
import crypto from "node:crypto";
import fs from "node:fs";

const [command, ...args] = process.argv.slice(2);

function fail(message) {
  console.error(`FAIL: ${message}`);
  process.exit(1);
}

function readJson(path) {
  return JSON.parse(fs.readFileSync(path, "utf8"));
}

function b64(buffer) {
  return Buffer.from(buffer).toString("base64");
}

// RFC 5869 HKDF-Expand only (no Extract): Bitwarden's `stretch` step.
function hkdfExpand(prk, info, length) {
  let out = Buffer.alloc(0);
  let block = Buffer.alloc(0);
  for (let counter = 1; out.length < length; counter += 1) {
    block = crypto
      .createHmac("sha256", prk)
      .update(Buffer.concat([block, Buffer.from(info, "utf8"), Buffer.from([counter])]))
      .digest();
    out = Buffer.concat([out, block]);
  }
  return out.subarray(0, length);
}

async function postRegistration(server, email, password, masterKey, kdfFields) {
  const masterPasswordHash = b64(
    crypto.pbkdf2Sync(masterKey, Buffer.from(password, "utf8"), 1, 32, "sha256"),
  );

  const encKey = hkdfExpand(masterKey, "enc", 32);
  const macKey = hkdfExpand(masterKey, "mac", 32);

  const userKey = crypto.randomBytes(64);
  const iv = crypto.randomBytes(16);
  const cipher = crypto.createCipheriv("aes-256-cbc", encKey, iv);
  const ciphertext = Buffer.concat([cipher.update(userKey), cipher.final()]);
  const mac = crypto
    .createHmac("sha256", macKey)
    .update(Buffer.concat([iv, ciphertext]))
    .digest();

  const body = {
    email: email.trim(),
    name: "Interop Harness",
    masterPasswordHash,
    masterPasswordHint: null,
    key: `2.${b64(iv)}|${b64(ciphertext)}|${b64(mac)}`,
    ...kdfFields,
    referenceData: { id: crypto.randomUUID(), key: null },
  };

  const response = await fetch(`${server.replace(/\/$/, "")}/api/accounts/register`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
  });
  const text = await response.text();
  if (!response.ok) {
    fail(`registration of ${email} failed: HTTP ${response.status} ${text.slice(0, 400)}`);
  }
  console.log(`registered ${email}`);
}

async function register([server, email, password, iterationsArg]) {
  if (!server || !email || !password) {
    fail("usage: interop.mjs register <server-url> <email> <password> [iterations]");
  }
  const iterations = Number(iterationsArg || 600000);
  const salt = email.trim().toLowerCase();
  const masterKey = crypto.pbkdf2Sync(
    Buffer.from(password, "utf8"),
    Buffer.from(salt, "utf8"),
    iterations,
    32,
    "sha256",
  );
  await postRegistration(server, email, password, masterKey, {
    kdf: 0,
    kdfIterations: iterations,
  });
}

async function registerArgon2([server, email, password, iterationsArg, memoryArg, parallelismArg]) {
  if (!server || !email || !password) {
    fail(
      "usage: interop.mjs register-argon2 <server-url> <email> <password> [iterations] [memory-mb] [parallelism]",
    );
  }
  if (typeof crypto.argon2Sync !== "function") {
    fail("Node crypto.argon2Sync is unavailable; Node >= 24.7 is required for Argon2id interop");
  }
  const iterations = Number(iterationsArg || 3);
  const memoryMb = Number(memoryArg || 64);
  const parallelism = Number(parallelismArg || 4);
  const saltHash = crypto.createHash("sha256").update(email.trim().toLowerCase(), "utf8").digest();
  const masterKey = crypto.argon2Sync("argon2id", {
    message: Buffer.from(password, "utf8"),
    nonce: saltHash,
    parallelism,
    tagLength: 32,
    memory: memoryMb * 1024,
    passes: iterations,
  });
  await postRegistration(server, email, password, masterKey, {
    kdf: 1,
    kdfIterations: iterations,
    kdfMemory: memoryMb,
    kdfParallelism: parallelism,
  });
}

function kdfBoundsFixtures([outDir, validExportPath]) {
  if (!outDir || !validExportPath) {
    fail("usage: interop.mjs kdf-bounds-fixtures <out-dir> <valid-argon2-export.json>");
  }
  const base = readJson(validExportPath);
  if (base.kdfType !== 1) {
    fail(`expected an Argon2id (kdfType=1) export at ${validExportPath}, got kdfType=${base.kdfType}`);
  }
  fs.mkdirSync(outDir, { recursive: true });
  const cases = [
    ["argon2-iter-too-low.json", (doc) => { doc.kdfIterations = 1; }],
    ["argon2-iter-too-high.json", (doc) => { doc.kdfIterations = 11; }],
    ["argon2-mem-too-low.json", (doc) => { doc.kdfMemory = 15; }],
    ["argon2-mem-too-high.json", (doc) => { doc.kdfMemory = 1025; }],
    ["argon2-par-too-low.json", (doc) => { doc.kdfParallelism = 0; }],
    ["argon2-par-too-high.json", (doc) => { doc.kdfParallelism = 17; }],
    ["argon2-mem-missing.json", (doc) => { delete doc.kdfMemory; }],
    ["argon2-par-missing.json", (doc) => { delete doc.kdfParallelism; }],
  ];
  for (const [name, mutate] of cases) {
    const doc = structuredClone(base);
    mutate(doc);
    const outPath = `${outDir.replace(/\/$/, "")}/${name}`;
    fs.writeFileSync(outPath, `${JSON.stringify(doc, null, 2)}\n`);
    console.log(outPath);
  }
}

function fixture([out, privateKeyPath, publicKeyPath, fingerprint]) {
  if (!out || !privateKeyPath || !publicKeyPath || !fingerprint) {
    fail("usage: interop.mjs fixture <out.json> <private-key> <public-key> <fingerprint>");
  }
  const doc = {
    encrypted: false,
    folders: [
      { id: "folder-work", name: "Work" },
      { id: "folder-personal", name: "Personal" },
    ],
    items: [
      {
        id: "item-login",
        type: 1,
        name: "Interop Login",
        notes: "login note",
        favorite: true,
        folderId: "folder-work",
        login: {
          username: "alice@example.com",
          password: "s3cret-login-Pa55",
          totp: "JBSWY3DPEHPK3PXP",
          uris: [{ uri: "https://login.example.com" }, { uri: "https://alt.example.com" }],
        },
      },
      {
        id: "item-note",
        type: 2,
        name: "Interop Note",
        notes: "note body line1\nline2",
        favorite: false,
        folderId: "folder-personal",
        secureNote: { type: 0 },
      },
      {
        id: "item-card",
        type: 3,
        name: "Interop Card",
        notes: "",
        favorite: false,
        folderId: "folder-work",
        card: {
          cardholderName: "Alice Example",
          brand: "Visa",
          number: "4111111111111111",
          expMonth: "12",
          expYear: "2030",
          code: "123",
        },
      },
      {
        id: "item-identity",
        type: 4,
        name: "Interop Identity",
        notes: "",
        favorite: false,
        folderId: null,
        identity: {
          firstName: "Alice",
          lastName: "Example",
          email: "alice@example.com",
          phone: "555-0100",
          address1: "1 Main St",
          city: "Springfield",
          state: "IL",
          postalCode: "62701",
          country: "US",
        },
      },
      {
        id: "item-ssh",
        type: 5,
        name: "Interop SSH",
        notes: "",
        favorite: false,
        folderId: null,
        sshKey: {
          privateKey: fs.readFileSync(privateKeyPath, "utf8"),
          publicKey: fs.readFileSync(publicKeyPath, "utf8").trim(),
          keyFingerprint: fingerprint,
        },
      },
    ],
  };
  fs.writeFileSync(out, `${JSON.stringify(doc, null, 2)}\n`);
  console.log(`fixture written to ${out}`);
}

function normalizeText(value) {
  return value === "" || value === undefined ? null : value;
}

function normalizeBw(snapshot) {
  const folderName = new Map((snapshot.folders || []).map((folder) => [folder.id, folder.name]));
  return (snapshot.items || []).map((item) => ({
    type: item.type,
    name: item.name,
    folder: item.folderId ? (folderName.get(item.folderId) ?? "<unknown>") : null,
    favorite: item.favorite === true,
    notes: normalizeText(item.notes),
    login: item.login
      ? {
          username: item.login.username,
          password: item.login.password,
          totp: item.login.totp,
          uris: (item.login.uris || []).map((entry) => entry.uri),
        }
      : null,
    card: item.card || null,
    identity: item.identity || null,
    ssh: item.sshKey
      ? {
          privateKey: item.sshKey.privateKey,
          publicKey: item.sshKey.publicKey,
          fingerprint: item.sshKey.keyFingerprint,
        }
      : null,
  }));
}

function normalizeOma(snapshot) {
  return (snapshot.items || []).map((item) => ({
    type: item.type,
    name: item.name,
    folder: item.folder_name ?? null,
    favorite: item.favorite === true,
    notes: normalizeText(item.notes),
    login: item.login
      ? {
          username: item.login.username,
          password: item.login.password,
          totp: item.login.totp,
          uris: (item.login.uris || []).map((entry) => entry.uri),
        }
      : null,
    card: item.card || null,
    identity: item.identity || null,
    ssh: item.ssh_key
      ? {
          privateKey: item.ssh_key.private_key,
          publicKey: item.ssh_key.public_key,
          fingerprint: item.ssh_key.fingerprint,
        }
      : null,
  }));
}

function normalizeFixtureItem(item, folderName) {
  return {
    type: item.type,
    name: item.name,
    folder: item.folderId ? (folderName.get(item.folderId) ?? null) : null,
    favorite: item.favorite === true,
    notes: normalizeText(item.notes),
    login: item.login
      ? {
          username: item.login.username,
          password: item.login.password,
          totp: item.login.totp,
          uris: (item.login.uris || []).map((entry) => entry.uri),
        }
      : null,
    card: item.card || null,
    identity: item.identity || null,
    ssh: item.sshKey
      ? {
          privateKey: item.sshKey.privateKey,
          publicKey: item.sshKey.publicKey,
          fingerprint: item.sshKey.keyFingerprint,
        }
      : null,
  };
}

function sortedJson(value) {
  if (Array.isArray(value)) {
    return JSON.stringify(value.map(sortedJson).sort());
  }
  if (value && typeof value === "object") {
    const out = {};
    for (const key of Object.keys(value).sort()) {
      if (value[key] !== undefined) {
        out[key] = sortedJson(value[key]);
      }
    }
    return out;
  }
  return value;
}

function pickKeys(expected, actual) {
  if (!expected || typeof expected !== "object") {
    return actual;
  }
  const out = {};
  for (const key of Object.keys(expected)) {
    out[key] = expected[key] === null ? null : (actual?.[key] ?? null);
  }
  return out;
}

function compare(expected, actual, label, problems) {
  // Bitwarden clients emit the full Card/Identity schema with nulls for
  // unset fields; only the fields Omawarden claims to preserve are compared.
  const narrowed = {
    ...actual,
    card: expected.card ? pickKeys(expected.card, actual.card) : actual.card,
    identity: expected.identity ? pickKeys(expected.identity, actual.identity) : actual.identity,
  };
  const expectedJson = JSON.stringify(sortedJson(expected));
  const actualJson = JSON.stringify(sortedJson(narrowed));
  if (expectedJson !== actualJson) {
    problems.push(`${label}\n  expected: ${expectedJson}\n  actual:   ${actualJson}`);
  }
}

function expect([format, source, fixturePath]) {
  const formats = ["json", "encrypted_json", "account_encrypted_json", "csv"];
  if (!formats.includes(format) || !["bw", "oma"].includes(source) || !fixturePath) {
    fail(`usage: interop.mjs expect <${formats.join("|")}> <bw|oma> <fixture.json>`);
  }

  const fixtureDoc = readJson(fixturePath);
  const folderName = new Map(fixtureDoc.folders.map((folder) => [folder.id, folder.name]));
  // CSV carries folders as a per-item column and cannot represent Cards,
  // Identities, or SSH keys, so Bitwarden CSV exports only Login and Note.
  const expectedItems = fixtureDoc.items
    .filter((item) => format !== "csv" || item.type === 1 || item.type === 2)
    .map((item) => normalizeFixtureItem(item, folderName));

  const snapshot = JSON.parse(fs.readFileSync(0, "utf8"));
  const actualItems = source === "bw" ? normalizeBw(snapshot) : normalizeOma(snapshot);

  const problems = [];
  const expectedByName = new Map(expectedItems.map((item) => [item.name, item]));
  const actualByName = new Map();
  for (const item of actualItems) {
    if (!actualByName.has(item.name)) {
      actualByName.set(item.name, []);
    }
    actualByName.get(item.name).push(item);
  }

  for (const [name, expected] of expectedByName) {
    const matches = actualByName.get(name);
    if (!matches) {
      problems.push(`missing item "${name}"`);
      continue;
    }
    if (matches.length > 1) {
      problems.push(`item "${name}" appears ${matches.length} times, expected exactly one`);
    }
    compare(expected, matches[0], `item "${name}"`, problems);
  }
  for (const name of actualByName.keys()) {
    if (!expectedByName.has(name)) {
      problems.push(`unexpected item "${name}"`);
    }
  }

  if (problems.length > 0) {
    console.error(`FAIL: ${source} snapshot does not match the ${format} fixture`);
    for (const problem of problems) {
      console.error(`  - ${problem}`);
    }
    process.exit(1);
  }
  console.log(`OK: ${source} ${format} snapshot matches the fixture (${expectedItems.length} items)`);
}

switch (command) {
  case "register":
    await register(args);
    break;
  case "register-argon2":
    await registerArgon2(args);
    break;
  case "fixture":
    fixture(args);
    break;
  case "kdf-bounds-fixtures":
    kdfBoundsFixtures(args);
    break;
  case "expect":
    expect(args);
    break;
  default:
    fail(`unknown subcommand "${command ?? ""}"`);
}
