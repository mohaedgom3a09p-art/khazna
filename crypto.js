const MAGIC = [0x4b, 0x48, 0x5a, 0x31];
const VERSION = 1;
const HEADER_SIZE = 41;
const SALT_SIZE = 16;
const IV_SIZE = 12;
const TAG_SIZE = 16;
const DEFAULT_CHUNK = 1 << 20;
const DEFAULT_ITERATIONS = 600000;

export class CryptoError extends Error {
  constructor(code, message) {
    super(message);
    this.code = code;
    this.message = message;
  }
}

export function randomBytes(length) {
  const bytes = new Uint8Array(length);
  crypto.getRandomValues(bytes);
  return bytes;
}

export async function deriveKey(password, salt, iterations = DEFAULT_ITERATIONS) {
  if (!password) {
    throw new CryptoError("empty-password", "The password cannot be empty.");
  }
  const material = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(password),
    "PBKDF2",
    false,
    ["deriveKey"]
  );
  return crypto.subtle.deriveKey(
    {
      name: "PBKDF2",
      salt,
      iterations,
      hash: "SHA-256",
    },
    material,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

function buildHeader(salt, iterations, chunkSize, chunkCount, originalLength) {
  const header = new Uint8Array(HEADER_SIZE);
  header.set(MAGIC, 0);
  header[4] = VERSION;
  const view = new DataView(header.buffer);
  view.setUint32(5, iterations, false);
  header.set(salt, 9);
  view.setUint32(25, chunkSize, false);
  view.setUint32(29, chunkCount, false);
  view.setBigUint64(33, BigInt(originalLength), false);
  return header;
}

export function readHeader(bytes) {
  if (bytes.length < HEADER_SIZE) {
    throw new CryptoError("bad-format", "This file is too short to be a khazna file.");
  }
  for (let index = 0; index < MAGIC.length; index += 1) {
    if (bytes[index] !== MAGIC[index]) {
      throw new CryptoError("bad-format", "This is not a khazna file.");
    }
  }
  if (bytes[4] !== VERSION) {
    throw new CryptoError("bad-version", `This file uses version ${bytes[4]}, which this build cannot open.`);
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  return {
    iterations: view.getUint32(5, false),
    salt: bytes.slice(9, 9 + SALT_SIZE),
    chunkSize: view.getUint32(25, false),
    chunkCount: view.getUint32(29, false),
    originalLength: Number(view.getBigUint64(33, false)),
  };
}

function chunkAad(header, index) {
  const aad = new Uint8Array(header.length + 4);
  aad.set(header, 0);
  new DataView(aad.buffer).setUint32(header.length, index, false);
  return aad;
}

export async function encryptBytes(plainBytes, password, options = {}) {
  const iterations = options.iterations ?? DEFAULT_ITERATIONS;
  const chunkSize = options.chunkSize ?? DEFAULT_CHUNK;
  const salt = options.salt ?? randomBytes(SALT_SIZE);
  const key = await deriveKey(password, salt, iterations);
  const chunkCount = Math.max(1, Math.ceil(plainBytes.length / chunkSize));
  const header = buildHeader(salt, iterations, chunkSize, chunkCount, plainBytes.length);

  const parts = [header];
  let total = header.length;
  for (let index = 0; index < chunkCount; index += 1) {
    const start = index * chunkSize;
    const slice = plainBytes.subarray(start, Math.min(start + chunkSize, plainBytes.length));
    const iv = options.ivFor ? options.ivFor(index) : randomBytes(IV_SIZE);
    const sealed = new Uint8Array(
      await crypto.subtle.encrypt(
        { name: "AES-GCM", iv, additionalData: chunkAad(header, index) },
        key,
        slice
      )
    );
    parts.push(iv, sealed);
    total += iv.length + sealed.length;
  }

  const output = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    output.set(part, offset);
    offset += part.length;
  }
  return output;
}

export async function decryptBytes(container, password) {
  const header = readHeader(container);
  const key = await deriveKey(password, header.salt, header.iterations);
  const pieces = [];
  let offset = HEADER_SIZE;
  for (let index = 0; index < header.chunkCount; index += 1) {
    if (offset + IV_SIZE + TAG_SIZE > container.length) {
      throw new CryptoError("truncated", "This file stops before the end. It was cut or damaged.");
    }
    const iv = container.slice(offset, offset + IV_SIZE);
    offset += IV_SIZE;
    const remaining = container.length - offset;
    const chunkLength =
      index === header.chunkCount - 1
        ? remaining
        : Math.min(header.chunkSize + TAG_SIZE, remaining);
    const body = container.slice(offset, offset + chunkLength);
    offset += chunkLength;
    let opened;
    try {
      opened = new Uint8Array(
        await crypto.subtle.decrypt(
          {
            name: "AES-GCM",
            iv,
            additionalData: chunkAad(container.slice(0, HEADER_SIZE), index),
          },
          key,
          body
        )
      );
    } catch (error) {
      if (index === 0) {
        throw new CryptoError("wrong-password", "Wrong password, or the file was altered.");
      }
      throw new CryptoError("tampered", "The file was changed after it was encrypted.");
    }
    pieces.push(opened);
  }

  if (offset !== container.length) {
    throw new CryptoError("trailing-data", "There is unexpected data at the end of this file.");
  }

  const output = new Uint8Array(header.originalLength);
  let written = 0;
  for (const piece of pieces) {
    output.set(piece.subarray(0, Math.min(piece.length, output.length - written)), written);
    written += piece.length;
  }
  return output;
}

export async function encryptFile(file, password, options = {}) {
  const plain = new Uint8Array(await file.arrayBuffer());
  return encryptBytes(plain, password, options);
}

export function containerInfo(container) {
  const header = readHeader(container);
  return {
    version: VERSION,
    iterations: header.iterations,
    chunkSize: header.chunkSize,
    chunkCount: header.chunkCount,
    originalLength: header.originalLength,
    salt: header.salt,
  };
}

export function encryptedName(name) {
  const base = String(name || "file").replace(/\.[^.]+$/, "");
  return `${base}.khz`;
}

export function originalName(name) {
  return String(name || "file").replace(/\.khz$/i, "");
}
