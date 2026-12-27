import assert from "node:assert/strict";
import { test } from "node:test";

import {
  containerInfo,
  CryptoError,
  decryptBytes,
  deriveKey,
  encryptBytes,
  encryptedName,
  originalName,
  readHeader,
} from "../crypto.js";

const FAST = { iterations: 1000 };
const PASSWORD = "كلمة سر قوية 123!";

function bytes(text) {
  return new TextEncoder().encode(text);
}

function text(value) {
  return new TextDecoder().decode(value);
}

test("a round trip returns the original text", async () => {
  const plain = bytes("محاضرة الشبكات: البروتوكول TCP/IP");
  const sealed = await encryptBytes(plain, PASSWORD, FAST);
  const opened = await decryptBytes(sealed, PASSWORD);
  assert.equal(text(opened), "محاضرة الشبكات: البروتوكول TCP/IP");
});

test("the container starts with the magic bytes", async () => {
  const sealed = await encryptBytes(bytes("hello"), PASSWORD, FAST);
  assert.equal(text(sealed.slice(0, 4)), "KHZ1");
});

test("the header reports the original length", async () => {
  const plain = bytes("1234567890");
  const sealed = await encryptBytes(plain, PASSWORD, FAST);
  const info = containerInfo(sealed);
  assert.equal(info.originalLength, 10);
  assert.equal(info.chunkCount, 1);
});

test("a wrong password is refused", async () => {
  const sealed = await encryptBytes(bytes("secret"), PASSWORD, FAST);
  await assert.rejects(decryptBytes(sealed, "wrong password"), (error) => {
    assert.ok(error instanceof CryptoError);
    assert.equal(error.code, "wrong-password");
    return true;
  });
});

test("an empty password is refused before any work", async () => {
  await assert.rejects(encryptBytes(bytes("x"), "", FAST), /cannot be empty/);
});

test("a tampered byte is detected", async () => {
  const sealed = await encryptBytes(bytes("secret data"), PASSWORD, FAST);
  const copy = sealed.slice();
  copy[copy.length - 20] ^= 0xff;
  await assert.rejects(decryptBytes(copy, PASSWORD), (error) => {
    assert.ok(["tampered", "wrong-password"].includes(error.code));
    return true;
  });
});

test("a file that is not a container is rejected", async () => {
  await assert.rejects(decryptBytes(bytes("not a container at all"), PASSWORD), (error) => {
    assert.equal(error.code, "bad-format");
    return true;
  });
});

test("a truncated container is rejected", async () => {
  const sealed = await encryptBytes(bytes("x".repeat(100)), PASSWORD, FAST);
  await assert.rejects(decryptBytes(sealed.slice(0, sealed.length - 10), PASSWORD));
});

test("a big file is split into chunks and rejoins exactly", async () => {
  const plain = new Uint8Array(2500);
  for (let index = 0; index < plain.length; index += 1) plain[index] = index % 251;
  const sealed = await encryptBytes(plain, PASSWORD, { ...FAST, chunkSize: 1024 });
  const info = containerInfo(sealed);
  assert.equal(info.chunkCount, 3);
  const opened = await decryptBytes(sealed, PASSWORD);
  assert.deepEqual([...opened], [...plain]);
});

test("reordering chunks is detected", async () => {
  const plain = new Uint8Array(3000).fill(7);
  const sealed = await encryptBytes(plain, PASSWORD, { ...FAST, chunkSize: 1024 });
  const header = sealed.slice(0, 41);
  const size = 12 + 1024 + 16;
  const first = sealed.slice(41, 41 + size);
  const second = sealed.slice(41 + size, 41 + size * 2);
  const third = sealed.slice(41 + size * 2);
  const reordered = new Uint8Array(sealed.length);
  reordered.set(header, 0);
  reordered.set(second, header.length);
  reordered.set(first, header.length + second.length);
  reordered.set(third, header.length + second.length + first.length);
  await assert.rejects(decryptBytes(reordered, PASSWORD), (error) => {
    assert.ok(["tampered", "wrong-password"].includes(error.code));
    return true;
  });
});

test("two encryptions of the same input differ", async () => {
  const plain = bytes("same text");
  const first = await encryptBytes(plain, PASSWORD, FAST);
  const second = await encryptBytes(plain, PASSWORD, FAST);
  assert.notDeepEqual([...first], [...second]);
});

test("a fixed iv produces a reproducible container", async () => {
  const plain = bytes("same text");
  const fixed = () => new Uint8Array(12).fill(9);
  const salt = new Uint8Array(16).fill(1);
  const first = await encryptBytes(plain, PASSWORD, { ...FAST, salt, ivFor: fixed });
  const second = await encryptBytes(plain, PASSWORD, { ...FAST, salt, ivFor: fixed });
  assert.deepEqual([...first], [...second]);
});

test("deriveKey is deterministic for the same salt", async () => {
  const salt = new Uint8Array(16).fill(3);
  const first = await deriveKey("pass", salt, 1000);
  const second = await deriveKey("pass", salt, 1000);
  const probe = crypto.getRandomValues(new Uint8Array(12));
  const sealed = await crypto.subtle.encrypt({ name: "AES-GCM", iv: probe }, first, bytes("x"));
  const opened = await crypto.subtle.decrypt({ name: "AES-GCM", iv: probe }, second, sealed);
  assert.equal(text(new Uint8Array(opened)), "x");
});

test("readHeader exposes the parameters", async () => {
  const sealed = await encryptBytes(bytes("abc"), PASSWORD, { ...FAST, chunkSize: 4096 });
  const header = readHeader(sealed);
  assert.equal(header.iterations, 1000);
  assert.equal(header.chunkSize, 4096);
  assert.equal(header.salt.length, 16);
});

test("file names swap the extension", () => {
  assert.equal(encryptedName("lecture.pdf"), "lecture.khz");
  assert.equal(originalName("lecture.khz"), "lecture");
  assert.equal(encryptedName("no-extension"), "no-extension.khz");
});
