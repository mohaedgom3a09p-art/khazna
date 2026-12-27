import assert from "node:assert/strict";
import { test } from "node:test";

import { characterClasses, estimate, hasRun, hasSequence, strengthColor } from "../strength.js";

test("an empty password scores zero", () => {
  const result = estimate("");
  assert.equal(result.score, 0);
  assert.equal(result.bits, 0);
});

test("a short numeric password is weak", () => {
  assert.ok(estimate("1234").score <= 1);
});

test("a famous password is capped low even when long", () => {
  const result = estimate("password");
  assert.ok(result.score <= 1);
  assert.ok(result.suggestions.some((line) => line.includes("مشهورة")));
});

test("an arabic keyboard walk is treated as common", () => {
  assert.ok(estimate("كلمةالسر").score <= 1);
});

test("a long mixed password scores high", () => {
  const result = estimate("Tq7#mZ2!vLr9@Xw4");
  assert.ok(result.score >= 3);
});

test("a repeated character is penalised", () => {
  assert.ok(estimate("aaaaaaaaaaaa").score <= 1);
  assert.equal(hasRun("aaa"), true);
  assert.equal(hasRun("aba"), false);
});

test("a sequence is penalised", () => {
  assert.equal(hasSequence("abcd1234"), true);
  assert.equal(hasSequence("x9#kQ2!m"), false);
});

test("character classes are counted including arabic", () => {
  assert.equal(characterClasses("abc"), 1);
  assert.equal(characterClasses("abcABC"), 2);
  assert.equal(characterClasses("كلمة"), 1);
  assert.equal(characterClasses("aA1!"), 4);
});

test("an arabic phrase with numbers and symbols scores respectably", () => {
  const result = estimate("كتابي_المفضل#2026");
  assert.ok(result.score >= 2);
});

test("short passwords get a length suggestion", () => {
  assert.ok(estimate("Ab1!").suggestions.some((line) => line.includes("12")));
});

test("colors map to the score", () => {
  assert.equal(strengthColor(0), "#fb7185");
  assert.equal(strengthColor(4), "#22c55e");
  assert.equal(strengthColor(9), "#fb7185");
});
