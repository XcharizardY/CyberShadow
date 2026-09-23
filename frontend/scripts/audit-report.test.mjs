import assert from "node:assert/strict";
import test from "node:test";

import { analyzeAuditReport } from "./audit-report.mjs";

function advisory(id, severity, name) {
  return {
    source: 1,
    name,
    dependency: name,
    title: `${id} title`,
    url: `https://github.com/advisories/${id}`,
    severity,
    range: "<1.0.0",
  };
}

function report(vulnerabilities) {
  return { auditReportVersion: 2, vulnerabilities };
}

test("collects high and critical advisory objects", () => {
  const { advisories, unresolved } = analyzeAuditReport(
    report({
      braces: { severity: "high", via: [advisory("GHSA-grv7-fg5c-xmjg", "high", "braces")] },
      elliptic: { severity: "critical", via: [advisory("GHSA-critical-example", "critical", "elliptic")] },
      serialize: { severity: "low", via: [advisory("GHSA-low-example", "low", "serialize")] },
    }),
  );

  assert.deepEqual([...advisories.keys()], ["GHSA-grv7-fg5c-xmjg", "GHSA-critical-example"]);
  assert.deepEqual(unresolved, []);
});

test("resolves a string via through the named package", () => {
  const { advisories, unresolved } = analyzeAuditReport(
    report({
      micromatch: { severity: "high", via: [advisory("GHSA-952p-6rrq-rcjv", "high", "micromatch")] },
      webpack: { severity: "high", via: ["micromatch"] },
    }),
  );

  assert.equal(advisories.size, 1);
  assert.deepEqual(unresolved, []);
});

test("resolves a chain with an intermediate low-severity branch", () => {
  const { advisories, unresolved } = analyzeAuditReport(
    report({
      elliptic: { severity: "low", via: [advisory("GHSA-low-example", "low", "elliptic")] },
      "crypto-browserify": { severity: "low", via: ["elliptic"] },
      "node-libs-browser": { severity: "low", via: ["crypto-browserify"] },
      micromatch: { severity: "high", via: [advisory("GHSA-952p-6rrq-rcjv", "high", "micromatch")] },
      webpack: { severity: "high", via: ["micromatch", "node-libs-browser"] },
    }),
  );

  assert.equal(advisories.size, 1);
  assert.deepEqual(unresolved, []);
});

test("fails a string via whose named package is missing", () => {
  const { unresolved } = analyzeAuditReport(
    report({
      webpack: { severity: "high", via: ["not-in-the-report"] },
    }),
  );

  assert.deepEqual(unresolved, [{ package: "webpack", severity: "high", via: ["not-in-the-report"] }]);
});

test("an identified package does not hide a string-only package", () => {
  const { advisories, unresolved } = analyzeAuditReport(
    report({
      braces: { severity: "high", via: [advisory("GHSA-grv7-fg5c-xmjg", "high", "braces")] },
      webpack: { severity: "high", via: ["missing"] },
    }),
  );

  assert.equal(advisories.size, 1);
  assert.deepEqual(unresolved, [{ package: "webpack", severity: "high", via: ["missing"] }]);
});

test("fails a high package whose advisory object has no identifier", () => {
  const { advisories, unresolved } = analyzeAuditReport(
    report({
      mystery: { severity: "high", via: [{ url: "https://github.com/advisories/", severity: "high" }] },
    }),
  );

  assert.equal(advisories.size, 0);
  assert.deepEqual(unresolved, [{ package: "mystery", severity: "high", via: [] }]);
});

test("a dependency cycle cannot be resolved", () => {
  const { unresolved } = analyzeAuditReport(
    report({
      first: { severity: "high", via: ["second"] },
      second: { severity: "moderate", via: ["first"] },
    }),
  );

  assert.deepEqual(unresolved, [{ package: "first", severity: "high", via: ["second"] }]);
});

test("a dependency cycle that contains an advisory resolves", () => {
  const { advisories, unresolved } = analyzeAuditReport(
    report({
      webpack: { severity: "high", via: ["terser-webpack-plugin"] },
      "terser-webpack-plugin": { severity: "high", via: ["serialize-javascript", "webpack"] },
      "serialize-javascript": {
        severity: "high",
        via: [advisory("GHSA-5c6j-r48x-rmvq", "high", "serialize-javascript")],
      },
    }),
  );

  assert.equal(advisories.size, 1);
  assert.deepEqual(unresolved, []);
});

test("a high package that only reaches a moderate advisory is unresolved", () => {
  const { unresolved } = analyzeAuditReport(
    report({
      first: { severity: "high", via: ["second"] },
      second: { severity: "moderate", via: [advisory("GHSA-moderate-example", "moderate", "second")] },
    }),
  );

  assert.deepEqual(unresolved, [{ package: "first", severity: "high", via: ["second"] }]);
});

test("low and moderate entries are outside the gate", () => {
  const { advisories, unresolved } = analyzeAuditReport(
    report({
      first: { severity: "moderate", via: [advisory("GHSA-moderate-example", "moderate", "first")] },
      second: { severity: "low", via: ["first"] },
    }),
  );

  assert.equal(advisories.size, 0);
  assert.deepEqual(unresolved, []);
});
