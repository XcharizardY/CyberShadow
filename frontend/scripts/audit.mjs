#!/usr/bin/env node
/**
 * Audit the frontend lockfile, allowing only reviewed advisories that have no
 * patched release and no runtime exposure.
 *
 * `npm audit` has no exception mechanism, so this wrapper fails on every high
 * or critical advisory. An exception can be added below with a review date;
 * once that date passes the audit fails until the exception is revisited,
 * so a temporary acceptance cannot quietly become permanent. A high or critical
 * entry whose `via` data cannot be traced to an advisory identifier fails
 * closed instead of being skipped.
 */
import { execSync } from "node:child_process";
import { analyzeAuditReport } from "./audit-report.mjs";

const ALLOWED = [];

let raw;
try {
  raw = execSync("npm audit --json", {
    encoding: "utf8",
    maxBuffer: 16 * 1024 * 1024,
    stdio: ["ignore", "pipe", "pipe"],
  });
} catch (error) {
  raw = error.stdout;
  if (!raw) {
    console.error("npm audit failed without a JSON report.");
    if (error.stderr) console.error(String(error.stderr).trim());
    process.exit(1);
  }
}

let report;
try {
  report = JSON.parse(raw);
} catch {
  console.error("npm audit did not return valid JSON.");
  process.exit(1);
}

if (report.error) {
  console.error(`npm audit failed: ${report.error.summary ?? report.error.code ?? "unknown error"}`);
  process.exit(1);
}
if (!report.metadata || !report.vulnerabilities) {
  console.error("npm audit report is missing its metadata or vulnerability list.");
  process.exit(1);
}

const { advisories, unresolved } = analyzeAuditReport(report);

const exceptions = new Map(ALLOWED.map((entry) => [entry.id, entry]));
const applied = new Set();
const today = new Date().toISOString().slice(0, 10);
let failed = false;

for (const entry of unresolved) {
  const chain = entry.via.length > 0 ? ` (via ${entry.via.join(", ")})` : "";
  console.error(`ERROR: ${entry.severity.toUpperCase()} ${entry.package} has no identifiable advisory${chain}.`);
  console.error(
    "  An unidentifiable high/critical entry cannot be matched to a reviewed exception, so the audit fails closed.",
  );
  failed = true;
}

for (const advisory of advisories.values()) {
  const exception = exceptions.get(advisory.id);
  if (!exception || exception.package !== advisory.package) {
    console.error(
      `ERROR: ${advisory.severity.toUpperCase()} ${advisory.id} (${advisory.package}): ${advisory.title}`,
    );
    console.error(`  https://github.com/advisories/${advisory.id}`);
    failed = true;
    continue;
  }
  applied.add(advisory.id);
  console.warn(
    `WARNING: ${advisory.severity.toUpperCase()} ${advisory.id} (${advisory.package}) accepted until ${exception.reviewBy}`,
  );
  console.warn(`  ${exception.reason}`);
}

for (const exception of ALLOWED) {
  if (!applied.has(exception.id)) {
    if (advisories.has(exception.id)) {
      console.error(
        `ERROR: the ${exception.id} exception does not match the reported package; fix or remove it.`,
      );
      failed = true;
    } else {
      console.warn(
        `note: ${exception.id} is no longer reported; remove it from frontend/scripts/audit.mjs`,
      );
    }
  }
  if (today > exception.reviewBy) {
    console.error(
      `ERROR: the ${exception.id} exception expired on ${exception.reviewBy}; review it again.`,
    );
    failed = true;
  }
}

const counts = report.metadata.vulnerabilities;
const highOrCritical = (counts.high ?? 0) + (counts.critical ?? 0);
if (!failed && highOrCritical > 0 && advisories.size === 0) {
  console.error(
    `npm audit reports ${highOrCritical} high/critical vulnerabilities without advisory identifiers.`,
  );
  failed = true;
}

if (failed) process.exit(1);
console.log("Frontend dependency audit passed.");
