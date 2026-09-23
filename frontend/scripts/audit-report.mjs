/**
 * Pure parsing of an `npm audit --json` report.
 *
 * `via` entries come in two shapes. An object is an advisory with an identifier and a severity. A string names a
 * dependency through which the package is vulnerable; it carries no identifier or severity of its own, so the
 * package can only be matched to a reviewed exception by following the named dependency. A high or critical
 * package that cannot be traced to at least one identified advisory is unidentifiable and must fail the audit
 * rather than be skipped.
 */

export const HIGH_OR_CRITICAL = new Set(["high", "critical"]);

function advisoryID(via) {
  const id = String(via.url ?? "").split("/").pop();
  return id || "";
}

function viaEntries(vulnerability) {
  return Array.isArray(vulnerability.via) ? vulnerability.via : [];
}

/**
 * Return every high/critical advisory found in the report plus every high/critical package whose `via` data cannot
 * be traced to at least one identified advisory.
 */
export function analyzeAuditReport(report) {
  const vulnerabilities = report.vulnerabilities ?? {};
  const advisories = new Map();
  const dependents = new Map();
  const identified = new Set();

  for (const [name, vulnerability] of Object.entries(vulnerabilities)) {
    for (const via of viaEntries(vulnerability)) {
      if (typeof via === "string") {
        if (!dependents.has(via)) dependents.set(via, []);
        dependents.get(via).push(name);
        continue;
      }
      if (typeof via !== "object" || via === null) continue;
      const id = advisoryID(via);
      if (!id || !HIGH_OR_CRITICAL.has(via.severity)) continue;
      identified.add(name);
      advisories.set(id, {
        id,
        package: via.name ?? name,
        severity: via.severity,
        title: via.title ?? "no title",
      });
    }
  }

  // Trace identifiability backwards from the packages that carry a high/critical advisory. A string via is an edge
  // from the named dependency to the package that reports it. Working over the reversed graph visits each package
  // once, so a dependency cycle cannot hide an advisory that is reachable through another branch.
  const queue = [...identified];
  while (queue.length > 0) {
    const dependency = queue.pop();
    for (const dependent of dependents.get(dependency) ?? []) {
      if (identified.has(dependent)) continue;
      identified.add(dependent);
      queue.push(dependent);
    }
  }

  const unresolved = [];
  for (const [name, vulnerability] of Object.entries(vulnerabilities)) {
    if (!HIGH_OR_CRITICAL.has(vulnerability.severity)) continue;
    if (identified.has(name)) continue;
    unresolved.push({
      package: name,
      severity: vulnerability.severity,
      via: viaEntries(vulnerability).filter((via) => typeof via === "string"),
    });
  }

  return { advisories, unresolved };
}
