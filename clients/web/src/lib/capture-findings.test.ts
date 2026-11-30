import { test } from "node:test";
import assert from "node:assert/strict";
import { findingFromRow, reportableFindings } from "./capture-findings";

test("findingFromRow maps a capture finding to the shape the UI reads", () => {
  const finding = findingFromRow({
    id: "F-abc123",
    title: "Reflected XSS in search",
    severity: "high",
    description: "The q parameter is reflected unescaped.",
    endpoint: "/search",
    method: "GET",
    cwe: "CWE-79",
    remediation: "Encode on output.",
    verification: { replay_capture_ids: ["cap-1", "cap-2"] },
  });
  assert.deepEqual(finding, {
    id: "F-abc123",
    title: "Reflected XSS in search",
    severity: "high",
    description: "The q parameter is reflected unescaped.",
    evidence: "Replayed captures: cap-1, cap-2",
    attackVector: "GET /search",
    affectedAssets: ["/search"],
    cwe: ["CWE-79"],
    remediation: "Encode on output.",
  });
});

test("findingFromRow falls back to the invariant and drops empty optional fields", () => {
  const finding = findingFromRow({
    id: "F-def456",
    title: "IDOR on order",
    severity: "medium",
    invariant: "A user may only read their own order.",
    endpoint: "/api/order/7",
    method: "",
    cwe: "",
    remediation: "",
    verification: {},
  });
  assert.equal(finding.description, "A user may only read their own order.");
  assert.equal(finding.evidence, "No capture recorded.");
  assert.equal(finding.attackVector, "/api/order/7");
  assert.equal(finding.cwe, undefined);
  assert.equal(finding.remediation, undefined);
});

test("reportableFindings keeps only exploit-verified rows", () => {
  const rows = [
    { id: "F-1", title: "verified", severity: "high", status: "exploit_verified", endpoint: "/a" },
    { id: "F-2", title: "candidate", severity: "low", status: "candidate", endpoint: "/b" },
    { id: "F-3", title: "held", severity: "low", status: "needs_verification", endpoint: "/c" },
  ];
  const kept = reportableFindings(rows);
  assert.equal(kept.length, 1);
  assert.equal(kept[0].id, "F-1");
});

test("reportableFindings treats a non-array as no findings", () => {
  assert.deepEqual(reportableFindings(undefined), []);
  assert.deepEqual(reportableFindings({ findings: [] }), []);
});
