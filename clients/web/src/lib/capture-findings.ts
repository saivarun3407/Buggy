// Findings for the web UI, read from capture-mcp (findings.sqlite3), the single
// source of truth the CLI and launcher also use. The findings page and the
// engagement export both call captureFindings; the row mapping is pure so it is
// tested without a server. An unreachable or unconfigured capture server is an
// `{ error }` result, never an exception, like the status snapshot's reads.

import { callMcpTool } from "@/app/api/engagements/[id]/status/mcp";

export interface Finding {
  id: string;
  title: string;
  severity: string;
  description: string;
  evidence: string;
  attackVector: string;
  affectedAssets: string[];
  cwe?: string[];
  remediation?: string;
}

const CAPTURE_URL_ENV = "BUGGY_MCP_CAPTURE_URL";
const TOKEN_ENV = "BUGGY_STACK_MCP_TOKEN";

// A capture finding is report-ready once its exploit is verified: the store's
// analogue of the published, confirmed findings the graph query used to return.
const REPORTABLE_STATUS = "exploit_verified";
// It is reportable when the grader cleared it to submit, or when grading was
// off and it has no grade. Mirrors REPORTABLE_GRADES in buggy.findings.report,
// which reads a missing grade as "": a finding the grader held or discarded
// (a disprover's false_positive verdict holds it) is proven, not reportable.
const REPORTABLE_GRADES: readonly unknown[] = ["submit", "", null, undefined];

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function str(value: unknown): string {
  return typeof value === "string" ? value : "";
}

/** One capture finding (finding_submit's contract dict) as the UI shows it. */
export function findingFromRow(row: Record<string, unknown>): Finding {
  const method = str(row.method);
  const endpoint = str(row.endpoint);
  const verification = isRecord(row.verification) ? row.verification : {};
  const captureIds = Array.isArray(verification.replay_capture_ids)
    ? verification.replay_capture_ids.filter((id): id is string => typeof id === "string")
    : [];
  const cwe = str(row.cwe);
  const remediation = str(row.remediation);
  return {
    id: str(row.id),
    title: str(row.title),
    severity: str(row.severity),
    description: str(row.description) || str(row.invariant) || "No description recorded.",
    evidence: captureIds.length > 0 ? `Replayed captures: ${captureIds.join(", ")}` : "No capture recorded.",
    attackVector: [method, endpoint].filter(Boolean).join(" ") || "Unknown",
    affectedAssets: endpoint ? [endpoint] : [],
    cwe: cwe ? [cwe] : undefined,
    remediation: remediation || undefined,
  };
}

/** The reportable findings from a `findings_list` result, in the UI shape. */
export function reportableFindings(rows: unknown): Finding[] {
  if (!Array.isArray(rows)) return [];
  return rows
    .filter(isRecord)
    .filter((row) => str(row.status) === REPORTABLE_STATUS && REPORTABLE_GRADES.includes(row.grade))
    .map(findingFromRow);
}

/** Reportable findings for `engagement`, or `{ error }` when capture cannot be read. */
export async function captureFindings(
  engagement: string,
): Promise<{ findings: Finding[] } | { error: string }> {
  const url = (process.env[CAPTURE_URL_ENV] ?? "").trim();
  const token = (process.env[TOKEN_ENV] ?? "").trim();
  if (!url) return { error: `the capture server is not configured (${CAPTURE_URL_ENV})` };
  if (!token) return { error: `the capture server cannot be asked (${TOKEN_ENV} is not set)` };
  const result = await callMcpTool(url, token, "findings_list", { engagement });
  if (result.error) return { error: str(result.error) || "the capture server call failed" };
  return { findings: reportableFindings(result.findings) };
}
