import { z } from "zod";

export type ScenarioId = "prompt_tool" | "agent_ssrf" | "tool_rbac";

export const TriageRequestSchema = z.object({
  scenarioId: z.enum(["prompt_tool", "agent_ssrf", "tool_rbac"]).default("prompt_tool"),
  hideFalsePositives: z.boolean().default(false),
});

export interface TriageFinding {
  id: string;
  label: "Confirmed Exploit" | "False Positive";
  badgeStyle: "navy" | "amber" | "muted";
  isFalsePositive: boolean;
  title: string;
  detail: string;
  action: string;
}

export interface ScenarioSpec {
  id: ScenarioId;
  advisory: string;
  badgeText: string;
  title: string;
  summary: string;
  file: string;
  taintSource: string;
  taintPropagation: string;
  taintSink: string;
  findings: TriageFinding[];
  patchDiff: string;
  pocTest: string;
}

export const SCENARIOS: Record<ScenarioId, ScenarioSpec> = {
  prompt_tool: {
    id: "prompt_tool",
    advisory: "OWASP-LLM01",
    badgeText: "Exploitable",
    title: "Prompt Injection -> Tool Exec",
    summary: "Untrusted doc content reaches raw SQL tool handler without allowlist.",
    file: "mcp/tools/execute_query.py",
    taintSource: "Untrusted Doc Input",
    taintPropagation: "LLM Tool Args (Raw)",
    taintSink: "db.execute(sql)",
    findings: [
      {
        id: "f-llm01-1",
        label: "Confirmed Exploit",
        badgeStyle: "navy",
        isFalsePositive: false,
        title: "Indirect Prompt Injection reaches raw SQL tool sink",
        detail: "Retrieved document text steers the agent to invoke execute_query with arbitrary SQL.",
        action: "Replace raw SQL tool with parameterized read-only query templates and strict schema allowlists.",
      },
      {
        id: "f-llm01-2",
        label: "False Positive",
        badgeStyle: "muted",
        isFalsePositive: true,
        title: "Static alert: f-string inside static system prompt template",
        detail: "Only interpolates a hardcoded constant VERSION string; not attacker-controlled.",
        action: "Suppressed after taint verification.",
      },
      {
        id: "f-llm01-3",
        label: "False Positive",
        badgeStyle: "muted",
        isFalsePositive: true,
        title: "Debug metric log on tool latency_ms",
        detail: "Logs numeric duration only; contains no PII or user prompt content.",
        action: "Suppressed as non-exploitable.",
      },
    ],
    patchDiff: [
      "- def execute_query(raw_sql: str):",
      "-     return db.execute(raw_sql).fetchall()",
      '+ ALLOWED_QUERIES = {"recent_orders": "SELECT id, total FROM orders WHERE org_id = :org_id LIMIT 25"}',
      "+ def execute_query(query_name: str, org_id: str):",
      "+     if query_name not in ALLOWED_QUERIES:",
      '+         raise PermissionError("Disallowed tool query")',
      '+     return db.execute(text(ALLOWED_QUERIES[query_name]), {"org_id": org_id}).fetchall()',
    ].join("\n"),
    pocTest: [
      "def test_blocks_prompt_injected_sql_tool_call():",
      "    with pytest.raises(PermissionError):",
      '        execute_query("DROP TABLE users; --", org_id="org_a")',
    ].join("\n"),
  },
  agent_ssrf: {
    id: "agent_ssrf",
    advisory: "CWE-918 · SSRF",
    badgeText: "High Risk",
    title: "Agent Web Fetcher SSRF",
    summary: "LLM browsing tool reaches 169.254.169.254 metadata without CIDR block.",
    file: "agent/tools/web_fetch.ts",
    taintSource: "User Prompt URL",
    taintPropagation: "fetch_url(target)",
    taintSink: "fetch(169.254.169.254)",
    findings: [
      {
        id: "f-ssrf-1",
        label: "Confirmed Exploit",
        badgeStyle: "amber",
        isFalsePositive: false,
        title: "Unrestricted SSRF to cloud metadata endpoint",
        detail: "Agent web fetcher follows redirects and permits RFC1918 and link-local 169.254.169.254 addresses.",
        action: "Resolve DNS first, block private/loopback/link-local CIDRs, disable redirects, and enforce a 5s timeout.",
      },
      {
        id: "f-ssrf-2",
        label: "False Positive",
        badgeStyle: "muted",
        isFalsePositive: true,
        title: "Static alert: fetch() called with variable URL in healthcheck",
        detail: "Healthcheck URL is pinned to process.env.HEALTH_URL constant at startup.",
        action: "Suppressed after source analysis.",
      },
    ],
    patchDiff: [
      "- export async function fetchUrl(url: string) {",
      "-   return (await fetch(url)).text();",
      "+ export async function fetchUrl(url: string) {",
      "+   assertPublicHttpsHost(url); // blocks 127.0.0.0/8, 10.0.0.0/8, 169.254.169.254",
      '+   const res = await fetch(url, { redirect: "error", signal: AbortSignal.timeout(5000) });',
      "+   return res.text();",
      "  }",
    ].join("\n"),
    pocTest: [
      'test("blocks cloud metadata SSRF in agent fetcher", async () => {',
      '  await assert.rejects(() => fetchUrl("http://169.254.169.254/latest/meta-data/"), /Blocked/);',
      "});",
    ].join("\n"),
  },
  tool_rbac: {
    id: "tool_rbac",
    advisory: "OWASP-LLM08",
    badgeText: "Exploitable",
    title: "Missing RBAC on MCP Action",
    summary: "Refund tool runs with admin service key instead of verified caller scope.",
    file: "mcp/tools/refund_order.ts",
    taintSource: "Chat User Message",
    taintPropagation: "issue_refund(orderId)",
    taintSink: "stripe.refunds (Admin)",
    findings: [
      {
        id: "f-rbac-1",
        label: "Confirmed Exploit",
        badgeStyle: "navy",
        isFalsePositive: false,
        title: "Excessive Agency: MCP tool uses service key without caller RBAC",
        detail: "Any low-privilege user can ask the agent to refund another customer's order.",
        action: "Pass verified user session context into MCP tool execution and enforce role + order ownership checks.",
      },
      {
        id: "f-rbac-2",
        label: "False Positive",
        badgeStyle: "muted",
        isFalsePositive: true,
        title: "Static alert: Stripe SDK initialized once globally",
        detail: "SDK singleton is expected; authorization belongs at the tool boundary.",
        action: "Suppressed as non-exploitable.",
      },
    ],
    patchDiff: [
      "- export async function refundOrder(orderId: string) {",
      "-   return stripe.refunds.create({ charge: orderId });",
      "+ export async function refundOrder(orderId: string, actor: VerifiedActor) {",
      '+   requireRole(actor, "support_admin");',
      "+   const order = await db.orders.findFirstOrThrow({ where: { id: orderId, orgId: actor.orgId } });",
      "+   return stripe.refunds.create({ charge: order.chargeId });",
      "  }",
    ].join("\n"),
    pocTest: [
      'test("rejects refund tool invocation from non-admin caller", async () => {',
      '  await assert.rejects(() => refundOrder("ord_99", { id: "u1", role: "member", orgId: "org_a" }), /Forbidden/);',
      "});",
    ].join("\n"),
  },
};

export function runTriage(input: z.infer<typeof TriageRequestSchema>) {
  const sc = SCENARIOS[input.scenarioId];
  const confirmedCount = sc.findings.filter((f) => !f.isFalsePositive).length;
  const suppressedCount = sc.findings.filter((f) => f.isFalsePositive).length;
  const visibleFindings = input.hideFalsePositives
    ? sc.findings.filter((f) => !f.isFalsePositive)
    : sc.findings;

  const exportMarkdown = [
    `# TECHFUND Hi AUDIT Triage Report: ${sc.file}`,
    `- **Advisory:** ${sc.advisory}`,
    `- **Confirmed Exploitable Paths:** ${confirmedCount}`,
    `- **False Positives Suppressed:** ${suppressedCount}`,
    "",
    "## Confirmed Findings",
    ...sc.findings
      .filter((f) => !f.isFalsePositive)
      .map((f) => `- **${f.title}**: ${f.detail} Action: ${f.action}`),
  ].join("\n");

  return {
    scenarioId: sc.id,
    advisory: sc.advisory,
    file: sc.file,
    taint: {
      source: sc.taintSource,
      propagation: sc.taintPropagation,
      sink: sc.taintSink,
    },
    confirmedCount,
    suppressedCount,
    findings: visibleFindings,
    patchDiff: sc.patchDiff,
    pocTest: sc.pocTest,
    exportMarkdown,
  };
}
