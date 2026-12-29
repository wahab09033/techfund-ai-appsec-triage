import test from "node:test";
import assert from "node:assert/strict";
import { createTechfundServer } from "../src/server.js";
import { runTriage } from "../src/engine.js";

test("triage filters false positives cleanly while preserving confirmed exploit path", () => {
  const all = runTriage({ scenarioId: "prompt_tool", hideFalsePositives: false });
  const filtered = runTriage({ scenarioId: "prompt_tool", hideFalsePositives: true });

  assert.equal(all.findings.length, 3);
  assert.equal(filtered.findings.length, 1);
  assert.equal(filtered.findings[0].isFalsePositive, false);
  assert.match(filtered.patchDiff, /ALLOWED_QUERIES/);
});

test("HTTP server enforces security headers, CSRF origin, prototype pollution, path traversal, and live triage API", async () => {
  const server = createTechfundServer();
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address();
  assert.ok(addr && typeof addr !== "string");
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  try {
    const homeRes = await fetch(`${baseUrl}/`);
    assert.equal(homeRes.status, 200);
    assert.equal(homeRes.headers.get("x-frame-options"), "DENY");
    assert.equal(homeRes.headers.get("x-content-type-options"), "nosniff");
    assert.ok(homeRes.headers.get("content-security-policy")?.includes("frame-ancestors 'none'"));

    const travRes = await fetch(`${baseUrl}/..%2F..%2Fetc/passwd`);
    assert.equal(travRes.status, 400);

    const csrfRes = await fetch(`${baseUrl}/api/triage`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Origin: "https://evil.example",
      },
      body: JSON.stringify({ scenarioId: "agent_ssrf", hideFalsePositives: true }),
    });
    assert.equal(csrfRes.status, 403);

    const protoRes = await fetch(`${baseUrl}/api/triage`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Origin: baseUrl,
      },
      body: '{"__proto__":{"polluted":true}}',
    });
    assert.equal(protoRes.status, 400);

    const okRes = await fetch(`${baseUrl}/api/triage`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Origin: baseUrl,
      },
      body: JSON.stringify({ scenarioId: "tool_rbac", hideFalsePositives: true }),
    });
    assert.equal(okRes.status, 200);
    const json = (await okRes.json()) as { triage: { findings: unknown[]; advisory: string } };
    assert.equal(json.triage.findings.length, 1);
    assert.equal(json.triage.advisory, "OWASP-LLM08");
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});
