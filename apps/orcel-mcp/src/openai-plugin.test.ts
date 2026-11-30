import assert from "node:assert/strict";
import test from "node:test";
import { existsSync, readFileSync, readdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { discoverTools } from "./discovery.js";
import { buildAuthorizationServerMetadata } from "./oauth_authorization.js";
import {
  buildOpenAIPluginPackage,
  findSecrets,
  isMcpEndpointUrl,
  validateConfig,
  validateOpenAIPluginPackage,
  type OpenAIPluginConfig,
  type PackageFiles
} from "./openai_plugin.js";
import { LOCAL_ONLY_TOOL_NAMES, REMOTE_TOOL_NAMES, securitySchemesFor } from "./tool_contract.js";

const here = dirname(fileURLToPath(import.meta.url));
const repo = join(here, "..", "..", "..");
const source = join(repo, "distribution", "openai");
const config = JSON.parse(readFileSync(join(source, "plugin.config.json"), "utf8")) as OpenAIPluginConfig;
const logoSvg = readFileSync(join(source, "assets", "logo.svg"), "utf8");
const reviewFiles = Object.fromEntries(
  readdirSync(join(source, "review")).map((name) => [name, readFileSync(join(source, "review", name), "utf8")])
);
const MCP_URL = "https://relay.orcel.test/mcp";
const pkgVersion = (JSON.parse(readFileSync(join(here, "..", "package.json"), "utf8")) as { version: string }).version;

async function buildPackage(): Promise<PackageFiles> {
  const tools = await discoverTools({ transportKind: "relay", providerKind: "openai", toolSurfaceProfile: "core" });
  return buildOpenAIPluginPackage({ config, version: pkgVersion, mcpUrl: MCP_URL, logoSvg, tools, reviewFiles });
}

function mutate(files: PackageFiles, path: string, change: (value: Record<string, unknown>) => void): PackageFiles {
  const parsed = JSON.parse(files[path] ?? "{}") as Record<string, unknown>;
  change(parsed);
  return { ...files, [path]: JSON.stringify(parsed) };
}

test("the Orcel package builds reproducibly from clean source and validates", async () => {
  const first = await buildPackage();
  const second = await buildPackage();
  assert.deepEqual(first, second, "the package is deterministic");
  assert.deepEqual(validateOpenAIPluginPackage(first), []);
  assert.deepEqual(Object.keys(first).sort(), [
    "SHA256SUMS.txt",
    "assets/logo.svg",
    "mcp.json",
    "plugin.json",
    "review/DEMO_RECORDING.md",
    "review/RELEASE_NOTES.md",
    "review/distribution-state.json",
    "review/test-cases.json",
    "review/tool-scan.json"
  ]);
  const mcp = JSON.parse(first["mcp.json"] ?? "") as { mcpServers: Record<string, unknown> };
  assert.deepEqual(mcp.mcpServers, { orcel: { type: "streamable-http", url: MCP_URL } });
  const plugin = JSON.parse(first["plugin.json"] ?? "") as Record<string, unknown>;
  assert.equal(plugin.name, "orcel");
  assert.equal(plugin.license, "Apache-2.0");
  assert.deepEqual(Object.keys(plugin.extensions as object), ["com.openai"]);
});

test("OpenAI-visible tools are exactly the core profile with contract annotations and schemes", async () => {
  const files = await buildPackage();
  const scan = JSON.parse(files["review/tool-scan.json"] ?? "") as { tools: Array<Record<string, unknown>> };
  assert.deepEqual(scan.tools.map((tool) => tool.name).sort(), [...REMOTE_TOOL_NAMES].sort());
  for (const tool of scan.tools) {
    assert.equal(LOCAL_ONLY_TOOL_NAMES.includes(String(tool.name)), false);
    assert.deepEqual(tool.securitySchemes, securitySchemesFor(String(tool.name)));
    assert.equal((tool.securitySchemes as unknown as Array<{ type: string }>).some((scheme) => scheme.type === "noauth"), false);
  }
  for (const local of LOCAL_ONLY_TOOL_NAMES) {
    assert.equal(securitySchemesFor(local), null, `${local} has no remote scheme`);
  }
});

test("tampered packages fail validation", async () => {
  const files = await buildPackage();
  const cases: Array<[string, PackageFiles]> = [
    ["local-only tool", mutate(files, "review/tool-scan.json", (scan) => {
      (scan.tools as unknown[]).push({ name: "clipboard_read", description: "x", annotations: {}, securitySchemes: null });
    })],
    ["missing tool", mutate(files, "review/tool-scan.json", (scan) => {
      (scan.tools as unknown[]).pop();
    })],
    ["weakened annotation", mutate(files, "review/tool-scan.json", (scan) => {
      const tool = (scan.tools as Array<Record<string, unknown>>).find((t) => t.name === "fs_remove");
      (tool!.annotations as Record<string, unknown>).destructiveHint = false;
    })],
    ["anonymous scheme", mutate(files, "review/tool-scan.json", (scan) => {
      const tool = (scan.tools as Array<Record<string, unknown>>)[0];
      tool!.securitySchemes = [{ type: "noauth" }];
    })],
    ["second server", mutate(files, "mcp.json", (mcp) => {
      (mcp.mcpServers as Record<string, unknown>).other = { type: "streamable-http", url: "https://other.test/mcp" };
    })],
    ["http endpoint", mutate(files, "mcp.json", (mcp) => {
      (mcp.mcpServers as Record<string, Record<string, unknown>>).orcel!.url = "http://relay.orcel.test/mcp";
    })],
    ["server headers", mutate(files, "mcp.json", (mcp) => {
      (mcp.mcpServers as Record<string, Record<string, unknown>>).orcel!.headers = { Authorization: "Bearer x" };
    })],
    ["foreign extension", mutate(files, "plugin.json", (plugin) => {
      (plugin.extensions as Record<string, unknown>)["com.example"] = {};
    })],
    ["unexpected top-level field", mutate(files, "plugin.json", (plugin) => {
      plugin.hooks = "./hooks.json";
    })],
    ["escaping asset", mutate(files, "plugin.json", (plugin) => {
      ((plugin.extensions as Record<string, Record<string, Record<string, unknown>>>)["com.openai"]!.interface!).logo = "../logo.svg";
    })],
    ["secret in review", { ...files, "review/RELEASE_NOTES.md": "client_secret=abc" }],
    ["private key", { ...files, "assets/logo.svg": "-----BEGIN PRIVATE KEY-----" }]
  ];
  for (const [label, tampered] of cases) {
    assert.ok(validateOpenAIPluginPackage(tampered).length > 0, label);
  }
});

test("configuration and endpoint validation fail closed", () => {
  assert.deepEqual(validateConfig(config), []);
  for (const url of ["http://relay.test/mcp", "https://relay.test/", "https://user:pw@relay.test/mcp", "https://relay.test/mcp?x=1", "https://localhost/mcp", "https://127.0.0.1/mcp", "", 42]) {
    assert.equal(isMcpEndpointUrl(url), false, String(url));
  }
  assert.equal(isMcpEndpointUrl(MCP_URL), true);
  assert.ok(validateConfig({ ...config, privacyPolicyURL: "http://example.com/privacy" }).length > 0);
  assert.ok(validateConfig({ ...config, supportURL: `https://example.com/${"a".repeat(1100)}` }).length > 0);
  assert.throws(() => buildOpenAIPluginPackage({ config, version: "0.2.0", mcpUrl: "https://relay.test/", logoSvg, tools: [] }));
});

test("listing URLs point at real repository documents and no paid service is required", () => {
  for (const [field, path] of [
    ["privacyPolicyURL", "docs/legal/PRIVACY.md"],
    ["termsOfServiceURL", "docs/legal/TERMS.md"],
    ["securityURL", "SECURITY.md"]
  ] as const) {
    assert.ok(config[field].endsWith(`/blob/main/${path}`), field);
    assert.ok(existsSync(join(repo, path)), path);
  }
  for (const value of Object.values(config).flat()) {
    if (typeof value === "string" && value.startsWith("https://")) {
      assert.equal(new URL(value).hostname, "github.com", `${value} must not require a paid host`);
    }
  }
  const committed = readdirSync(source, { recursive: true }).map(String);
  assert.equal(committed.some((name) => name.endsWith("mcp.json") || name.endsWith("plugin.json")), false, "no endpoint is committed");
});

test("the review bundle has exactly five positive and three negative cases over core tools", () => {
  const cases = JSON.parse(reviewFiles["test-cases.json"] ?? "") as {
    positive: Array<{ id: string; prompt: string; tools: string[]; expected: string }>;
    negative: Array<{ id: string; prompt: string; tools: string[]; expected: string; reason: string }>;
  };
  assert.equal(cases.positive.length, 5);
  assert.equal(cases.negative.length, 3);
  for (const entry of cases.positive) {
    assert.ok(entry.tools.length > 0 && entry.prompt.length > 0 && entry.expected.length > 0, entry.id);
    for (const tool of entry.tools) {
      assert.ok(REMOTE_TOOL_NAMES.includes(tool), `${entry.id} uses ${tool}`);
    }
  }
  for (const entry of cases.negative) {
    assert.deepEqual(entry.tools, [], `${entry.id} must use no tool`);
    assert.ok(entry.reason.length > 20, entry.id);
  }
  for (const [name, text] of Object.entries(reviewFiles)) {
    assert.deepEqual(findSecrets(text), [], name);
  }
});

test("provider-controlled distribution states are never promoted by software", () => {
  const state = JSON.parse(reviewFiles["distribution-state.json"] ?? "") as {
    states: string[];
    provider_controlled: string[];
    status: Record<string, { state: string; evidence?: unknown; blockers?: string[] }>;
  };
  assert.deepEqual(state.states, ["SOFTWARE_READY", "SUBMISSION_READY", "SUBMITTED", "APPROVED", "PUBLISHED", "ACCOUNT_VERIFIED"]);
  assert.deepEqual(state.provider_controlled, ["SUBMITTED", "APPROVED", "PUBLISHED", "ACCOUNT_VERIFIED"]);
  for (const name of state.provider_controlled) {
    const entry = state.status[name];
    assert.ok(entry !== undefined, name);
    if (entry.state !== "NOT_OBSERVED") {
      assert.ok(entry.evidence !== null && typeof entry.evidence === "object", `${name} needs observed provider evidence`);
    }
  }
  const submission = state.status.SUBMISSION_READY;
  if (submission?.state !== "READY") {
    assert.ok((submission?.blockers ?? []).length > 0, "an unready submission names its blockers");
  }
});

test("authorization metadata advertises only what the relay implements", () => {
  const metadata = buildAuthorizationServerMetadata("https://relay.orcel.test");
  assert.equal(metadata.client_id_metadata_document_supported, false);
  assert.equal(metadata.registration_endpoint, "https://relay.orcel.test/oauth/register");
  assert.deepEqual(metadata.code_challenge_methods_supported, ["S256"]);
  assert.equal(metadata.authorization_response_iss_parameter_supported, true);
});

test("at most one grain is active (or the founder-sequenced SG-000096/SG-000127 pair, with SG-000097, SG-000119, SG-000122, SG-000128, SG-000129, SG-000130 and SG-000131 to SG-000136 by founder decision) and no later grain is activated ahead of it", () => {
  const dir = join(repo, ".specgrain", "specs");
  const specs = readdirSync(dir).filter((name) => /^SG-\d{6}\.json$/.test(name)).sort();
  const active = specs.filter((name) => (JSON.parse(readFileSync(join(dir, name), "utf8")) as { state: string }).state !== "CLOSED");
  // SG-000108 (issue #290), SG-000126 (issue #435) and SG-000120 (ORCEL-RJ,
  // founder sequencing of 2026-10-25, issue #455) ran beside SG-000096 and
  // are closed. The only lawful open set is SG-000096 with SG-000127
  // (ORCEL-F4, founder sequencing: mandate #435, tracked under #446).
  // SG-000128 (ORCEL-UIA, scoped UIA subtree observation) runs beside them
  // by founder decision of 2026-10-29 (issue #515), which CURRENT.md records.
  // SG-000129 (ORCEL-AGENT, the Orcel Agent planner client) ran beside all
  // three by founder decision of 2026-10-30 (issue #536) and is closed.
  // SG-000122 (ORCEL-BR, browser form actions, narrow scope) ran beside
  // SG-000096, SG-000127 and SG-000128 by founder decision of 2026-11-14
  // (issue #753) and is closed (CURRENT.md). Its number was reserved in the
  // backlog before SG-000126 to SG-000129 were activated.
  // SG-000130 (ORCEL-F5, workbook sources in the report task) ran beside
  // SG-000096, SG-000122, SG-000127 and SG-000128 by founder go-ahead of
  // 2026-11-15, posted on issue #760, and is closed (CURRENT.md).
  // SG-000119 (ORCEL-CR, the read-only Tauri 2 Control Room skeleton on
  // Windows) ran beside SG-000096, SG-000127 and SG-000128 by founder
  // decision of 2026-11-16, recorded on issue #773, and is closed
  // (CURRENT.md). Its number was reserved in the backlog (CR-03) before
  // SG-000120 to SG-000130 were activated.
  // SG-000131, SG-000132, SG-000133 and SG-000134 (ORCEL-UP, the unified
  // platform's Wave 1: contracts and audit chain, Windows Full Control, web
  // intelligence and web jobs) and SG-000097 (P20, full filesystem access,
  // out of the P20 sequential order) run beside SG-000096, SG-000127 and
  // SG-000128 (and ran beside SG-000119 until its closeout) by founder
  // decision of 2026-11-17, given in the Claude Code session, which
  // CURRENT.md records; no tracking issue was opened. SG-000101 and
  // SG-000102 stay reserved for their P20 roles.
  // Update this pin when any of the others closes.
  // SG-000135 (ORCEL-BROWSER, the Orcel Browser Session Broker, browser-full
  // profile and Full Access browser leases) runs beside SG-000096, SG-000097,
  // SG-000127, SG-000128 and SG-000131 to SG-000134 by founder decision of
  // 2026-11-17, given in the Claude Code session, which CURRENT.md records;
  // no tracking issue was opened.
  // SG-000136 (ORCEL-MACOS, the macOS M1 activation: the unsigned developer
  // per-user install and the orcel lifecycle and MCP commands on macOS) runs
  // beside SG-000096, SG-000097, SG-000127, SG-000128 and SG-000131 to
  // SG-000135 by founder approval of 2026-11-23, given in the Claude Code
  // session, which CURRENT.md records; no tracking issue was opened.
  // The current lawful state: SG-000096, SG-000097, SG-000127, SG-000128 and
  // SG-000131 to SG-000136 open, SG-000119, SG-000122, SG-000129 and
  // SG-000130 closed. This branch must stay above the branches below.
  if (active.length === 10 && specs.includes("SG-000136.json")) {
    assert.deepEqual(
      active,
      ["SG-000096.json", "SG-000097.json", "SG-000127.json", "SG-000128.json", "SG-000131.json", "SG-000132.json", "SG-000133.json", "SG-000134.json", "SG-000135.json", "SG-000136.json"],
      `parallel active grains: ${active.join(", ")}`
    );
    const current = readFileSync(join(repo, "docs", "canonical", "CURRENT.md"), "utf8");
    assert.ok(current.includes("SG-000127 runs with SG-000096 as the open pair by founder sequencing of 2026-10-22 (issue #446)"), "SG-000127 requires its recorded founder sequencing");
    assert.ok(current.includes("SG-000128 runs beside SG-000096 and SG-000127 as an additional active grain by founder decision of 2026-10-29"), "SG-000128 requires its recorded founder decision");
    assert.ok(
      current.includes("SG-000131, SG-000132, SG-000133, SG-000134 and SG-000097 run beside SG-000096, SG-000119, SG-000127 and SG-000128 as additional active grains by founder decision of 2026-11-17, given in the Claude Code session"),
      "SG-000131 to SG-000134 and SG-000097 require their recorded founder decision"
    );
    assert.ok(
      current.includes("SG-000135 runs beside SG-000096, SG-000097, SG-000127, SG-000128 and SG-000131 to SG-000134 as an additional active grain by founder decision of 2026-11-17, given in the Claude Code session"),
      "SG-000135 requires its recorded founder decision"
    );
    assert.ok(
      current.includes("SG-000136 runs beside SG-000096, SG-000097, SG-000127, SG-000128 and SG-000131 to SG-000135 as an additional active grain by founder approval of 2026-11-23, given in the Claude Code session"),
      "SG-000136 requires its recorded founder approval"
    );
    assert.ok(current.includes("SG-000119 closed canonically on implementation PR `#787`"), "SG-000119's closeout is recorded");
    assert.ok(current.includes("SG-000122 closed canonically on implementation PR `#769`"), "SG-000122's closeout is recorded");
    assert.ok(current.includes("SG-000129 closed canonically on implementation PR `#554`"), "SG-000129's closeout is recorded");
    assert.ok(current.includes("SG-000130 closed canonically on implementation PR `#766`"), "SG-000130's closeout is recorded");
    for (const closed of ["SG-000108.json", "SG-000119.json", "SG-000120.json", "SG-000122.json", "SG-000126.json", "SG-000129.json", "SG-000130.json"]) {
      const spec = JSON.parse(readFileSync(join(dir, closed), "utf8")) as { state: string };
      assert.equal(spec.state, "CLOSED", `the open set follows the closed ${closed}`);
    }
    assert.deepEqual(
      specs.filter((name) => name > "SG-000096.json"),
      [
        "SG-000097.json", "SG-000108.json", "SG-000119.json", "SG-000120.json", "SG-000122.json", "SG-000126.json", "SG-000127.json",
        "SG-000128.json", "SG-000129.json", "SG-000130.json", "SG-000131.json", "SG-000132.json", "SG-000133.json", "SG-000134.json",
        "SG-000135.json", "SG-000136.json"
      ],
      "no other grain beyond SG-000096 exists"
    );
    return;
  }
  // The lawful state before SG-000136: SG-000096, SG-000097, SG-000127,
  // SG-000128 and SG-000131 to SG-000135 open, SG-000119, SG-000122,
  // SG-000129 and SG-000130 closed.
  if (active.length === 9 && specs.includes("SG-000135.json")) {
    assert.deepEqual(
      active,
      ["SG-000096.json", "SG-000097.json", "SG-000127.json", "SG-000128.json", "SG-000131.json", "SG-000132.json", "SG-000133.json", "SG-000134.json", "SG-000135.json"],
      `parallel active grains: ${active.join(", ")}`
    );
    const current = readFileSync(join(repo, "docs", "canonical", "CURRENT.md"), "utf8");
    assert.ok(current.includes("SG-000127 runs with SG-000096 as the open pair by founder sequencing of 2026-10-22 (issue #446)"), "SG-000127 requires its recorded founder sequencing");
    assert.ok(current.includes("SG-000128 runs beside SG-000096 and SG-000127 as an additional active grain by founder decision of 2026-10-29"), "SG-000128 requires its recorded founder decision");
    assert.ok(
      current.includes("SG-000131, SG-000132, SG-000133, SG-000134 and SG-000097 run beside SG-000096, SG-000119, SG-000127 and SG-000128 as additional active grains by founder decision of 2026-11-17, given in the Claude Code session"),
      "SG-000131 to SG-000134 and SG-000097 require their recorded founder decision"
    );
    assert.ok(
      current.includes("SG-000135 runs beside SG-000096, SG-000097, SG-000127, SG-000128 and SG-000131 to SG-000134 as an additional active grain by founder decision of 2026-11-17, given in the Claude Code session"),
      "SG-000135 requires its recorded founder decision"
    );
    assert.ok(current.includes("SG-000119 closed canonically on implementation PR `#787`"), "SG-000119's closeout is recorded");
    assert.ok(current.includes("SG-000122 closed canonically on implementation PR `#769`"), "SG-000122's closeout is recorded");
    assert.ok(current.includes("SG-000129 closed canonically on implementation PR `#554`"), "SG-000129's closeout is recorded");
    assert.ok(current.includes("SG-000130 closed canonically on implementation PR `#766`"), "SG-000130's closeout is recorded");
    for (const closed of ["SG-000108.json", "SG-000119.json", "SG-000120.json", "SG-000122.json", "SG-000126.json", "SG-000129.json", "SG-000130.json"]) {
      const spec = JSON.parse(readFileSync(join(dir, closed), "utf8")) as { state: string };
      assert.equal(spec.state, "CLOSED", `the open set follows the closed ${closed}`);
    }
    assert.deepEqual(
      specs.filter((name) => name > "SG-000096.json"),
      [
        "SG-000097.json", "SG-000108.json", "SG-000119.json", "SG-000120.json", "SG-000122.json", "SG-000126.json", "SG-000127.json",
        "SG-000128.json", "SG-000129.json", "SG-000130.json", "SG-000131.json", "SG-000132.json", "SG-000133.json", "SG-000134.json",
        "SG-000135.json"
      ],
      "no other grain beyond SG-000096 exists"
    );
    return;
  }
  // The lawful state before SG-000135: SG-000096, SG-000097, SG-000127,
  // SG-000128 and SG-000131 to SG-000134 open, SG-000119, SG-000122,
  // SG-000129 and SG-000130 closed.
  if (active.length === 8 && specs.includes("SG-000131.json")) {
    assert.deepEqual(
      active,
      ["SG-000096.json", "SG-000097.json", "SG-000127.json", "SG-000128.json", "SG-000131.json", "SG-000132.json", "SG-000133.json", "SG-000134.json"],
      `parallel active grains: ${active.join(", ")}`
    );
    const current = readFileSync(join(repo, "docs", "canonical", "CURRENT.md"), "utf8");
    assert.ok(current.includes("SG-000127 runs with SG-000096 as the open pair by founder sequencing of 2026-10-22 (issue #446)"), "SG-000127 requires its recorded founder sequencing");
    assert.ok(current.includes("SG-000128 runs beside SG-000096 and SG-000127 as an additional active grain by founder decision of 2026-10-29"), "SG-000128 requires its recorded founder decision");
    // The activation record keeps its wording of the day, when SG-000119 was
    // still open; SG-000119's closeout follows it.
    assert.ok(
      current.includes("SG-000131, SG-000132, SG-000133, SG-000134 and SG-000097 run beside SG-000096, SG-000119, SG-000127 and SG-000128 as additional active grains by founder decision of 2026-11-17, given in the Claude Code session"),
      "SG-000131 to SG-000134 and SG-000097 require their recorded founder decision"
    );
    assert.ok(current.includes("SG-000119 closed canonically on implementation PR `#787`"), "SG-000119's closeout is recorded");
    assert.ok(current.includes("SG-000122 closed canonically on implementation PR `#769`"), "SG-000122's closeout is recorded");
    assert.ok(current.includes("SG-000129 closed canonically on implementation PR `#554`"), "SG-000129's closeout is recorded");
    assert.ok(current.includes("SG-000130 closed canonically on implementation PR `#766`"), "SG-000130's closeout is recorded");
    for (const closed of ["SG-000108.json", "SG-000119.json", "SG-000120.json", "SG-000122.json", "SG-000126.json", "SG-000129.json", "SG-000130.json"]) {
      const spec = JSON.parse(readFileSync(join(dir, closed), "utf8")) as { state: string };
      assert.equal(spec.state, "CLOSED", `the open set follows the closed ${closed}`);
    }
    assert.deepEqual(
      specs.filter((name) => name > "SG-000096.json"),
      [
        "SG-000097.json", "SG-000108.json", "SG-000119.json", "SG-000120.json", "SG-000122.json", "SG-000126.json", "SG-000127.json",
        "SG-000128.json", "SG-000129.json", "SG-000130.json", "SG-000131.json", "SG-000132.json", "SG-000133.json", "SG-000134.json"
      ],
      "no other grain beyond SG-000096 exists"
    );
    return;
  }
  // The lawful state while SG-000119 was open: SG-000096, SG-000097,
  // SG-000119, SG-000127, SG-000128 and SG-000131 to SG-000134 open,
  // SG-000122, SG-000129 and SG-000130 closed. This branch and the one above
  // must stay above the branches below.
  if (active.length === 9 && specs.includes("SG-000131.json")) {
    assert.deepEqual(
      active,
      ["SG-000096.json", "SG-000097.json", "SG-000119.json", "SG-000127.json", "SG-000128.json", "SG-000131.json", "SG-000132.json", "SG-000133.json", "SG-000134.json"],
      `parallel active grains: ${active.join(", ")}`
    );
    const current = readFileSync(join(repo, "docs", "canonical", "CURRENT.md"), "utf8");
    assert.ok(current.includes("SG-000127 runs with SG-000096 as the open pair by founder sequencing of 2026-10-22 (issue #446)"), "SG-000127 requires its recorded founder sequencing");
    assert.ok(current.includes("SG-000128 runs beside SG-000096 and SG-000127 as an additional active grain by founder decision of 2026-10-29"), "SG-000128 requires its recorded founder decision");
    assert.ok(current.includes("SG-000119 runs beside SG-000096, SG-000127 and SG-000128 as an additional active grain by founder decision of 2026-11-16"), "SG-000119 requires its recorded founder decision");
    assert.ok(
      current.includes("SG-000131, SG-000132, SG-000133, SG-000134 and SG-000097 run beside SG-000096, SG-000119, SG-000127 and SG-000128 as additional active grains by founder decision of 2026-11-17, given in the Claude Code session"),
      "SG-000131 to SG-000134 and SG-000097 require their recorded founder decision"
    );
    assert.ok(current.includes("SG-000122 closed canonically on implementation PR `#769`"), "SG-000122's closeout is recorded");
    assert.ok(current.includes("SG-000129 closed canonically on implementation PR `#554`"), "SG-000129's closeout is recorded");
    assert.ok(current.includes("SG-000130 closed canonically on implementation PR `#766`"), "SG-000130's closeout is recorded");
    for (const closed of ["SG-000108.json", "SG-000120.json", "SG-000122.json", "SG-000126.json", "SG-000129.json", "SG-000130.json"]) {
      const spec = JSON.parse(readFileSync(join(dir, closed), "utf8")) as { state: string };
      assert.equal(spec.state, "CLOSED", `the open set follows the closed ${closed}`);
    }
    assert.deepEqual(
      specs.filter((name) => name > "SG-000096.json"),
      [
        "SG-000097.json", "SG-000108.json", "SG-000119.json", "SG-000120.json", "SG-000122.json", "SG-000126.json", "SG-000127.json",
        "SG-000128.json", "SG-000129.json", "SG-000130.json", "SG-000131.json", "SG-000132.json", "SG-000133.json", "SG-000134.json"
      ],
      "no other grain beyond SG-000096 exists"
    );
    return;
  }
  // The branches below are earlier lawful states, kept as the precedent; while
  // SG-000097.json and SG-000131.json to SG-000134.json exist they cannot pass
  // (their "no other grain" pins fail). This branch must stay above them.
  // The lawful state before SG-000131 to SG-000134 and SG-000097: SG-000096,
  // SG-000119, SG-000127 and SG-000128 open, SG-000122, SG-000129 and
  // SG-000130 closed.
  if (active.length === 4 && specs.includes("SG-000119.json")) {
    assert.deepEqual(active, ["SG-000096.json", "SG-000119.json", "SG-000127.json", "SG-000128.json"], `parallel active grains: ${active.join(", ")}`);
    const current = readFileSync(join(repo, "docs", "canonical", "CURRENT.md"), "utf8");
    assert.ok(current.includes("SG-000127 runs with SG-000096 as the open pair by founder sequencing of 2026-10-22 (issue #446)"), "SG-000127 requires its recorded founder sequencing");
    assert.ok(current.includes("SG-000128 runs beside SG-000096 and SG-000127 as an additional active grain by founder decision of 2026-10-29"), "SG-000128 requires its recorded founder decision");
    assert.ok(current.includes("SG-000119 runs beside SG-000096, SG-000127 and SG-000128 as an additional active grain by founder decision of 2026-11-16"), "SG-000119 requires its recorded founder decision");
    assert.ok(current.includes("SG-000122 closed canonically on implementation PR `#769`"), "SG-000122's closeout is recorded");
    assert.ok(current.includes("SG-000129 closed canonically on implementation PR `#554`"), "SG-000129's closeout is recorded");
    assert.ok(current.includes("SG-000130 closed canonically on implementation PR `#766`"), "SG-000130's closeout is recorded");
    for (const closed of ["SG-000108.json", "SG-000120.json", "SG-000122.json", "SG-000126.json", "SG-000129.json", "SG-000130.json"]) {
      const spec = JSON.parse(readFileSync(join(dir, closed), "utf8")) as { state: string };
      assert.equal(spec.state, "CLOSED", `the open set follows the closed ${closed}`);
    }
    assert.deepEqual(
      specs.filter((name) => name > "SG-000096.json"),
      ["SG-000108.json", "SG-000119.json", "SG-000120.json", "SG-000122.json", "SG-000126.json", "SG-000127.json", "SG-000128.json", "SG-000129.json", "SG-000130.json"],
      "no other grain beyond SG-000096 exists"
    );
    return;
  }
  // The branches below are earlier lawful states, kept as the precedent; while
  // SG-000119.json exists they cannot pass (their "no other grain" pins fail).
  // This branch must stay above the four-grain branches below, which would
  // otherwise take four open grains first and fail.
  // The lawful state before SG-000119: SG-000096, SG-000127 and SG-000128
  // open, SG-000122, SG-000129 and SG-000130 closed.
  if (active.length === 3 && specs.includes("SG-000130.json")) {
    assert.deepEqual(active, ["SG-000096.json", "SG-000127.json", "SG-000128.json"], `parallel active grains: ${active.join(", ")}`);
    const current = readFileSync(join(repo, "docs", "canonical", "CURRENT.md"), "utf8");
    assert.ok(current.includes("SG-000127 runs with SG-000096 as the open pair by founder sequencing of 2026-10-22 (issue #446)"), "SG-000127 requires its recorded founder sequencing");
    assert.ok(current.includes("SG-000128 runs beside SG-000096 and SG-000127 as an additional active grain by founder decision of 2026-10-29"), "SG-000128 requires its recorded founder decision");
    assert.ok(current.includes("SG-000122 closed canonically on implementation PR `#769`"), "SG-000122's closeout is recorded");
    assert.ok(current.includes("SG-000129 closed canonically on implementation PR `#554`"), "SG-000129's closeout is recorded");
    assert.ok(current.includes("SG-000130 closed canonically on implementation PR `#766`"), "SG-000130's closeout is recorded");
    for (const closed of ["SG-000108.json", "SG-000120.json", "SG-000122.json", "SG-000126.json", "SG-000129.json", "SG-000130.json"]) {
      const spec = JSON.parse(readFileSync(join(dir, closed), "utf8")) as { state: string };
      assert.equal(spec.state, "CLOSED", `the open set follows the closed ${closed}`);
    }
    assert.deepEqual(
      specs.filter((name) => name > "SG-000096.json"),
      ["SG-000108.json", "SG-000120.json", "SG-000122.json", "SG-000126.json", "SG-000127.json", "SG-000128.json", "SG-000129.json", "SG-000130.json"],
      "no other grain beyond SG-000096 exists"
    );
    return;
  }
  // The lawful state while SG-000122 was open: SG-000096, SG-000122,
  // SG-000127 and SG-000128 open, SG-000129 and SG-000130 closed.
  if (active.length === 4 && specs.includes("SG-000130.json")) {
    assert.deepEqual(active, ["SG-000096.json", "SG-000122.json", "SG-000127.json", "SG-000128.json"], `parallel active grains: ${active.join(", ")}`);
    const current = readFileSync(join(repo, "docs", "canonical", "CURRENT.md"), "utf8");
    assert.ok(current.includes("SG-000127 runs with SG-000096 as the open pair by founder sequencing of 2026-10-22 (issue #446)"), "SG-000127 requires its recorded founder sequencing");
    assert.ok(current.includes("SG-000128 runs beside SG-000096 and SG-000127 as an additional active grain by founder decision of 2026-10-29"), "SG-000128 requires its recorded founder decision");
    assert.ok(current.includes("SG-000122 runs beside SG-000096, SG-000127 and SG-000128 as an additional active grain by founder decision of 2026-11-14"), "SG-000122 requires its recorded founder decision");
    assert.ok(current.includes("SG-000129 closed canonically on implementation PR `#554`"), "SG-000129's closeout is recorded");
    assert.ok(current.includes("SG-000130 closed canonically on implementation PR `#766`"), "SG-000130's closeout is recorded");
    for (const closed of ["SG-000108.json", "SG-000120.json", "SG-000126.json", "SG-000129.json", "SG-000130.json"]) {
      const spec = JSON.parse(readFileSync(join(dir, closed), "utf8")) as { state: string };
      assert.equal(spec.state, "CLOSED", `the open set follows the closed ${closed}`);
    }
    assert.deepEqual(
      specs.filter((name) => name > "SG-000096.json"),
      ["SG-000108.json", "SG-000120.json", "SG-000122.json", "SG-000126.json", "SG-000127.json", "SG-000128.json", "SG-000129.json", "SG-000130.json"],
      "no other grain beyond SG-000096 exists"
    );
    return;
  }
  // The lawful state while SG-000130 was open: SG-000096, SG-000122,
  // SG-000127, SG-000128 and SG-000130 open, SG-000129 closed.
  if (active.length === 5 && specs.includes("SG-000130.json")) {
    assert.deepEqual(active, ["SG-000096.json", "SG-000122.json", "SG-000127.json", "SG-000128.json", "SG-000130.json"], `parallel active grains: ${active.join(", ")}`);
    const current = readFileSync(join(repo, "docs", "canonical", "CURRENT.md"), "utf8");
    assert.ok(current.includes("SG-000127 runs with SG-000096 as the open pair by founder sequencing of 2026-10-22 (issue #446)"), "SG-000127 requires its recorded founder sequencing");
    assert.ok(current.includes("SG-000128 runs beside SG-000096 and SG-000127 as an additional active grain by founder decision of 2026-10-29"), "SG-000128 requires its recorded founder decision");
    assert.ok(current.includes("SG-000122 runs beside SG-000096, SG-000127 and SG-000128 as an additional active grain by founder decision of 2026-11-14"), "SG-000122 requires its recorded founder decision");
    assert.ok(current.includes("SG-000130 runs beside SG-000096, SG-000122, SG-000127 and SG-000128 as an additional active grain by founder go-ahead of 2026-11-15, posted as a comment on #760"), "SG-000130 requires its recorded founder go-ahead");
    assert.ok(current.includes("SG-000129 closed canonically on implementation PR `#554`"), "SG-000129's closeout is recorded");
    for (const closed of ["SG-000108.json", "SG-000120.json", "SG-000126.json", "SG-000129.json"]) {
      const spec = JSON.parse(readFileSync(join(dir, closed), "utf8")) as { state: string };
      assert.equal(spec.state, "CLOSED", `the open set follows the closed ${closed}`);
    }
    assert.deepEqual(
      specs.filter((name) => name > "SG-000096.json"),
      ["SG-000108.json", "SG-000120.json", "SG-000122.json", "SG-000126.json", "SG-000127.json", "SG-000128.json", "SG-000129.json", "SG-000130.json"],
      "no other grain beyond SG-000096 exists"
    );
    return;
  }
  // The lawful state before SG-000130: SG-000096, SG-000122, SG-000127 and
  // SG-000128 open, SG-000129 closed. While SG-000130.json exists the branch
  // above takes this open set, so this one is kept as the precedent only.
  if (active.length === 4 && specs.includes("SG-000122.json")) {
    assert.deepEqual(active, ["SG-000096.json", "SG-000122.json", "SG-000127.json", "SG-000128.json"], `parallel active grains: ${active.join(", ")}`);
    const current = readFileSync(join(repo, "docs", "canonical", "CURRENT.md"), "utf8");
    assert.ok(current.includes("SG-000127 runs with SG-000096 as the open pair by founder sequencing of 2026-10-22 (issue #446)"), "SG-000127 requires its recorded founder sequencing");
    assert.ok(current.includes("SG-000128 runs beside SG-000096 and SG-000127 as an additional active grain by founder decision of 2026-10-29"), "SG-000128 requires its recorded founder decision");
    assert.ok(current.includes("SG-000122 runs beside SG-000096, SG-000127 and SG-000128 as an additional active grain by founder decision of 2026-11-14"), "SG-000122 requires its recorded founder decision");
    assert.ok(current.includes("SG-000129 closed canonically on implementation PR `#554`"), "SG-000129's closeout is recorded");
    for (const closed of ["SG-000108.json", "SG-000120.json", "SG-000126.json", "SG-000129.json"]) {
      const spec = JSON.parse(readFileSync(join(dir, closed), "utf8")) as { state: string };
      assert.equal(spec.state, "CLOSED", `the open set follows the closed ${closed}`);
    }
    assert.deepEqual(
      specs.filter((name) => name > "SG-000096.json"),
      ["SG-000108.json", "SG-000120.json", "SG-000122.json", "SG-000126.json", "SG-000127.json", "SG-000128.json", "SG-000129.json"],
      "no other grain beyond SG-000096 exists"
    );
    return;
  }
  // The branches below are earlier lawful states, kept as the precedent; while
  // SG-000122.json or SG-000130.json exists they cannot pass (their "no other
  // grain" pins fail).
  if (active.length === 4) {
    assert.deepEqual(active, ["SG-000096.json", "SG-000127.json", "SG-000128.json", "SG-000129.json"], `parallel active grains: ${active.join(", ")}`);
    const current = readFileSync(join(repo, "docs", "canonical", "CURRENT.md"), "utf8");
    assert.ok(current.includes("SG-000127 runs with SG-000096 as the open pair by founder sequencing of 2026-10-22 (issue #446)"), "SG-000127 requires its recorded founder sequencing");
    assert.ok(current.includes("SG-000128 runs beside SG-000096 and SG-000127 as an additional active grain by founder decision of 2026-10-29"), "SG-000128 requires its recorded founder decision");
    assert.ok(current.includes("SG-000129 runs beside SG-000096, SG-000127 and SG-000128 as an additional active grain by founder decision of 2026-10-30"), "SG-000129 requires its recorded founder decision");
    for (const closed of ["SG-000108.json", "SG-000120.json", "SG-000126.json"]) {
      const spec = JSON.parse(readFileSync(join(dir, closed), "utf8")) as { state: string };
      assert.equal(spec.state, "CLOSED", `the open set follows the closed ${closed}`);
    }
    assert.deepEqual(
      specs.filter((name) => name > "SG-000096.json"),
      ["SG-000108.json", "SG-000120.json", "SG-000126.json", "SG-000127.json", "SG-000128.json", "SG-000129.json"],
      "no other grain beyond SG-000096 exists"
    );
    return;
  }
  // The lawful state before SG-000122: SG-000129 closed (2026-11-03,
  // CURRENT.md), SG-000096, SG-000127 and SG-000128 open.
  if (active.length === 3 && specs.includes("SG-000129.json")) {
    assert.deepEqual(active, ["SG-000096.json", "SG-000127.json", "SG-000128.json"], `parallel active grains: ${active.join(", ")}`);
    const current = readFileSync(join(repo, "docs", "canonical", "CURRENT.md"), "utf8");
    assert.ok(current.includes("SG-000127 runs with SG-000096 as the open pair by founder sequencing of 2026-10-22 (issue #446)"), "SG-000127 requires its recorded founder sequencing");
    assert.ok(current.includes("SG-000128 runs beside SG-000096 and SG-000127 as an additional active grain by founder decision of 2026-10-29"), "SG-000128 requires its recorded founder decision");
    assert.ok(current.includes("SG-000129 closed canonically on implementation PR `#554`"), "SG-000129's closeout is recorded");
    for (const closed of ["SG-000108.json", "SG-000120.json", "SG-000126.json", "SG-000129.json"]) {
      const spec = JSON.parse(readFileSync(join(dir, closed), "utf8")) as { state: string };
      assert.equal(spec.state, "CLOSED", `the open set follows the closed ${closed}`);
    }
    assert.deepEqual(
      specs.filter((name) => name > "SG-000096.json"),
      ["SG-000108.json", "SG-000120.json", "SG-000126.json", "SG-000127.json", "SG-000128.json", "SG-000129.json"],
      "no other grain beyond SG-000096 exists"
    );
    return;
  }
  // The branches below are earlier still; while SG-000129.json exists they
  // cannot pass (their "no other grain" pins fail). While SG-000130.json
  // exists the first branch above takes the three-grain open set.
  if (active.length === 3) {
    assert.deepEqual(active, ["SG-000096.json", "SG-000127.json", "SG-000128.json"], `parallel active grains: ${active.join(", ")}`);
    const current = readFileSync(join(repo, "docs", "canonical", "CURRENT.md"), "utf8");
    assert.ok(current.includes("SG-000127 runs with SG-000096 as the open pair by founder sequencing of 2026-10-22 (issue #446)"), "SG-000127 requires its recorded founder sequencing");
    assert.ok(current.includes("SG-000128 runs beside SG-000096 and SG-000127 as an additional active grain by founder decision of 2026-10-29"), "SG-000128 requires its recorded founder decision");
    for (const closed of ["SG-000108.json", "SG-000120.json", "SG-000126.json"]) {
      const spec = JSON.parse(readFileSync(join(dir, closed), "utf8")) as { state: string };
      assert.equal(spec.state, "CLOSED", `the open set follows the closed ${closed}`);
    }
    assert.deepEqual(
      specs.filter((name) => name > "SG-000096.json"),
      ["SG-000108.json", "SG-000120.json", "SG-000126.json", "SG-000127.json", "SG-000128.json"],
      "no other grain beyond SG-000096 exists"
    );
    return;
  }
  if (active.length === 2) {
    assert.deepEqual(active, ["SG-000096.json", "SG-000127.json"], `parallel active grains: ${active.join(", ")}`);
    const current = readFileSync(join(repo, "docs", "canonical", "CURRENT.md"), "utf8");
    assert.ok(current.includes("SG-000127 runs with SG-000096 as the open pair by founder sequencing of 2026-10-22 (issue #446)"), "SG-000127 requires its recorded founder sequencing");
    for (const closed of ["SG-000108.json", "SG-000120.json", "SG-000126.json"]) {
      const spec = JSON.parse(readFileSync(join(dir, closed), "utf8")) as { state: string };
      assert.equal(spec.state, "CLOSED", `the open pair follows the closed ${closed}`);
    }
    assert.deepEqual(
      specs.filter((name) => name > "SG-000096.json"),
      ["SG-000108.json", "SG-000120.json", "SG-000126.json", "SG-000127.json"],
      "no other grain beyond SG-000096 exists"
    );
    return;
  }
  assert.ok(active.length <= 1, `parallel active grains: ${active.join(", ")}`);
  if (active.length === 1) {
    const later = specs.filter((name) => name > (active[0] ?? ""));
    const parallelClosed = active[0] === "SG-000096.json" ? ["SG-000108.json", "SG-000120.json", "SG-000126.json"] : [];
    assert.deepEqual(
      later.filter((name) => !parallelClosed.includes(name)),
      [],
      `no grain beyond the active grain exists except the closed SG-000108, SG-000120 and SG-000126: ${later.join(", ")}`
    );
    assert.ok((active[0] ?? "") >= "SG-000067.json", "SG-000067 or its lawful successor is active");
    return;
  }
  // Zero active grains is lawful only at a recorded program exit: the
  // canonical frontier must state the exit and name no active grain.
  const current = readFileSync(join(repo, "docs", "canonical", "CURRENT.md"), "utf8");
  assert.ok(current.includes("ORCEL-P18 is exited"), "zero active grains requires a recorded program exit");
  assert.ok(current.includes("No grain is active"), "zero active grains requires an explicit no-active-grain record");
});
