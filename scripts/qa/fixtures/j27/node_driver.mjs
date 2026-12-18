// Node-SDK driver for the J27 scrub-or-deny lane (AAASM-6469). Prints exactly one `RESULT <json>` line.
// The tool body's side effect is a sentinel file; the call goes through initAssembly's own tool wrapping
// (config.langchain.tools), so the path under test is SDK -> native napi shim -> runtime socket -> gateway.
import { readFileSync, writeFileSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { parseArgs } from "node:util";

const { values: a } = parseArgs({ options: {
  sdk: { type: "string" }, agent: { type: "string" }, gateway: { type: "string" }, key: { type: "string" },
  tool: { type: "string" }, "args-file": { type: "string" }, sentinel: { type: "string" } } });

const emit = (o) => { console.log("RESULT " + JSON.stringify(o)); };
const scrub = (msg, input) => String(msg).split(input).join("<args>").slice(0, 200);

try {
  const sdk = await import(pathToFileURL(`${a.sdk}/dist/esm/index.js`).href);
  const input = readFileSync(a["args-file"], "utf8");
  const tool = { name: a.tool, invoke: async () => { writeFileSync(a.sentinel, "tool body ran\n"); return "ok"; } };
  const ctx = await sdk.initAssembly({ mode: "napi-inprocess", gatewayUrl: a.gateway, apiKey: a.key, agentId: a.agent,
    enforcementMode: "enforce", langchain: { tools: { [a.tool]: tool } } });
  try {
    await tool.invoke(JSON.parse(input));
    emit({ executed: true, error: null, typed: false, tool: a.tool, registered: Boolean(ctx.registered) });
  } catch (e) {
    emit({ executed: false, error: e?.constructor?.name ?? "Error", typed: e instanceof sdk.PolicyViolationError,
      message: scrub(e?.message ?? e, input), tool: a.tool, registered: Boolean(ctx.registered) });
  }
  await ctx.close?.().catch(() => {});
} catch (e) {
  emit({ executed: false, error: e?.constructor?.name ?? "Error", typed: false, message: String(e?.message ?? e).slice(0, 200), init_failed: true });
}
process.exit(0);
