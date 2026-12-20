import { McpServer } from "@modelcontextprotocol/server";
import { StdioServerTransport } from "@modelcontextprotocol/server/stdio";
const mcp = new McpServer({ name: "probe", version: "0" });
mcp.registerTool("probe_tool", { inputSchema: {} }, async (args, extra) => {
  const sdkSignal = extra?.mcpReq?.signal;
  console.error("mcpReq.signal present:", Boolean(sdkSignal), "aborted:", Boolean(sdkSignal?.aborted));
  if (sdkSignal) sdkSignal.addEventListener("abort", () => console.error("MCPREQ SIGNAL ABORTED:", String(sdkSignal.reason)));
  await new Promise(r => setTimeout(r, 6000));
  return { content: [{ type: "text", text: "done" }] };
});
await mcp.connect(new StdioServerTransport());
