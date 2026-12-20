import { StdioServerTransport } from "@modelcontextprotocol/server/stdio";
import { NodeStreamableHTTPServerTransport } from "@modelcontextprotocol/node";
import { isInitializeRequest } from "@modelcontextprotocol/server";

export interface McpRuntimeCapabilities {
  sdkLine: "v1" | "v2";
  protocolEra: "2025" | "2026";
  supportsInputRequired: boolean;
  supportsTaskExtension: boolean;
}

export type McpToolHandler = (args: unknown) => Promise<unknown> | unknown;

export function mcpRuntimeCapabilities(): McpRuntimeCapabilities {
  return {
    sdkLine: "v2",
    protocolEra: "2025",
    supportsInputRequired: false,
    supportsTaskExtension: false
  };
}

export function registerToolCompat(
  server: unknown,
  name: string,
  options: Record<string, unknown>,
  handler: McpToolHandler
): void {
  const securitySchemes = [{ type: "noauth" }];
  const fullOptions: Record<string, unknown> = {
    securitySchemes,
    ...options,
    _meta: {
      securitySchemes,
      ...(options._meta as Record<string, unknown> | undefined)
    }
  };

  const sdkServer = server as {
    registerTool?: (toolName: string, toolOptions: Record<string, unknown>, toolHandler: McpToolHandler) => void;
    tool?: (toolName: string, description: string, inputSchema: unknown, toolHandler: McpToolHandler) => void;
  };

  if (typeof sdkServer.registerTool === "function") {
    sdkServer.registerTool(name, fullOptions, handler);
    return;
  }
  if (typeof sdkServer.tool === "function") {
    sdkServer.tool(name, String(fullOptions.description ?? name), fullOptions.inputSchema ?? {}, handler);
    return;
  }
  throw new Error("Unsupported MCP SDK: McpServer has neither registerTool nor tool.");
}

export function createStdioTransportCompat(): StdioServerTransport {
  return new StdioServerTransport();
}

export function createHttpTransportCompat(
  options: Record<string, unknown>
): NodeStreamableHTTPServerTransport {
  return new NodeStreamableHTTPServerTransport(options as any);
}

export function isInitializeRequestCompat(value: unknown): boolean {
  return isInitializeRequest(value);
}

// Provider-neutral tool presentation metadata. The generic `ui` key follows
// the MCP Apps UI extension; the `openai/*` keys are the Apps-SDK aliases
// ChatGPT renders. One builder owns the mapping so client-specific keys are
// never hand-written in core tool registration, and one strip helper removes
// them when a client presentation wants the neutral form only. Aliases stay
// emitted by default to preserve the shipped ChatGPT connector; per-client
// gating is designed for via the recorded session identity but not yet
// applied by any caller.
export const TOOL_UI_META_KEY = "ui";
export const OPENAI_TOOL_META_KEYS = [
  "openai/outputTemplate",
  "openai/toolInvocation/invoking",
  "openai/toolInvocation/invoked"
] as const;
export const PROVIDER_PRESENTATION_META_KEYS = [TOOL_UI_META_KEY, ...OPENAI_TOOL_META_KEYS] as const;

export function buildToolCardMeta(
  toolCardUri: string,
  presentation: { invoking?: string; invoked?: string } = {}
): Record<string, unknown> {
  const meta: Record<string, unknown> = {
    [TOOL_UI_META_KEY]: { resourceUri: toolCardUri },
    "openai/outputTemplate": toolCardUri
  };
  if (presentation.invoking) meta["openai/toolInvocation/invoking"] = presentation.invoking;
  if (presentation.invoked) meta["openai/toolInvocation/invoked"] = presentation.invoked;
  return meta;
}

export function stripProviderPresentationMeta(meta: Record<string, unknown> | undefined): Record<string, unknown> {
  const stripped = { ...(meta ?? {}) };
  for (const key of PROVIDER_PRESENTATION_META_KEYS) delete stripped[key];
  return stripped;
}

// Widget resources carry the same dual shape: neutral `ui` keys plus the
// OpenAI Apps-SDK aliases. One builder keeps the two spellings from
// diverging (note the alias CSP keys use snake_case while the `ui` CSP uses
// camelCase — preserved exactly as the SDK documents them). The neutral
// `ui` block deliberately omits `domain`: for local stdio servers no domain
// applies (Anthropic's MCP Apps guidance), and a wrong one makes Claude
// Desktop refuse to mount the widget; ChatGPT reads the OpenAI alias.
export function buildWidgetResourceMeta(presentation: {
  description: string;
  prefersBorder: boolean;
  domain: string;
  clipboardWrite?: boolean;
}): Record<string, unknown> {
  return {
    [TOOL_UI_META_KEY]: {
      prefersBorder: presentation.prefersBorder,
      ...(presentation.clipboardWrite ? { permissions: { clipboardWrite: {} } } : {}),
      csp: { connectDomains: [], resourceDomains: [] }
    },
    "openai/widgetDescription": presentation.description,
    "openai/widgetPrefersBorder": presentation.prefersBorder,
    "openai/widgetDomain": presentation.domain,
    "openai/widgetCSP": { connect_domains: [], resource_domains: [] }
  };
}
