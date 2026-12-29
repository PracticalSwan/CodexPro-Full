import path from "node:path";
import type { CodexProConfig } from "./config.js";

// Advanced environment reference: every launch-infrastructure knob the server
// reads from the environment, with live effective values. Per-workspace and
// per-user settings live in the profile-backed GUIs and are only flagged here.
// Credential-shaped variables (CODEXPRO_HTTP_TOKEN, CODEXPRO_TUNNEL_MCP_TOKEN)
// are intentionally absent: rows and copy recipes must never carry secrets.
export type EnvReferenceKind = "number" | "enum" | "path" | "list" | "flag";

export interface EnvReferenceEntry {
  group: string;
  envVar: string;
  description: string;
  /** Built-in default as shown to the operator; "=" rows derive from another limit. */
  default: string;
  /** Accepted range or format, e.g. "4000..2000000", "host|docker", "0 or 1". */
  range: string;
  kind: EnvReferenceKind;
  /** Live effective value from the loaded config (or the live environment for env-only posture flags). */
  current: (config: CodexProConfig) => string;
  /** True for variables backed by saved preferences edited in a GUI; those rows carry no launch recipe. */
  guiCovered?: boolean;
}

export interface EnvReferenceRow {
  group: string;
  envVar: string;
  description: string;
  default: string;
  range: string;
  kind: EnvReferenceKind;
  current: string;
  /** Ready-to-paste bash launch recipe; empty for GUI-covered rows. */
  bashRecipe: string;
  /** PowerShell equivalent of bashRecipe; empty for GUI-covered rows. */
  powerShellRecipe: string;
  guiCovered?: boolean;
}

// .strict()-style read discipline: the registry renders against whatever the
// loaded config actually carries, so every read goes through a defensive
// getter and never assumes a field exists.
type ConfigRecord = Record<string, unknown>;

function recordOf(value: unknown): ConfigRecord {
  return value && typeof value === "object" ? (value as ConfigRecord) : {};
}

function numValueOf(record: unknown, field: string, fallback: number): number {
  const value = recordOf(record)[field];
  return typeof value === "number" && Number.isFinite(value) ? value : fallback;
}

function numOf(config: CodexProConfig, field: string, fallback: number): string {
  return String(numValueOf(config, field, fallback));
}

function strOf(config: CodexProConfig, field: string, fallback = ""): string {
  const value = recordOf(config)[field];
  return typeof value === "string" ? value : fallback;
}

function flagOf(config: CodexProConfig, field: string): string {
  return recordOf(config)[field] === true ? "1" : "0";
}

function listOf(config: CodexProConfig, field: string): string {
  const value = recordOf(config)[field];
  if (!Array.isArray(value)) return "";
  return value.map(item => (typeof item === "string" ? item : String(item))).join(", ");
}

function analysisNumOf(config: CodexProConfig, field: string, fallback: number): string {
  return String(numValueOf(recordOf(config).analysisLimits, field, fallback));
}

function envOf(name: string): string {
  return typeof process.env[name] === "string" ? (process.env[name] as string) : "";
}

function envFlag(name: string): string {
  return process.env[name] === "1" ? "1" : "0";
}

function rootList(config: CodexProConfig): string {
  const roots = recordOf(config).allowedRoots;
  if (!Array.isArray(roots)) return "";
  return roots.map(item => (typeof item === "string" ? item : String(item))).join(path.delimiter);
}

function bashQuote(value: string): string {
  return `'${value.replaceAll("'", "'\\''")}'`;
}

function powerShellQuote(value: string): string {
  // Backtick first (it is PowerShell's escape character), then `$` (variable
  // and subexpression expansion), then the quote itself.
  return `"${value.replaceAll('`', '``').replaceAll('$', '`$').replaceAll('"', '`"')}"`;
}

const CONFIGURED_ELSEWHERE = "Configured elsewhere";

export const ENV_REFERENCE_ENTRIES: EnvReferenceEntry[] = [
  // Server posture
  {
    group: "Server", envVar: "CODEXPRO_HOST", kind: "path",
    description: "Network interface the HTTP server binds at launch. Tokenless mode is only allowed on loopback listeners.",
    default: "127.0.0.1", range: "host or address",
    current: config => strOf(config, "host", "127.0.0.1")
  },
  {
    group: "Server", envVar: "CODEXPRO_ROOT", kind: "path",
    description: "Workspace directory the server opens when --root is absent. Must be an existing directory.",
    default: "current working directory", range: "existing absolute directory",
    current: config => strOf(config, "defaultRoot")
  },

  // Workspace numeric ceilings
  {
    group: "Limits", envVar: "CODEXPRO_MAX_READ_BYTES", kind: "number",
    description: "Maximum bytes per workspace file read.",
    default: "180000", range: "4000..2000000",
    current: config => numOf(config, "maxReadBytes", 180_000)
  },
  {
    group: "Limits", envVar: "CODEXPRO_MAX_WRITE_BYTES", kind: "number",
    description: "Maximum bytes per workspace file write.",
    default: "1000000", range: "1000..10000000",
    current: config => numOf(config, "maxWriteBytes", 1_000_000)
  },
  {
    group: "Limits", envVar: "CODEXPRO_MAX_OUTPUT_BYTES", kind: "number",
    description: "Maximum bytes of a single tool result returned to the client.",
    default: "120000", range: "4000..2000000",
    current: config => numOf(config, "maxOutputBytes", 120_000)
  },
  {
    group: "Limits", envVar: "CODEXPRO_MAX_BASH_OBSERVED_OUTPUT_BYTES", kind: "number",
    description: "Bash output retained for observation; must exceed the tool result ceiling.",
    default: "16000000", range: "64000..500000000, must exceed CODEXPRO_MAX_OUTPUT_BYTES",
    current: config => numOf(config, "maxBashObservedOutputBytes", 16_000_000)
  },
  {
    group: "Limits", envVar: "CODEXPRO_MAX_BASH_TIMEOUT_MS", kind: "number",
    description: "Hard cap a Bash command may request; operators may raise it toward 15 minutes.",
    default: "600000", range: "1000..900000",
    current: config => numOf(config, "maxBashTimeoutMs", 600_000)
  },
  {
    group: "Limits", envVar: "CODEXPRO_MAX_WORKSPACE_PROCESSES", kind: "number",
    description: "Concurrent workspace processes per workspace.",
    default: "8", range: "1..64",
    current: config => numOf(config, "maxWorkspaceProcesses", 8)
  },
  {
    group: "Limits", envVar: "CODEXPRO_MAX_PROCESS_OUTPUT_BYTES", kind: "number",
    description: "Output bytes retained per workspace process.",
    default: "2000000", range: "64000..64000000",
    current: config => numOf(config, "maxProcessOutputBytes", 2_000_000)
  },
  {
    group: "Limits", envVar: "CODEXPRO_MAX_PROCESS_READ_BYTES", kind: "number",
    description: "Maximum bytes a single process-output read returns.",
    default: "120000", range: "4000..2000000",
    current: config => numOf(config, "maxProcessReadBytes", 120_000)
  },
  {
    group: "Limits", envVar: "CODEXPRO_MAX_CHECK_OUTPUT_BYTES", kind: "number",
    description: "Output bytes retained per verification check.",
    default: "= CODEXPRO_MAX_OUTPUT_BYTES", range: "4000..2000000",
    current: config => String(numValueOf(config, "maxCheckOutputBytes", numValueOf(config, "maxOutputBytes", 120_000)))
  },
  {
    group: "Limits", envVar: "CODEXPRO_MAX_IMPORT_BYTES", kind: "number",
    description: "Maximum size of an imported attachment file.",
    default: "5000000", range: "1000..50000000",
    current: config => numOf(config, "maxImportBytes", 5_000_000)
  },
  {
    group: "Limits", envVar: "CODEXPRO_MAX_SEARCH_RESULTS", kind: "number",
    description: "Maximum matches a single workspace search returns.",
    default: "200", range: "5..2000",
    current: config => numOf(config, "maxSearchResults", 200)
  },
  {
    group: "Limits", envVar: "CODEXPRO_MAX_HTTP_SESSIONS", kind: "number",
    description: "Concurrent MCP HTTP sessions retained before the oldest idle session is evicted.",
    default: "128", range: "1..512",
    current: config => numOf(config, "maxHttpSessions", 128)
  },
  {
    group: "Limits", envVar: "CODEXPRO_HTTP_SESSION_TTL_MS", kind: "number",
    description: "Idle time before an MCP HTTP session expires.",
    default: "1800000 (30 minutes)", range: "60000..86400000",
    current: config => numOf(config, "httpSessionTtlMs", 1_800_000)
  },
  {
    group: "Limits", envVar: "CODEXPRO_MAX_OPERATION_BYTES", kind: "number",
    description: "Total bytes a single undoable operation may stage.",
    default: "20000000", range: "1000..200000000",
    current: config => numOf(config, "maxOperationBytes", 20_000_000)
  },
  {
    group: "Limits", envVar: "CODEXPRO_MAX_OPERATION_FILES", kind: "number",
    description: "Files a single undoable operation may stage.",
    default: "128", range: "1..2048",
    current: config => numOf(config, "maxOperationFiles", 128)
  },
  {
    group: "Limits", envVar: "CODEXPRO_MAX_OPERATION_DURATION_MS", kind: "number",
    description: "Per-operation safety timeout; sync tool-call deadlines were removed in 0.34.0 in favor of this.",
    default: "600000", range: "1000..900000",
    current: config => numOf(config, "maxOperationDurationMs", 600_000)
  },
  {
    group: "Limits", envVar: "CODEXPRO_MAX_OPERATION_RECEIPTS", kind: "number",
    description: "Undo receipts retained per workspace.",
    default: "256", range: "8..2048",
    current: config => numOf(config, "maxOperationReceipts", 256)
  },
  {
    group: "Limits", envVar: "CODEXPRO_MAX_ACTIVITY_RECORDS", kind: "number",
    description: "Records kept in the workspace activity ledger.",
    default: "2000", range: "16..20000",
    current: config => numOf(config, "maxActivityRecords", 2_000)
  },
  {
    group: "Limits", envVar: "CODEXPRO_MAX_ACTIVITY_BYTES", kind: "number",
    description: "Byte budget for the workspace activity ledger.",
    default: "2000000", range: "4096..50000000",
    current: config => numOf(config, "maxActivityBytes", 2_000_000)
  },
  {
    group: "Limits", envVar: "CODEXPRO_HOOK_TIMEOUT_MS", kind: "number",
    description: "Wall-clock budget per trusted hook execution.",
    default: "5000", range: "100..30000",
    current: config => numOf(config, "hookTimeoutMs", 5_000)
  },
  {
    group: "Limits", envVar: "CODEXPRO_HOOK_MAX_OUTPUT_BYTES", kind: "number",
    description: "Hook output bytes retained for diagnostics.",
    default: "64000", range: "1024..1000000",
    current: config => numOf(config, "hookMaxOutputBytes", 64_000)
  },
  {
    group: "Limits", envVar: "CODEXPRO_CODEGRAPH_MAX_STALE_MS", kind: "number",
    description: "Age after which a CodeGraph index counts as stale.",
    default: "900000 (15 minutes)", range: "1000..604800000",
    current: config => numOf(config, "codeGraphMaxStaleMs", 900_000)
  },
  {
    group: "Limits", envVar: "CODEXPRO_LSP_TIMEOUT_MS", kind: "number",
    description: "Timeout for a single LSP provider request.",
    default: "5000", range: "500..60000",
    current: config => numOf(config, "lspTimeoutMs", 5_000)
  },
  {
    group: "Limits", envVar: "CODEXPRO_MAX_ARCHIVE_COMPRESSED_BYTES", kind: "number",
    description: "Compressed size accepted for archive extraction.",
    default: "50000000", range: "64000..500000000",
    current: config => numOf(config, "maxArchiveCompressedBytes", 50_000_000)
  },
  {
    group: "Limits", envVar: "CODEXPRO_MAX_ARCHIVE_ENTRIES", kind: "number",
    description: "Entries accepted in one archive extraction.",
    default: "1024", range: "1..10000",
    current: config => numOf(config, "maxArchiveEntries", 1_024)
  },
  {
    group: "Limits", envVar: "CODEXPRO_MAX_ARCHIVE_EXPANDED_BYTES", kind: "number",
    description: "Expanded size accepted across one archive extraction.",
    default: "100000000", range: "64000..1000000000",
    current: config => numOf(config, "maxArchiveExpandedBytes", 100_000_000)
  },
  {
    group: "Limits", envVar: "CODEXPRO_MAX_ARCHIVE_COMPRESSION_RATIO", kind: "number",
    description: "Maximum per-entry expansion ratio; blocks zip bombs.",
    default: "100", range: "1..10000",
    current: config => numOf(config, "maxArchiveCompressionRatio", 100)
  },
  {
    group: "Limits", envVar: "CODEXPRO_MAX_DOCUMENT_BYTES", kind: "number",
    description: "Source size accepted by document tools (PDF, notebook, office formats).",
    default: "20000000", range: "4000..200000000",
    current: config => numOf(config, "maxDocumentBytes", 20_000_000)
  },
  {
    group: "Limits", envVar: "CODEXPRO_MAX_DOCUMENT_OUTPUT_BYTES", kind: "number",
    description: "Extracted text returned per document.",
    default: "= CODEXPRO_MAX_READ_BYTES", range: "1000..2000000",
    current: config => String(numValueOf(config, "maxDocumentOutputBytes", numValueOf(config, "maxReadBytes", 180_000)))
  },
  {
    group: "Limits", envVar: "CODEXPRO_MAX_EXPORT_BYTES", kind: "number",
    description: "Total bytes one artifact export may write.",
    default: "5000000", range: "1000..50000000",
    current: config => numOf(config, "maxExportBytes", 5_000_000)
  },
  {
    group: "Limits", envVar: "CODEXPRO_MAX_GOALS", kind: "number",
    description: "Durable goals retained per workspace.",
    default: "128", range: "1..1024",
    current: config => numOf(config, "maxGoals", 128)
  },
  {
    group: "Limits", envVar: "CODEXPRO_MAX_GOAL_TASKS", kind: "number",
    description: "Tasks accepted per durable goal.",
    default: "64", range: "1..256",
    current: config => numOf(config, "maxGoalTasks", 64)
  },
  {
    group: "Limits", envVar: "CODEXPRO_MAX_GOAL_WORKERS", kind: "number",
    description: "Concurrent workers executing one durable goal.",
    default: "4", range: "1..8",
    current: config => numOf(config, "maxGoalWorkers", 4)
  },

  // Repository analysis ceilings
  {
    group: "Analysis limits", envVar: "CODEXPRO_ANALYSIS_MAX_INVENTORY_FILES", kind: "number",
    description: "Files inventoried by built-in repository analysis.",
    default: "20000", range: "100..100000",
    current: config => analysisNumOf(config, "maxInventoryFiles", 20_000)
  },
  {
    group: "Analysis limits", envVar: "CODEXPRO_ANALYSIS_MAX_ANALYZED_FILES", kind: "number",
    description: "Files fully analyzed (symbols and relationships) per pass.",
    default: "5000", range: "10..50000",
    current: config => analysisNumOf(config, "maxAnalyzedFiles", 5_000)
  },
  {
    group: "Analysis limits", envVar: "CODEXPRO_ANALYSIS_MAX_SCANNED_BYTES", kind: "number",
    description: "Source bytes analysis may scan per pass.",
    default: "67108864 (64 MiB)", range: "1000000..536870912",
    current: config => analysisNumOf(config, "maxScannedBytes", 67_108_864)
  },
  {
    group: "Analysis limits", envVar: "CODEXPRO_ANALYSIS_MAX_SYMBOLS", kind: "number",
    description: "Symbols retained by one analysis pass.",
    default: "100000", range: "100..1000000",
    current: config => analysisNumOf(config, "maxSymbols", 100_000)
  },
  {
    group: "Analysis limits", envVar: "CODEXPRO_ANALYSIS_MAX_RELATIONSHIPS", kind: "number",
    description: "Symbol relationships retained by one analysis pass.",
    default: "250000", range: "100..2000000",
    current: config => analysisNumOf(config, "maxRelationships", 250_000)
  },

  // Execution backend
  {
    group: "Execution", envVar: "CODEXPRO_EXECUTION_BACKEND", kind: "enum",
    description: "Where Bash and workspace processes run: on the host or inside a local Docker container.",
    default: "host", range: "host|docker",
    current: config => strOf(config, "executionBackend", "host")
  },
  {
    group: "Execution", envVar: "CODEXPRO_DOCKER_EXECUTABLE", kind: "path",
    description: "Container CLI used when the execution backend is docker.",
    default: "docker", range: "command name or absolute file path",
    current: config => strOf(config, "dockerExecutable", "docker")
  },
  {
    group: "Execution", envVar: "CODEXPRO_DOCKER_IMAGE", kind: "path",
    description: "Already-local image reference for docker execution; required when the backend is docker. Empty leaves it unset.",
    default: "(unset)", range: "single local image reference",
    current: config => strOf(config, "dockerImage")
  },
  {
    group: "Execution", envVar: "CODEXPRO_DOCKER_MEMORY_MB", kind: "number",
    description: "Memory ceiling per docker execution container.",
    default: "512", range: "64..32768",
    current: config => numOf(config, "dockerMemoryMb", 512)
  },
  {
    group: "Execution", envVar: "CODEXPRO_DOCKER_CPUS", kind: "number",
    description: "CPU ceiling per docker execution container.",
    default: "1", range: "0.1..32",
    current: config => numOf(config, "dockerCpus", 1)
  },
  {
    group: "Execution", envVar: "CODEXPRO_DOCKER_PIDS_LIMIT", kind: "number",
    description: "Process count ceiling per docker execution container.",
    default: "256", range: "16..4096",
    current: config => numOf(config, "dockerPidsLimit", 256)
  },

  // State directories
  {
    group: "Directories", envVar: "CODEXPRO_HOME", kind: "path",
    description: "State home for saved preferences, profiles, hooks and runtime records. Moving it relocates all of these; set it before first launch or copy existing state deliberately.",
    default: "~/.codexpro", range: "absolute directory",
    current: config => strOf(config, "stateHome")
  },
  {
    group: "Directories", envVar: "CODEXPRO_OPERATION_DIR", kind: "path",
    description: "Where undoable operation staging and receipts live.",
    default: "~/.codexpro/operations", range: "absolute directory",
    current: config => strOf(config, "operationDir")
  },
  {
    group: "Directories", envVar: "CODEXPRO_CHECKPOINT_DIR", kind: "path",
    description: "Where workspace checkpoints are stored.",
    default: "~/.codexpro/checkpoints", range: "absolute directory",
    current: config => strOf(config, "checkpointDir")
  },
  {
    group: "Directories", envVar: "CODEXPRO_ACTIVITY_DIR", kind: "path",
    description: "Where workspace activity ledgers are stored.",
    default: "~/.codexpro/activity", range: "absolute directory",
    current: config => strOf(config, "activityDir")
  },
  {
    group: "Directories", envVar: "CODEXPRO_TRUST_DIR", kind: "path",
    description: "Where hook and project trust fingerprints are stored.",
    default: "~/.codexpro/trust", range: "absolute directory",
    current: config => strOf(config, "projectTrustDir")
  },
  {
    group: "Directories", envVar: "CODEXPRO_GOAL_DIR", kind: "path",
    description: "Where durable goal state is stored.",
    default: "~/.codexpro/goals", range: "absolute directory",
    current: config => strOf(config, "goalDir")
  },
  {
    group: "Directories", envVar: "CODEXPRO_JOB_DIR", kind: "path",
    description: "Where structured job records and outputs live.",
    default: "~/.codexpro/jobs", range: "absolute directory",
    current: config => strOf(config, "jobDir")
  },
  {
    group: "Directories", envVar: "CODEXPRO_BATCH_DIR", kind: "path",
    description: "Where resumable batch state is stored.",
    default: "~/.codexpro/batches", range: "absolute directory",
    current: config => strOf(config, "batchDir")
  },
  {
    group: "Directories", envVar: "CODEXPRO_CONTEXT_DIR", kind: "path",
    description: "Workspace-relative hidden directory for exported context bundles. Must stay inside the workspace and start with a hidden directory name.",
    default: ".ai-bridge", range: "workspace-relative hidden directory",
    current: config => strOf(config, "contextDir", ".ai-bridge")
  },

  // Safety and boundary posture
  {
    group: "Safety and boundary", envVar: "CODEXPRO_ALLOWED_ROOTS", kind: "list",
    description: "Extra workspace roots admitted at launch, path-delimiter separated. --allow-root and the saved profile extend admission; the launcher passes CODEXPRO_ALLOWED_ROOTS_JSON instead.",
    default: "the launched workspace root", range: "path-delimiter-separated absolute directories",
    current: config => rootList(config)
  },
  {
    group: "Safety and boundary", envVar: "CODEXPRO_ALLOWED_ROOTS_JSON", kind: "list",
    description: "Launcher-supplied JSON array of up to 32 absolute root directories (lossless form of CODEXPRO_ALLOWED_ROOTS).",
    default: "(unset)", range: "JSON array of up to 32 absolute directories",
    current: () => envOf("CODEXPRO_ALLOWED_ROOTS_JSON")
  },
  {
    group: "Safety and boundary", envVar: "CODEXPRO_ALLOW_HOME", kind: "flag",
    description: "Legacy direct-server flag admitting the OS home directory as a workspace root; ignored when CODEXPRO_ALLOWED_ROOTS_JSON is set.",
    default: "false", range: "0 or 1",
    current: () => envFlag("CODEXPRO_ALLOW_HOME")
  },
  {
    group: "Safety and boundary", envVar: "CODEXPRO_EXPOSE_ABSOLUTE_PATHS", kind: "flag",
    description: "Echo absolute host paths in tool output instead of workspace-relative labels.",
    default: "false", range: "0 or 1",
    current: config => flagOf(config, "exposeAbsolutePaths")
  },
  {
    group: "Safety and boundary", envVar: "CODEXPRO_BLOCKED_GLOBS", kind: "list",
    description: "Comma-separated globs appended to the built-in blocked list; the built-ins always stay blocked.",
    default: "(built-in list only)", range: "comma-separated globs",
    current: () => envOf("CODEXPRO_BLOCKED_GLOBS")
  },
  {
    group: "Safety and boundary", envVar: "CODEXPRO_REQUIRE_HTTP_TOKEN", kind: "flag",
    description: "Force credential auth even on a loopback listener without a saved credential.",
    default: "false", range: "0 or 1",
    current: config => flagOf(config, "requireHttpToken")
  },
  {
    group: "Safety and boundary", envVar: "CODEXPRO_ALLOW_NO_HTTP_TOKEN", kind: "flag",
    description: "Allow tokenless access on loopback listeners for direct servers; the launcher always issues a token and expanded profiles ignore this.",
    default: "false", range: "0 or 1",
    current: () => envFlag("CODEXPRO_ALLOW_NO_HTTP_TOKEN")
  },
  {
    group: "Safety and boundary", envVar: "CODEXPRO_TUNNEL_MODE", kind: "flag",
    description: "Launcher posture for tunnel runs; 1 marks the launch as tunnel-exposed and forces credential auth.",
    default: "false", range: "0 or 1",
    current: () => envFlag("CODEXPRO_TUNNEL_MODE")
  },
  {
    group: "Safety and boundary", envVar: "CODEXPRO_MCP_ALLOW_QUERY_TOKEN", kind: "flag",
    description: "Allow /mcp to accept the credential as a query parameter (browser setup flow). 0 requires the Authorization header.",
    default: "1", range: "0 or 1",
    current: () => { const value = envOf("CODEXPRO_MCP_ALLOW_QUERY_TOKEN"); return value === "" ? "1" : value; }
  },
  {
    group: "Safety and boundary", envVar: "CODEXPRO_MCP_ALLOWED_ORIGINS", kind: "list",
    description: "Comma-separated extra browser origins allowed to call the MCP endpoint cross-origin; loopback origins are always allowed.",
    default: "(loopback origins only)", range: "comma-separated exact HTTP(S) origins",
    current: () => envOf("CODEXPRO_MCP_ALLOWED_ORIGINS")
  },
  {
    group: "Safety and boundary", envVar: "CODEXPRO_IMPORT_ALLOWED_HOSTS", kind: "list",
    description: "Extra HTTPS hosts accepted for ChatGPT attachment downloads, appended to the built-in OpenAI host list.",
    default: "(built-in OpenAI host list)", range: "comma- or space-separated host names",
    current: () => envOf("CODEXPRO_IMPORT_ALLOWED_HOSTS")
  },
  {
    group: "Safety and boundary", envVar: "CODEXPRO_IMPORT_ALLOW_LOOPBACK", kind: "flag",
    description: "Allow attachment downloads from loopback HTTP URLs for local import testing.",
    default: "false", range: "0 or 1",
    current: () => envFlag("CODEXPRO_IMPORT_ALLOW_LOOPBACK")
  },

  // Diagnostics
  {
    group: "Diagnostics", envVar: "CODEXPRO_LOG_REQUESTS", kind: "flag",
    description: "Diagnostics only: log HTTP request arrival and response completion lines.",
    default: "off", range: "1 enables",
    current: () => envFlag("CODEXPRO_LOG_REQUESTS")
  },
  {
    group: "Diagnostics", envVar: "CODEXPRO_LOG_TOOL_CALLS", kind: "flag",
    description: "Diagnostics only: log per-tool-call lines from the MCP server.",
    default: "off", range: "1 enables",
    current: () => envFlag("CODEXPRO_LOG_TOOL_CALLS")
  },
  {
    group: "Diagnostics", envVar: "CODEXPRO_DEBUG", kind: "flag",
    description: "Diagnostics only: launcher CLI prints stack traces for command errors; the server itself does not read this variable.",
    default: "off", range: "1 enables",
    current: () => envFlag("CODEXPRO_DEBUG")
  },

  // Feature and profile-backed variables with an existing GUI
  {
    group: CONFIGURED_ELSEWHERE, envVar: "CODEXPRO_PORT", kind: "number", guiCovered: true,
    description: "HTTP port fallback for the local server; the settings form Port field saves a profile preference that overrides this.",
    default: "8787", range: "1..65535",
    current: config => numOf(config, "port", 8_787)
  },
  {
    group: CONFIGURED_ELSEWHERE, envVar: "CODEXPRO_BASH_MODE", kind: "enum", guiCovered: true,
    description: "Bash tool level fallback; the settings form Bash select saves an overriding preference.",
    default: "safe", range: "off|safe|full",
    current: config => strOf(config, "bashMode", "safe")
  },
  {
    group: CONFIGURED_ELSEWHERE, envVar: "CODEXPRO_WRITE_MODE", kind: "enum", guiCovered: true,
    description: "Write mode fallback; the settings form Write mode select saves an overriding preference.",
    default: "workspace", range: "off|handoff|workspace",
    current: config => strOf(config, "writeMode", "workspace")
  },
  {
    group: CONFIGURED_ELSEWHERE, envVar: "CODEXPRO_TOOL_MODE", kind: "enum", guiCovered: true,
    description: "Tool surface fallback; the settings form Tool mode select saves an overriding preference.",
    default: "standard", range: "minimal|standard|full",
    current: config => strOf(config, "toolMode", "standard")
  },
  {
    group: CONFIGURED_ELSEWHERE, envVar: "CODEXPRO_TOOL_CARDS", kind: "flag", guiCovered: true,
    description: "Rich tool cards fallback; the settings form Tool cards checkbox saves an overriding preference.",
    default: "1", range: "0 or 1",
    current: config => flagOf(config, "toolCards")
  },
  {
    group: CONFIGURED_ELSEWHERE, envVar: "CODEXPRO_BASH_TRANSCRIPT", kind: "enum", guiCovered: true,
    description: "Bash transcript fidelity fallback; the settings form Bash transcript select saves an overriding preference.",
    default: "auto", range: "auto|compact|full",
    current: config => strOf(config, "bashTranscript", "auto")
  },
  {
    group: CONFIGURED_ELSEWHERE, envVar: "CODEXPRO_CODEX_SESSIONS", kind: "enum", guiCovered: true,
    description: "Local Codex session read mode fallback; the settings form Codex sessions select saves an overriding preference.",
    default: "off", range: "off|metadata|read",
    current: config => strOf(config, "codexSessions", "off")
  },
  {
    group: CONFIGURED_ELSEWHERE, envVar: "CODEXPRO_CODEX_DIR", kind: "path", guiCovered: true,
    description: "Codex home directory fallback; the settings form Codex directory field saves an overriding preference.",
    default: "~/.codex", range: "absolute directory",
    current: config => strOf(config, "codexDir")
  },
  {
    group: CONFIGURED_ELSEWHERE, envVar: "CODEXPRO_BASH_SESSION_ID", kind: "path", guiCovered: true,
    description: "Pinned bash session id fallback; the settings form Bash session field saves an overriding preference.",
    default: "(unset)", range: "1-64 characters: letters, numbers, dot, underscore, dash",
    current: config => strOf(config, "bashSessionId")
  },
  {
    group: CONFIGURED_ELSEWHERE, envVar: "CODEXPRO_REQUIRE_BASH_SESSION", kind: "flag", guiCovered: true,
    description: "Require a matching bash session id; the settings form checkbox saves an overriding preference.",
    default: "false", range: "0 or 1",
    current: config => flagOf(config, "requireBashSession")
  },
  {
    group: CONFIGURED_ELSEWHERE, envVar: "CODEXPRO_WIDGET_DOMAIN", kind: "path", guiCovered: true,
    description: "Widget origin fallback; the settings form Widget origin field saves an overriding preference.",
    default: "https://practicalswan.github.io", range: "HTTPS origin only",
    current: config => strOf(config, "widgetDomain", "https://practicalswan.github.io")
  },
  {
    group: CONFIGURED_ELSEWHERE, envVar: "CODEXPRO_INHERIT_ENV", kind: "flag", guiCovered: true,
    description: "Let Bash subprocesses inherit the full parent environment; the settings form checkbox saves an overriding preference.",
    default: "0", range: "1 enables",
    current: config => flagOf(config, "inheritEnv")
  },
  {
    group: CONFIGURED_ELSEWHERE, envVar: "CODEXPRO_ALLOW_GIT_PUSH", kind: "flag", guiCovered: true,
    description: "Enable the guarded Git push tool; the settings form checkbox saves an overriding preference.",
    default: "false", range: "0 or 1",
    current: config => flagOf(config, "allowGitPush")
  },
  {
    group: CONFIGURED_ELSEWHERE, envVar: "CODEXPRO_CONNECTION_TEST", kind: "flag", guiCovered: true,
    description: "Connection-test mode: a restricted launch used by connectivity checks; the settings form checkbox saves an overriding preference.",
    default: "false", range: "0 or 1",
    current: config => flagOf(config, "connectionTest")
  },
  {
    group: CONFIGURED_ELSEWHERE, envVar: "CODEXPRO_CODEGRAPH", kind: "flag", guiCovered: true,
    description: "CodeGraph provider fallback; the settings form CodeGraph checkbox saves an overriding preference.",
    default: "false", range: "0 or 1",
    current: config => flagOf(config, "codeGraphEnabled")
  },
  {
    group: CONFIGURED_ELSEWHERE, envVar: "CODEXPRO_CODEGRAPH_EXECUTABLE", kind: "path", guiCovered: true,
    description: "CodeGraph executable fallback; the settings form CodeGraph executable field saves an overriding preference.",
    default: "(unset)", range: "one-line command",
    current: config => strOf(config, "codeGraphExecutable")
  },
  {
    group: CONFIGURED_ELSEWHERE, envVar: "CODEXPRO_CODEGRAPH_ARGS", kind: "list", guiCovered: true,
    description: "CodeGraph arguments fallback (JSON array); the settings form CodeGraph args field saves an overriding preference.",
    default: "[]", range: "JSON array of up to 32 one-line strings",
    current: config => listOf(config, "codeGraphArgs")
  },
  {
    group: CONFIGURED_ELSEWHERE, envVar: "CODEXPRO_LSP", kind: "flag", guiCovered: true,
    description: "LSP provider fallback; the settings form LSP provider checkbox saves an overriding preference.",
    default: "false", range: "0 or 1",
    current: config => flagOf(config, "lspEnabled")
  },
  {
    group: CONFIGURED_ELSEWHERE, envVar: "CODEXPRO_LSP_EXECUTABLE", kind: "path", guiCovered: true,
    description: "LSP executable fallback; the settings form LSP executable field saves an overriding preference.",
    default: "(unset)", range: "one-line command",
    current: config => strOf(config, "lspExecutable")
  },
  {
    group: CONFIGURED_ELSEWHERE, envVar: "CODEXPRO_LSP_ARGS", kind: "list", guiCovered: true,
    description: "LSP arguments fallback (JSON array); the settings form LSP args field saves an overriding preference.",
    default: "[]", range: "JSON array of up to 32 one-line strings",
    current: config => listOf(config, "lspArgs")
  },
  {
    group: CONFIGURED_ELSEWHERE, envVar: "CODEXPRO_ANALYSIS", kind: "flag", guiCovered: true,
    description: "Built-in repository analysis fallback; the settings form analysis checkbox saves an overriding preference.",
    default: "1", range: "0 or 1",
    current: config => flagOf(config, "analysisEnabled")
  },
  {
    group: CONFIGURED_ELSEWHERE, envVar: "CODEXPRO_ARTIFACT_EXPORT", kind: "flag", guiCovered: true,
    description: "Artifact export fallback; the settings form artifact export checkbox saves an overriding preference.",
    default: "false", range: "0 or 1",
    current: config => flagOf(config, "artifactExportEnabled")
  },
  {
    group: CONFIGURED_ELSEWHERE, envVar: "CODEXPRO_GOALS", kind: "flag", guiCovered: true,
    description: "Durable Goals fallback; the settings form Durable Goals checkbox saves an overriding preference.",
    default: "false", range: "0 or 1",
    current: config => flagOf(config, "goalsEnabled")
  },
  {
    group: CONFIGURED_ELSEWHERE, envVar: "CODEXPRO_LOCAL_SERVICE_PROBE", kind: "flag", guiCovered: true,
    description: "Local service probe fallback; the local settings editor global preferences checkbox saves an overriding preference.",
    default: "false", range: "0 or 1",
    current: config => flagOf(config, "localServiceProbeEnabled")
  },
  {
    group: CONFIGURED_ELSEWHERE, envVar: "CODEXPRO_SCRIPT_EXECUTION_APPROVAL", kind: "flag", guiCovered: true,
    description: "Script-file execution gate fallback; the local settings editor global preferences checkbox saves an overriding preference.",
    default: "false", range: "0 or 1",
    current: config => flagOf(config, "scriptExecutionApprovalEnabled")
  },
  {
    group: CONFIGURED_ELSEWHERE, envVar: "CODEXPRO_BASH_RUNTIME", kind: "enum", guiCovered: true,
    description: "Shell runtime fallback; the local settings editor Bash runtime select saves an overriding preference.",
    default: "auto", range: "auto|native-bash|wsl|powershell|cmd",
    current: config => strOf(config, "bashRuntime", "auto")
  },
  {
    group: CONFIGURED_ELSEWHERE, envVar: "CODEXPRO_BASH_EXECUTABLE", kind: "path", guiCovered: true,
    description: "Bash executable override fallback; the local settings editor Bash executable field saves an overriding preference.",
    default: "(unset)", range: "absolute file path",
    current: config => strOf(config, "bashExecutable")
  },
  {
    group: CONFIGURED_ELSEWHERE, envVar: "CODEXPRO_GIT_EXECUTABLE", kind: "path", guiCovered: true,
    description: "Git executable override fallback; the local settings editor Git executable field saves an overriding preference.",
    default: "(unset)", range: "absolute file path",
    current: config => strOf(config, "gitExecutable")
  }
];

function bashRecipeFor(envVar: string, current: string): string {
  return `export ${envVar}=${bashQuote(current)}`;
}

function powerShellRecipeFor(envVar: string, current: string): string {
  return `$env:${envVar}=${powerShellQuote(current)}`;
}

/** Render-ready rows for the setup workbench panel and the admin endpoint, in registry order. */
export function envReferenceRows(config: CodexProConfig): EnvReferenceRow[] {
  return ENV_REFERENCE_ENTRIES.map((entry) => {
    let current: string;
    try {
      current = entry.current(config);
    } catch {
      current = "";
    }
    const row: EnvReferenceRow = {
      group: entry.group,
      envVar: entry.envVar,
      description: entry.description,
      default: entry.default,
      range: entry.range,
      kind: entry.kind,
      current,
      bashRecipe: entry.guiCovered ? "" : bashRecipeFor(entry.envVar, current),
      powerShellRecipe: entry.guiCovered ? "" : powerShellRecipeFor(entry.envVar, current)
    };
    if (entry.guiCovered) row.guiCovered = true;
    return row;
  });
}
