import type { CodexProConfig } from "./config.js";
import type { TelemetrySnapshot } from "./telemetry.js";
import { containsPrivateMetadataText } from "./redact.js";
import { buildIdentity } from "./buildIdentity.js";
import { explainCapabilities, type CapabilityExplanation, type CapabilityExplanationInput } from "./capabilityExplain.js";

export interface SessionOccupancy {
  busy_sessions: number;
  idle_sessions: number;
  oldest_idle_session_ms: number | null;
  http_session_ttl_ms: number;
  pending_initializations: number;
  session_capacity_blocked: boolean;
  session_initializations: number;
  session_retirements: { expired: number; evicted: number; history_exhausted: number };
}

export interface ConnectionDiagnostics extends Partial<SessionOccupancy> {
  state: "no_requests" | "arrived_not_dispatched" | "dispatch_failed" | "response_failed" | "healthy" | "degraded";
  request_arrivals: number;
  dispatches: number;
  completions: number;
  responses: number;
  dispatch_failures: number;
  response_failures: number;
  auth_failures: number;
  http_failure_reasons: Record<string, number>;
  sessionless_arrivals: number;
  sessionless_kinds: Record<string, number>;
  missing_session_details: number;
  missing_session_kinds: Record<string, number>;
  last_http_failure_reason?: string;
  active_sessions: number;
  session_capacity?: number;
  session_capacity_reached: boolean;
  recent_http_responses: number;
  recent_http_failures: number;
  recent_session_or_transport_failures: number;
  recent_expected_session_churn: number;
  response_evidence: "local_http_only_not_client_delivery";
  last_request_id?: string;
  last_event_at?: string;
}

const HTTP_FAILURE_REASONS = ["auth_failure", "auth_rate_limited", "origin_denied", "host_denied", "admin_local_only", "missing_session", "missing_session_reinitialize", "invalid_session", "unknown_session", "session_expired", "session_evicted", "session_history_exhausted", "capacity_rejected", "malformed_request", "payload_too_large", "transport_interrupted", "protocol_rejected", "internal_error"] as const;

// Sanitized stale-session detail counters recorded by the HTTP admission path
// (event:missing_session_detail:<METHOD>:<retirement-reason|never_seen|no_session>).
const MISSING_SESSION_DETAIL_PREFIX = "event:missing_session_detail:";
// Sessions this runtime itself retired (TTL expiry, capacity eviction,
// request-ID history exhaustion) are authoritative known-removed evidence:
// replaying such an id is expected client-lifecycle churn after restarts and
// reconnects, not service degradation. Never-seen ids stay suspect.
const KNOWN_REMOVED_SESSION_REASONS = new Set(["session_expired", "session_evicted", "session_history_exhausted"]);

const RUNTIME_TRANSPORT_STATES = new Set(["ready", "unavailable", "unknown"]);

function safeDiagnosticEnum(value: unknown, allowed: Set<string>, fallback: string): string {
  const text = String(value ?? "");
  return allowed.has(text) ? text : fallback;
}

function safeRuntimeGenerationId(value: unknown): string | null {
  const text = String(value ?? "").trim();
  if (!text || text.length > 160 || containsPrivateMetadataText(text)) return null;
  return /^[A-Za-z0-9._:-]+$/.test(text) ? text : null;
}
function count(snapshot: TelemetrySnapshot, key: string): number {
  return snapshot.counters[key] ?? 0;
}

export function connectionDiagnostics(snapshot: TelemetrySnapshot, activeSessions = 0, sessionCapacity?: number, occupancy?: SessionOccupancy): ConnectionDiagnostics {
  const arrivals = count(snapshot, "stage:request_arrival");
  const dispatches = count(snapshot, "stage:dispatch");
  const completions = count(snapshot, "stage:completion");
  const responses = count(snapshot, "stage:response");
  const dispatchFailures = count(snapshot, "stage:dispatch:error") + count(snapshot, "stage:dispatch:timeout");
  const responseFailures = count(snapshot, "stage:response:error") + count(snapshot, "stage:response:timeout");
  const authFailures = count(snapshot, "event:auth_failure");
  const http_failure_reasons = Object.fromEntries(HTTP_FAILURE_REASONS.map(reason => [reason, count(snapshot, "event:http_" + reason)]));
  // Sessionless arrivals (protocol-correct 400 answers to probes that carry no
  // session) are informational, not failures; they are reported separately.
  const sessionlessKinds = Object.fromEntries(["sessionless_get", "sessionless_notification", "sessionless_discovery_probe"].map(kind => [kind, count(snapshot, "event:sessionless_arrival:" + kind)]));
  const sessionlessArrivals = Object.values(sessionlessKinds).reduce((total, value) => total + value, 0);
  // Stale-session arrivals (a well-formed Mcp-Session-Id this runtime does not
  // hold) are split additively by sanitized dimensions; the underlying
  // http_failure_reasons classification is unchanged.
  const missing_session_kinds = Object.fromEntries(
    Object.entries(snapshot.counters)
      .filter(([key]) => key.startsWith(MISSING_SESSION_DETAIL_PREFIX))
      .map(([key, value]) => [key.slice(MISSING_SESSION_DETAIL_PREFIX.length), value])
  );
  const missing_session_details = Object.values(missing_session_kinds).reduce((total, value) => total + value, 0);
  const lastHttpFailure = [...snapshot.events].reverse().find(event => event.stage === "response" && event.status === "error" && HTTP_FAILURE_REASONS.some(reason => event.reason === reason));
  const latestArrival = [...snapshot.events].reverse().find((event) => event.stage === "request_arrival");
  const latestResponse = [...snapshot.events].reverse().find((event) => event.stage === "response");
  const latestDispatch = [...snapshot.events].reverse().find((event) => event.stage === "dispatch");
  const latestCompletion = [...snapshot.events].reverse().find((event) => event.stage === "completion");
  const failed = (status: string | undefined) => status === "error" || status === "timeout";
  // This is a bounded sample of retained local HTTP responses, not a delivery rate.
  const recentHttp = snapshot.events.filter(event => event.stage === "response" && event.backend === "http").slice(-32);
  const recentFailures = recentHttp.filter(event => failed(event.status));
  const sessionOrTransport = recentFailures.filter(event => ["missing_session", "missing_session_reinitialize", "unknown_session", "session_expired", "session_evicted", "session_history_exhausted", "capacity_rejected", "transport_interrupted", "internal_error"].includes(event.reason ?? ""));
  // Known-removed churn stays fully counted in http_failure_reasons,
  // recent_session_or_transport_failures and missing_session_kinds; only the
  // verdict weights it as expected client-lifecycle churn. Never-seen ids
  // (unknown_session), client-must-reinitialize POSTs
  // (missing_session_reinitialize; the client sent a response-expecting
  // request with no session at all, so nothing authoritative explains it),
  // capacity rejections, interruptions and internal errors remain degradation
  // signals. Genuine capacity pressure still degrades through
  // capacity_rejected, which stays in the degradation set.
  // A DELETE that arrives with no session id at all is the OpenAI tunnel
  // client's per-connection cleanup for a session it does not hold (23 of the
  // 24 live failures on the operator's healthy ChatGPT session); nothing
  // exists to remove, the 400 envelope is protocol-correct, and the traffic
  // is expected client lifecycle rather than service degradation. It keeps
  // counting in every failure counter and detail split; only the verdict
  // weights it as churn. A response-expecting POST or GET with no session id
  // stays suspect and keeps degrading.
  const isDegradationFailure = (event: { reason?: string; sessionState?: string }) => !KNOWN_REMOVED_SESSION_REASONS.has(event.reason ?? "") && event.sessionState !== "DELETE:no_session";
  const degradationFailures = sessionOrTransport.filter(isDegradationFailure);
  const recentExpectedSessionChurn = sessionOrTransport.length - degradationFailures.length;
  const capacityReached = sessionCapacity !== undefined && activeSessions >= sessionCapacity;
  const recentDegradation = degradationFailures.length >= 3 || ((occupancy?.session_capacity_blocked ?? capacityReached) && degradationFailures.length > 0);
  let state: ConnectionDiagnostics["state"];
  if (!arrivals) state = "no_requests";
  else if (!dispatches) state = "arrived_not_dispatched";
  else if (latestResponse && failed(latestResponse.status) && isDegradationFailure(latestResponse)) state = "response_failed";
  else if (latestDispatch && failed(latestDispatch.status) && (!latestCompletion || latestCompletion.sequence < latestDispatch.sequence)) state = "dispatch_failed";
  // The newest failure being pure expected session churn (a stale replay of a
  // session this runtime itself retired, or the tunnel client's sessionless
  // DELETE cleanup) weighs the same as the churn it is: recorded events can
  // trail the client on slow hosts, so a late-recorded churn probe must not
  // pin response_failed over otherwise healthy tail traffic.
  else if (latestResponse && failed(latestResponse.status)) state = recentDegradation ? "degraded" : "healthy";
  else if (latestResponse?.status === "ok") state = recentDegradation ? "degraded" : "healthy";
  else if (dispatchFailures || responseFailures) state = "degraded";
  else state = "healthy";
  return {
    state,
    request_arrivals: arrivals,
    dispatches,
    completions,
    responses,
    dispatch_failures: dispatchFailures,
    response_failures: responseFailures,
    auth_failures: authFailures,
    http_failure_reasons,
    sessionless_arrivals: sessionlessArrivals,
    sessionless_kinds: sessionlessKinds,
    missing_session_details,
    missing_session_kinds,
    ...(lastHttpFailure?.reason ? { last_http_failure_reason: lastHttpFailure.reason } : {}),
    active_sessions: Math.max(0, Math.floor(activeSessions)),
    ...(sessionCapacity !== undefined ? { session_capacity: sessionCapacity } : {}),
    session_capacity_reached: capacityReached,
    ...occupancy,
    recent_http_responses: recentHttp.length,
    recent_http_failures: recentFailures.length,
    recent_session_or_transport_failures: sessionOrTransport.length,
    recent_expected_session_churn: recentExpectedSessionChurn,
    response_evidence: "local_http_only_not_client_delivery",
    ...(latestArrival?.entityId ? { last_request_id: latestArrival.entityId } : {}),
    ...(snapshot.events.at(-1)?.timestamp ? { last_event_at: snapshot.events.at(-1)!.timestamp } : {})
  };
}
export interface ToolSurfaceDiagnostics {
  configured: {
    access_profile: string;
    tool_mode: string;
    bash_mode: string;
    write_mode: string;
    codex_sessions: string;
    connection_test: boolean;
    analysis_enabled: boolean;
    local_service_probe_enabled: boolean;
  };
  registration_observed: boolean;
  expected_tools: string[];
  registered_tools: string[];
  missing_tools: string[];
  unexpected_tools: string[];
  matches_expected: boolean;
  capabilities: Record<string, "available" | "unavailable">;
  capability_explanations: CapabilityExplanation[];
  resilience: { async_routes: number; job_started: number; job_completed: number; job_interrupted: number; batch_continued: number };
  timeout_risks: Array<{ tool: string; recommended_primitive: string; reason: string }>;
}

export function toolSurfaceDiagnostics(
  config: CodexProConfig,
  registeredTools: string[],
  expectedTools: string[] = registeredTools,
  telemetry?: TelemetrySnapshot,
  providerStatuses?: CapabilityExplanationInput["providerStatuses"],
  registrationObserved = true
): ToolSurfaceDiagnostics {
  const expected = [...new Set(expectedTools)].sort();
  const registered = [...new Set(registeredTools)].sort();
  const registeredSet = new Set(registered);
  const expectedSet = new Set(expected);
  const missing = registrationObserved ? expected.filter((name) => !registeredSet.has(name)) : [];
  const unexpected = registered.filter((name) => !expectedSet.has(name));
  const has = (name: string) => registeredSet.has(name);
  const eventCount = (name: string) => telemetry?.counters[`event:${name}`] ?? 0;
  const timeoutRisks: Array<{ tool: string; recommended_primitive: string; reason: string }> = [];
  if (has("verify_changes") && has("start_verification")) timeoutRisks.push({ tool: "verify_changes", recommended_primitive: "start_verification", reason: "composite verification has a durable async alternative" });
  if (has("run_checks") && has("start_checks")) timeoutRisks.push({ tool: "run_checks", recommended_primitive: "start_checks", reason: "multi-check verification has a durable async alternative" });
  return {
    configured: {
      access_profile: config.accessProfile ?? (config.bashMode === "full" ? "legacy-full" : "safe"),
      tool_mode: config.toolMode,
      bash_mode: config.bashMode,
      write_mode: config.writeMode,
      codex_sessions: config.codexSessions,
      connection_test: config.connectionTest,
      analysis_enabled: config.analysisEnabled,
      local_service_probe_enabled: config.localServiceProbeEnabled
    },
    registration_observed: registrationObserved,
    expected_tools: expected,
    registered_tools: registered,
    missing_tools: missing,
    unexpected_tools: unexpected,
    matches_expected: registrationObserved && missing.length === 0 && unexpected.length === 0,
    capabilities: { managed_processes: has("start_workspace_process") ? "available" : "unavailable", structured_jobs: has("job_status") && (has("start_checks") || has("start_verification")) ? "available" : "unavailable", resumable_batches: has("gather_context") && has("inspect_workspace") ? "available" : "unavailable", durable_goals: config.executionBackend === "host" && has("propose_goal") && has("start_goal") ? "available" : "unavailable" },
    capability_explanations: explainCapabilities({ config, registeredTools: registered, providerStatuses, ...(registrationObserved ? {} : { expectedToolsBeforeRegistration: expected }), takesEffect: "current" }),
    resilience: { async_routes: eventCount("async_routed"), job_started: eventCount("job_started"), job_completed: eventCount("job_completed"), job_interrupted: eventCount("job_interrupted"), batch_continued: eventCount("batch_continued") },
    timeout_risks: timeoutRisks
  };
}

export function diagnosticsSnapshot(
  config: CodexProConfig,
  telemetry: TelemetrySnapshot,
  registeredTools: string[],
  expectedTools: string[],
  activeSessions = 0,
  operator: {
    activeStructuredJobs?: number;
    sessionOccupancy?: SessionOccupancy;
    runtimeGenerationId?: string; runtimeTransportState?: string;
    providerStatuses?: CapabilityExplanationInput["providerStatuses"];
    registrationObserved?: boolean;
  } = {}
): Record<string, unknown> {
  return {
    build: buildIdentity(),
    connection: connectionDiagnostics(telemetry, activeSessions, config.maxHttpSessions, operator.sessionOccupancy),
    operator: {
      active_structured_jobs: Math.max(0, Math.floor(operator.activeStructuredJobs ?? 0)),
      current_runtime: {
        generation_id: safeRuntimeGenerationId(operator.runtimeGenerationId),
        transport: safeDiagnosticEnum(operator.runtimeTransportState, RUNTIME_TRANSPORT_STATES, "unknown")
      }
    },
    tool_surface: toolSurfaceDiagnostics(config, registeredTools, expectedTools, telemetry, operator.providerStatuses, operator.registrationObserved),
    telemetry: {
      counters: telemetry.counters,
      total_events: telemetry.totalEvents,
      recent_events: telemetry.events
    }
  };
}
