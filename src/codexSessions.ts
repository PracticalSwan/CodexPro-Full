import { type Dirent } from "node:fs";
import fsp from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import type { CodexProConfig } from "./config.js";
import { CodexProError } from "./guard.js";

const CODEX_IDE_CONTEXT_PREFIX = "# Context from my IDE setup:";
const CODEX_REQUEST_MARKER = "my request for codex";
const UUID_RE = /[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}/;
const META_HEAD_BYTES = 64 * 1024;
const META_TAIL_BYTES = 64 * 1024;

export interface CodexSessionMeta {
  provider_id: "codex";
  session_id: string;
  title?: string;
  summary?: string;
  project_dir?: string;
  created_at?: number;
  last_active_at?: number;
  source_path: string;
  resume_command: string;
}

export interface CodexSessionMessage {
  role: string;
  content: string;
  ts?: number;
}

export interface CodexSessionListOmissions {
  capped: number;
  unparsable: number;
  subagent: number;
}

export interface CodexSessionListResult {
  codex_dir: string;
  roots: string[];
  sessions: CodexSessionMeta[];
  total_found: number;
  omitted: CodexSessionListOmissions;
  complete: boolean;
}

export interface CodexSessionReadResult {
  session: CodexSessionMeta;
  messages: CodexSessionMessage[];
  truncated: boolean;
  malformed_records: number;
  direction: "head" | "tail";
  cursor: number;
  resume_cursor: number;
  next_cursor?: number;
  has_more: boolean;
  source_size_bytes: number;
  text: string;
  observation?: { page_message_count: number; user_steering_count: number; assistant_message_count: number; tool_message_count: number; resume_cursor: number; evidence_status: "transcript_only" };
  requested_anchor?: number;
  before_messages?: number;
  after_messages?: number;
  duplicate_candidates?: string[];
}

interface JsonlLine {
  line: string;
  start: number;
  end: number;
}

interface SessionMessageRecord {
  message: CodexSessionMessage;
  start: number;
  end: number;
}

const SESSION_READ_BLOCK_BYTES = 64 * 1024;
const DEFAULT_TOOL_OUTPUT_BYTES = 20_000;

function codexDir(config: CodexProConfig): string {
  return path.resolve(config.codexDir || path.join(os.homedir(), ".codex"));
}

function sessionRoots(config: CodexProConfig): string[] {
  const root = codexDir(config);
  return [path.join(root, "sessions"), path.join(root, "archived_sessions")];
}

function ensureEnabled(config: CodexProConfig, read = false): void {
  if (config.codexSessions === "off") {
    throw new CodexProError("Codex session tools are disabled. Start with --codex-sessions metadata or --codex-sessions read to opt in.");
  }
  if (read && config.codexSessions !== "read") {
    throw new CodexProError("Reading Codex session transcripts is disabled. Start with --codex-sessions read to opt in.");
  }
}

function isSubpath(child: string, parent: string): boolean {
  const relative = path.relative(parent, child);
  return relative === "" || (!relative.startsWith("..") && !path.isAbsolute(relative));
}

async function collectJsonlFiles(root: string, files: string[], maxDepth: number, maxFiles: number, depth: number, omissions: { fileCap: number; depthCap: number }): Promise<void> {
  if (depth > maxDepth) { omissions.depthCap += 1; return; }
  let entries: Dirent[];
  try {
    entries = await fsp.readdir(root, { withFileTypes: true });
  } catch {
    return;
  }

  for (const entry of entries) {
    if (files.length >= maxFiles) { omissions.fileCap += 1; continue; }
    const fullPath = path.join(root, entry.name);
    if (entry.isDirectory()) {
      await collectJsonlFiles(fullPath, files, maxDepth, maxFiles, depth + 1, omissions);
    } else if (entry.isFile() && entry.name.endsWith(".jsonl")) {
      files.push(fullPath);
    }
  }
}

async function readFileSlice(filePath: string, start: number, length: number): Promise<string> {
  if (length <= 0) return "";
  const handle = await fsp.open(filePath, "r");
  try {
    const buffer = Buffer.alloc(length);
    const { bytesRead } = await handle.read(buffer, 0, length, start);
    return buffer.subarray(0, bytesRead).toString("utf8");
  } finally {
    await handle.close();
  }
}

function splitJsonlLines(text: string): string[] {
  return text.split(/\r?\n/).filter((line) => line.length > 0);
}

async function readHeadTailLines(filePath: string, headLimit: number, tailLimit: number): Promise<{ head: string[]; tail: string[] }> {
  const fileStat = await fsp.stat(filePath);
  const headLength = Math.min(fileStat.size, META_HEAD_BYTES);
  const tailOffset = Math.max(0, fileStat.size - META_TAIL_BYTES);
  const tailLength = fileStat.size - tailOffset;
  const [headText, tailText] = await Promise.all([
    readFileSlice(filePath, 0, headLength),
    tailOffset === 0 && tailLength === headLength ? Promise.resolve("") : readFileSlice(filePath, tailOffset, tailLength)
  ]);

  const headLines = splitJsonlLines(headText);
  if (headLength < fileStat.size && !headText.endsWith("\n")) headLines.pop();

  const tailSource = tailText
    ? tailOffset > 0
      ? tailText.slice(Math.max(0, tailText.indexOf("\n") + 1))
      : tailText
    : headText;
  const tailLines = splitJsonlLines(tailSource);

  return {
    head: headLines.slice(0, headLimit),
    tail: tailLines.slice(-tailLimit)
  };
}

function parseTimestamp(value: unknown): number | undefined {
  if (typeof value === "number") return Number.isFinite(new Date(value).getTime()) ? value : undefined;
  if (typeof value !== "string" || !value.trim()) return undefined;
  const parsed = Date.parse(value);
  return Number.isFinite(parsed) ? parsed : undefined;
}

function extractText(value: unknown): string {
  if (typeof value === "string") return value;
  if (Array.isArray(value)) {
    return value.map((item) => {
      if (typeof item === "string") return item;
      if (item && typeof item === "object" && "text" in item) return String((item as { text?: unknown }).text ?? "");
      return "";
    }).filter(Boolean).join("\n");
  }
  if (value && typeof value === "object" && "text" in value) {
    return String((value as { text?: unknown }).text ?? "");
  }
  return "";
}

function truncate(text: string, max: number): string {
  const clean = text.replace(/\s+/g, " ").trim();
  if (clean.length <= max) return clean;
  return `${clean.slice(0, Math.max(0, max - 1)).trimEnd()}…`;
}

function basename(value?: string): string | undefined {
  if (!value) return undefined;
  const cleaned = value.replace(/[\\/]+$/, "");
  const base = path.basename(cleaned);
  return base || undefined;
}

function codexRequestHeadingPayload(line: string): string | null {
  const trimmed = line.trim();
  if (!trimmed.startsWith("#")) return null;
  const heading = trimmed.replace(/^#+\s*/, "");
  const lowered = heading.toLowerCase();
  if (!lowered.startsWith(CODEX_REQUEST_MARKER)) return null;
  const suffix = heading.slice(CODEX_REQUEST_MARKER.length).trimStart();
  if (!suffix) return "";
  if (!/^[:：\-—]/.test(suffix)) return null;
  return suffix.replace(/^[:：\-—\s]+/, "").trim();
}

function extractCodexPromptFromIdeContext(text: string): string | undefined {
  const trimmed = text.trim();
  if (!trimmed.startsWith(CODEX_IDE_CONTEXT_PREFIX)) return undefined;
  const lines = trimmed.replace(/\r\n/g, "\n").split("\n");
  let prompt: string | undefined;
  for (const [index, line] of lines.entries()) {
    const inline = codexRequestHeadingPayload(line);
    if (inline === null) continue;
    if (inline) {
      prompt = inline;
      continue;
    }
    const following = lines.slice(index + 1).join("\n").trim();
    prompt = following || undefined;
  }
  return prompt;
}

function titleCandidateFromUserMessage(text: string): string | undefined {
  const trimmed = text.trim();
  if (!trimmed || trimmed.startsWith("# AGENTS.md") || trimmed.startsWith("<environment_context>")) return undefined;
  if (trimmed.startsWith(CODEX_IDE_CONTEXT_PREFIX)) return extractCodexPromptFromIdeContext(trimmed);
  return trimmed;
}

function inferSessionIdFromFilename(filePath: string): string | undefined {
  const match = path.basename(filePath).match(UUID_RE);
  return match?.[0];
}

function parseJsonLine(line: string): any | undefined {
  try {
    return JSON.parse(line);
  } catch {
    return undefined;
  }
}

function isSubagentSource(payload: any): boolean {
  return Boolean(payload?.source && typeof payload.source === "object" && "subagent" in payload.source);
}

async function parseSessionMeta(filePath: string): Promise<{ meta?: CodexSessionMeta; subagent: boolean }> {
  const { head, tail } = await readHeadTailLines(filePath, 16, 48);
  let sessionId: string | undefined;
  let projectDir: string | undefined;
  let createdAt: number | undefined;
  let firstUserMessage: string | undefined;

  for (const line of head) {
    const value = parseJsonLine(line);
    if (!value) continue;
    createdAt ??= parseTimestamp(value.timestamp);
    if (value.type === "session_meta" && value.payload) {
      if (isSubagentSource(value.payload)) return { subagent: true };
      sessionId ??= value.payload.id || value.payload.session_id || value.payload.sessionId;
      projectDir ??= value.payload.cwd || value.payload.project_dir || value.payload.projectDir;
      createdAt ??= parseTimestamp(value.payload.timestamp);
    }
    if (!firstUserMessage && value.type === "response_item" && value.payload?.type === "message" && value.payload?.role === "user") {
      const text = extractText(value.payload.content);
      firstUserMessage = titleCandidateFromUserMessage(text);
    }
  }

  let lastActiveAt: number | undefined;
  for (const line of [...tail].reverse()) {
    const value = parseJsonLine(line);
    if (!value) continue;
    lastActiveAt ??= parseTimestamp(value.timestamp);
    if (lastActiveAt) break;
  }

  const id = String(sessionId || inferSessionIdFromFilename(filePath) || "").trim();
  if (!id) return { subagent: false };
  const title = firstUserMessage ? truncate(firstUserMessage, 96) : basename(projectDir);

  return {
    subagent: false,
    meta: {
      provider_id: "codex",
      session_id: id,
      ...(title ? { title } : {}),
      ...(projectDir ? { project_dir: projectDir } : {}),
      ...(createdAt ? { created_at: createdAt } : {}),
      ...(lastActiveAt ? { last_active_at: lastActiveAt } : {}),
      source_path: filePath,
      resume_command: `codex resume ${id}`
    }
  };
}

interface SessionScan {
  sessions: CodexSessionMeta[];
  capped: number;
  unparsable: number;
  subagent: number;
}

async function collectSessionMetas(config: CodexProConfig): Promise<SessionScan> {
  const files: string[] = [];
  const omissions = { fileCap: 0, depthCap: 0 };
  for (const root of sessionRoots(config)) {
    await collectJsonlFiles(root, files, 6, 3000, 0, omissions);
  }

  const sessions: CodexSessionMeta[] = [];
  let unparsable = 0;
  let subagent = 0;
  for (const file of files) {
    const parsed = await parseSessionMeta(file).catch(() => undefined);
    if (parsed?.meta) sessions.push(parsed.meta);
    else if (parsed?.subagent) subagent += 1;
    else unparsable += 1;
  }
  return { sessions, capped: omissions.fileCap + omissions.depthCap, unparsable, subagent };
}

export async function listCodexSessions(
  config: CodexProConfig,
  options: { maxSessions?: number; query?: string } = {}
): Promise<CodexSessionListResult> {
  ensureEnabled(config);
  const roots = sessionRoots(config);
  const scan = await collectSessionMetas(config);

  const query = options.query?.trim().toLowerCase();
  const filtered = query
    ? scan.sessions.filter((session) => [
        session.session_id,
        session.title,
        session.project_dir,
        session.source_path
      ].filter(Boolean).join("\n").toLowerCase().includes(query))
    : scan.sessions;

  filtered.sort((a, b) => (b.last_active_at ?? b.created_at ?? 0) - (a.last_active_at ?? a.created_at ?? 0));
  const maxSessions = Math.max(1, Math.min(Number(options.maxSessions ?? 30), 200));
  const omitted = { capped: scan.capped, unparsable: scan.unparsable, subagent: scan.subagent };
  return {
    codex_dir: codexDir(config),
    roots,
    sessions: filtered.slice(0, maxSessions),
    total_found: filtered.length,
    omitted,
    complete: !omitted.capped && !omitted.unparsable && !omitted.subagent
  };
}

async function resolveSessionSource(config: CodexProConfig, sessionId?: string, sourcePath?: string): Promise<{ meta: CodexSessionMeta; duplicate_candidates?: string[] }> {
  ensureEnabled(config, true);
  const roots = await Promise.all(sessionRoots(config).map(async (root) => fsp.realpath(root).catch(() => path.resolve(root))));

  if (sourcePath) {
    const resolved = path.resolve(sourcePath);
    const canonical = await fsp.realpath(resolved).catch(() => resolved);
    if (!roots.some((root) => isSubpath(canonical, root))) {
      throw new CodexProError("Codex session source_path is outside configured Codex session roots.");
    }
    const { meta } = await parseSessionMeta(canonical);
    if (!meta) throw new CodexProError("Could not parse Codex session metadata from source_path.");
    if (sessionId && meta.session_id !== sessionId) throw new CodexProError("Codex session id does not match source_path.");
    return { meta };
  }

  if (!sessionId) throw new CodexProError("session_id or source_path is required.");
  const { sessions } = await collectSessionMetas(config);
  const matches = sessions.filter((session) => session.session_id === sessionId);
  if (!matches.length) throw new CodexProError(`Codex session not found: ${sessionId}`);
  // Duplicate ids occur when a session exists in more than one root (for example
  // sessions/ and archived_sessions/). Resolve deterministically by newest
  // modification time, then path, and disclose the remaining candidates.
  const ranked = await Promise.all(matches.map(async (session) => ({ session, mtime: (await fsp.stat(session.source_path)).mtimeMs })));
  ranked.sort((a, b) => b.mtime - a.mtime || a.session.source_path.localeCompare(b.session.source_path));
  return {
    meta: ranked[0].session,
    ...(ranked.length > 1 ? { duplicate_candidates: ranked.slice(1).map((entry) => entry.session.source_path) } : {})
  };
}

function clampCursor(value: number | undefined, size: number, direction: "head" | "tail"): number {
  if (value === undefined) return direction === "tail" ? size : 0;
  if (!Number.isInteger(value) || value < 0) {
    throw new CodexProError("cursor must be a non-negative integer byte offset returned by a previous read_codex_session call.");
  }
  if (value > size) {
    throw new CodexProError("cursor is beyond the current Codex session file. The source may have been truncated or replaced; restart pagination without a cursor.");
  }
  return value;
}

async function* readJsonlLinesFromHead(filePath: string, startOffset: number, endOffset: number): AsyncGenerator<JsonlLine> {
  const handle = await fsp.open(filePath, "r");
  try {
    let position = startOffset;
    let pending: Buffer[] = [];
    let pendingStart = startOffset;
    while (position < endOffset) {
      const length = Math.min(SESSION_READ_BLOCK_BYTES, endOffset - position);
      const chunk = Buffer.alloc(length);
      const { bytesRead } = await handle.read(chunk, 0, length, position);
      if (!bytesRead) break;
      const current = chunk.subarray(0, bytesRead);
      let lineStart = 0;
      while (true) {
        const newline = current.indexOf(0x0a, lineStart);
        if (newline === -1) break;
        const segment = current.subarray(lineStart, newline);
        const line = pending.length ? Buffer.concat([...pending, segment]) : segment;
        yield {
          line: line.toString("utf8"),
          start: pendingStart,
          end: position + newline + 1
        };
        pending = [];
        lineStart = newline + 1;
        pendingStart = position + lineStart;
      }
      const remainder = current.subarray(lineStart);
      if (remainder.length) pending.push(remainder);
      position += bytesRead;
    }
    if (pending.length) {
      const line = Buffer.concat(pending);
      yield { line: line.toString("utf8"), start: pendingStart, end: pendingStart + line.length };
    }
  } finally {
    await handle.close();
  }
}

async function* readJsonlLinesFromTail(filePath: string, endOffset: number): AsyncGenerator<JsonlLine> {
  const handle = await fsp.open(filePath, "r");
  try {
    let position = endOffset;
    let pending: Buffer[] = [];
    let pendingEnd = endOffset;
    while (position > 0) {
      const start = Math.max(0, position - SESSION_READ_BLOCK_BYTES);
      const length = position - start;
      const chunk = Buffer.alloc(length);
      const { bytesRead } = await handle.read(chunk, 0, length, start);
      if (!bytesRead) break;
      const current = chunk.subarray(0, bytesRead);
      let lineEnd = current.length;
      // A negative Buffer.lastIndexOf offset is relative to the end.
      while (lineEnd > 0) {
        const newline = current.lastIndexOf(0x0a, lineEnd - 1);
        if (newline === -1) break;
        const lineStart = newline + 1;
        const segment = current.subarray(lineStart, lineEnd);
        const line = pending.length
          ? Buffer.concat([segment, ...pending.slice().reverse()])
          : segment;
        if (line.length) {
          yield { line: line.toString("utf8"), start: start + lineStart, end: pendingEnd };
        }
        pending = [];
        pendingEnd = start + newline;
        lineEnd = newline;
      }
      const remainder = current.subarray(0, lineEnd);
      if (remainder.length) pending.push(remainder);
      position = start;
    }
    if (pending.length) {
      const line = Buffer.concat(pending.slice().reverse());
      yield { line: line.toString("utf8"), start: 0, end: pendingEnd };
    }
  } finally {
    await handle.close();
  }
}

function truncateUtf8(text: string, maxBytes: number, suffix = "…"): string {
  if (maxBytes <= 0) return "";
  if (Buffer.byteLength(text, "utf8") <= maxBytes) return text;
  const suffixBytes = Buffer.byteLength(suffix, "utf8");
  const fittedSuffix = suffixBytes <= maxBytes ? suffix : "";
  const bodyBudget = maxBytes - Buffer.byteLength(fittedSuffix, "utf8");
  let usedBytes = 0;
  let body = "";
  for (const character of text) {
    const characterBytes = Buffer.byteLength(character, "utf8");
    if (usedBytes + characterBytes > bodyBudget) break;
    body += character;
    usedBytes += characterBytes;
  }
  return `${body}${fittedSuffix}`;
}

function boundedToolOutput(output: unknown, maxBytes: number): string {
  const content = String(output || "");
  if (Buffer.byteLength(content, "utf8") <= maxBytes) return content;
  if (maxBytes <= 0) return "";
  const marker = "\n[Tool output truncated]";
  const markerBytes = Buffer.byteLength(marker, "utf8");
  if (markerBytes >= maxBytes) return truncateUtf8(content, maxBytes, "");
  return `${truncateUtf8(content, maxBytes - markerBytes, "")}${marker}`;
}

function messageFromJsonlRecord(
  value: any,
  options: { excludeToolOutputs: boolean; maxToolOutputBytes: number }
): CodexSessionMessage | undefined {
  if (value?.type !== "response_item" || !value.payload) return undefined;
  const payload = value.payload;
  let role = "";
  let content = "";
  if (payload.type === "message") {
    role = String(payload.role || "unknown");
    content = extractText(payload.content);
  } else if (payload.type === "function_call") {
    role = "assistant";
    content = `[Tool: ${payload.name || "unknown"}]`;
  } else if (payload.type === "function_call_output") {
    if (options.excludeToolOutputs) return undefined;
    role = "tool";
    content = boundedToolOutput(payload.output, options.maxToolOutputBytes);
  } else {
    return undefined;
  }
  if (!content.trim()) return undefined;
  const ts = parseTimestamp(value.timestamp);
  return { role, content, ...(ts !== undefined ? { ts } : {}) };
}

async function loadSessionMessages(
  filePath: string,
  options: {
    direction: "head" | "tail";
    cursor?: number;
    maxMessages: number;
    maxTotalBytes: number;
    excludeToolOutputs: boolean;
    maxToolOutputBytes: number;
  }
): Promise<{ messages: CodexSessionMessage[]; truncated: boolean; malformedRecords: number; cursor: number; resumeCursor: number; nextCursor?: number; hasMore: boolean; sourceSizeBytes: number }> {
  const sourceSizeBytes = (await fsp.stat(filePath)).size;
  const cursor = clampCursor(options.cursor, sourceSizeBytes, options.direction);
  const lines = options.direction === "tail"
    ? readJsonlLinesFromTail(filePath, cursor)
    : readJsonlLinesFromHead(filePath, cursor, sourceSizeBytes);
  const records: SessionMessageRecord[] = [];
  let usedBytes = 0;
  let truncated = false;
  let malformedRecords = 0;
  let hasMore = false;

  for await (const line of lines) {
    if (!line.line.trim()) continue;
    const value = parseJsonLine(line.line);
    if (!value || typeof value !== "object" || Array.isArray(value)) {
      malformedRecords++;
      continue;
    }
    const limitedToolOutput = value.type === "response_item" && value.payload?.type === "function_call_output" &&
      !options.excludeToolOutputs && Buffer.byteLength(String(value.payload.output || ""), "utf8") > options.maxToolOutputBytes;
    const parsed = messageFromJsonlRecord(value, options);
    if (!parsed) {
      if (limitedToolOutput) truncated = true;
      continue;
    }
    if (records.length >= options.maxMessages || usedBytes >= options.maxTotalBytes) {
      truncated = true;
      hasMore = true;
      break;
    }
    const remainingBytes = options.maxTotalBytes - usedBytes;
    const contentBytes = Buffer.byteLength(parsed.content, "utf8");
    const message = contentBytes > remainingBytes
      ? { ...parsed, content: truncateUtf8(parsed.content, remainingBytes) }
      : parsed;
    if (!message.content) {
      truncated = true;
      hasMore = true;
      break;
    }
    if (contentBytes > remainingBytes || limitedToolOutput) truncated = true;
    usedBytes += Buffer.byteLength(message.content, "utf8");
    records.push({ message, start: line.start, end: line.end });
  }

  const ordered = options.direction === "tail" ? records.reverse() : records;
  const resumeCursor = records.length
    ? options.direction === "tail"
      ? Math.min(...records.map((record) => record.start))
      : Math.max(...records.map((record) => record.end))
    : cursor;
  return {
    messages: ordered.map((record) => record.message),
    truncated,
    malformedRecords,
    cursor,
    resumeCursor,
    ...(hasMore ? { nextCursor: resumeCursor } : {}),
    hasMore,
    sourceSizeBytes
  };
}

export async function readCodexSession(
  config: CodexProConfig,
  options: {
    sessionId?: string;
    sourcePath?: string;
    direction?: "head" | "tail";
    cursor?: number;
    maxMessages?: number;
    maxTotalBytes?: number;
    excludeToolOutputs?: boolean;
    maxToolOutputBytes?: number;
  } = {}
): Promise<CodexSessionReadResult> {
  const { meta: session, duplicate_candidates } = await resolveSessionSource(config, options.sessionId, options.sourcePath);
  const direction = options.direction === "head" ? "head" : "tail";
  const maxMessages = Math.max(1, Math.min(Number(options.maxMessages ?? 80), 400));
  const maxTotalBytes = Math.max(4_000, Math.min(Number(options.maxTotalBytes ?? 80_000), 400_000));
  const maxToolOutputBytes = Math.max(0, Math.min(Number(options.maxToolOutputBytes ?? DEFAULT_TOOL_OUTPUT_BYTES), 400_000));
  const { messages, truncated, malformedRecords, cursor, resumeCursor, nextCursor, hasMore, sourceSizeBytes } = await loadSessionMessages(session.source_path, {
    direction,
    cursor: options.cursor,
    maxMessages,
    maxTotalBytes,
    excludeToolOutputs: options.excludeToolOutputs === true,
    maxToolOutputBytes
  });
  const observation = {
    page_message_count: messages.length,
    user_steering_count: messages.filter((message) => message.role === "user").length,
    assistant_message_count: messages.filter((message) => message.role === "assistant").length,
    tool_message_count: messages.filter((message) => /tool|function/i.test(message.role)).length,
    resume_cursor: resumeCursor,
    evidence_status: "transcript_only" as const
  };
  const transcript = messages.map((message) => {
    const when = message.ts ? ` ${new Date(message.ts).toISOString()}` : "";
    return `### ${message.role}${when}\n\n${message.content}`;
  }).join("\n\n");
  const text = [
    "# Codex Session",
    "",
    `Session: ${session.session_id}`,
    session.title ? `Title: ${session.title}` : "",
    session.project_dir ? `CWD: ${session.project_dir}` : "",
    `Source: ${session.source_path}`,
    `Direction: ${direction}`,
    `Cursor: ${cursor}`,
    `Resume cursor: ${resumeCursor}`,
    hasMore && nextCursor !== undefined ? `Next cursor: ${nextCursor}` : "",
    `Resume: ${session.resume_command}`,
    truncated ? "Transcript truncated by configured limits." : "",
    malformedRecords ? `Malformed JSONL records omitted in the scanned range: ${malformedRecords}.` : "",
    duplicate_candidates ? `Duplicate session id resolved by newest modification; also found at: ${duplicate_candidates.join(", ")}. Pass source_path to choose exactly.` : "",
    "",
    "## Transcript",
    "",
    transcript || "No readable transcript messages found."
  ].filter((line) => line !== "").join("\n");
  return {
    session,
    messages,
    truncated,
    malformed_records: malformedRecords,
    direction,
    cursor,
    resume_cursor: resumeCursor,
    ...(nextCursor !== undefined ? { next_cursor: nextCursor } : {}),
    has_more: hasMore,
    source_size_bytes: sourceSizeBytes,
    ...(duplicate_candidates ? { duplicate_candidates } : {}),
    text,
    observation
  };
}


export interface CodexSessionSearchMatch {
  anchor: number;
  end: number;
  role: string;
  tool?: string;
  ts?: number;
  snippet: string;
}

export interface CodexSessionSearchResult {
  session: CodexSessionMeta;
  matches: CodexSessionSearchMatch[];
  truncated: boolean;
  source_size_bytes: number;
  duplicate_candidates?: string[];
}

function searchRecordFromLine(line: string, includeToolOutputs: boolean): { role: string; content: string; tool?: string; ts?: number } | undefined {
  const value = parseJsonLine(line);
  if (value?.type !== "response_item" || !value.payload) return undefined;
  const payload = value.payload;
  const ts = parseTimestamp(value.timestamp);
  if (payload.type === "message") {
    const content = extractText(payload.content);
    if (!content.trim()) return undefined;
    return { role: String(payload.role || "unknown"), content, ...(ts !== undefined ? { ts } : {}) };
  }
  if (payload.type === "function_call") {
    const tool = String(payload.name || "unknown");
    return { role: "assistant", content: `[Tool: ${tool}]`, tool, ...(ts !== undefined ? { ts } : {}) };
  }
  if (payload.type === "function_call_output" && includeToolOutputs) {
    return { role: "tool", content: String(payload.output || ""), ...(ts !== undefined ? { ts } : {}) };
  }
  return undefined;
}

export async function searchCodexSession(
  config: CodexProConfig,
  options: {
    sessionId?: string;
    sourcePath?: string;
    query: string;
    role?: string;
    tool?: string;
    after?: number;
    before?: number;
    maxResults?: number;
    maxSnippetBytes?: number;
    includeToolOutputs?: boolean;
  }
): Promise<CodexSessionSearchResult> {
  const { meta: session, duplicate_candidates } = await resolveSessionSource(config, options.sessionId, options.sourcePath);
  const query = String(options.query ?? "").trim();
  if (!query) throw new CodexProError("query is required.");
  const queryLower = query.toLowerCase();
  const role = options.role?.trim().toLowerCase();
  const tool = options.tool?.trim().toLowerCase();
  const maxResults = Math.max(1, Math.min(Number(options.maxResults ?? 30), 200));
  const maxSnippetBytes = Math.max(32, Math.min(Number(options.maxSnippetBytes ?? 600), 4_000));
  const sourceSizeBytes = (await fsp.stat(session.source_path)).size;
  const matches: CodexSessionSearchMatch[] = [];
  let visibleMatches = 0;
  for await (const item of readJsonlLinesFromHead(session.source_path, 0, sourceSizeBytes)) {
    const record = searchRecordFromLine(item.line, options.includeToolOutputs === true);
    if (!record) continue;
    if (role && record.role.toLowerCase() !== role) continue;
    if (tool && record.tool?.toLowerCase() !== tool) continue;
    if (options.after !== undefined && (record.ts === undefined || record.ts < options.after)) continue;
    if (options.before !== undefined && (record.ts === undefined || record.ts > options.before)) continue;
    if (!record.content.toLowerCase().includes(queryLower) && !record.tool?.toLowerCase().includes(queryLower)) continue;
    visibleMatches += 1;
    if (matches.length < maxResults) {
      matches.push({
        anchor: item.start,
        end: item.end,
        role: record.role,
        ...(record.tool ? { tool: record.tool } : {}),
        ...(record.ts !== undefined ? { ts: record.ts } : {}),
        snippet: truncateUtf8(record.content.replace(/\s+/g, " ").trim(), maxSnippetBytes)
      });
    }
    if (visibleMatches > maxResults) break;
  }
  return {
    session,
    matches,
    truncated: visibleMatches > matches.length,
    source_size_bytes: sourceSizeBytes,
    ...(duplicate_candidates ? { duplicate_candidates } : {})
  };
}

export async function readCodexSessionAround(
  config: CodexProConfig,
  options: {
    sessionId?: string;
    sourcePath?: string;
    anchor: number;
    beforeMessages?: number;
    afterMessages?: number;
    maxTotalBytes?: number;
    excludeToolOutputs?: boolean;
    maxToolOutputBytes?: number;
  }
): Promise<CodexSessionReadResult> {
  const { meta: session, duplicate_candidates } = await resolveSessionSource(config, options.sessionId, options.sourcePath);
  const sourceSizeBytes = (await fsp.stat(session.source_path)).size;
  const anchor = clampCursor(options.anchor, sourceSizeBytes, "head");
  const beforeMessages = Math.max(0, Math.min(Number(options.beforeMessages ?? 8), 100));
  const afterMessages = Math.max(1, Math.min(Number(options.afterMessages ?? 12), 120));
  const maxTotalBytes = Math.max(4_000, Math.min(Number(options.maxTotalBytes ?? 80_000), 400_000));
  const maxToolOutputBytes = Math.max(0, Math.min(Number(options.maxToolOutputBytes ?? DEFAULT_TOOL_OUTPUT_BYTES), 400_000));
  const beforeBudget = Math.floor(maxTotalBytes * 0.4);
  const afterBudget = maxTotalBytes - beforeBudget;
  const common = { excludeToolOutputs: options.excludeToolOutputs === true, maxToolOutputBytes };
  const before = beforeMessages > 0
    ? await loadSessionMessages(session.source_path, { direction: "tail", cursor: anchor, maxMessages: beforeMessages, maxTotalBytes: beforeBudget, ...common })
    : { messages: [] as CodexSessionMessage[], truncated: false, malformedRecords: 0 };
  const after = await loadSessionMessages(session.source_path, { direction: "head", cursor: anchor, maxMessages: afterMessages, maxTotalBytes: afterBudget, ...common });
  const messages = [...before.messages, ...after.messages];
  const transcript = messages.map((message) => `### ${message.role}${message.ts ? ` ${new Date(message.ts).toISOString()}` : ""}\n\n${message.content}`).join("\n\n");
  return {
    session,
    messages,
    truncated: Boolean(before.truncated || after.truncated),
    malformed_records: before.malformedRecords + after.malformedRecords,
    direction: "head",
    cursor: anchor,
    resume_cursor: anchor,
    has_more: false,
    source_size_bytes: sourceSizeBytes,
    requested_anchor: options.anchor,
    before_messages: beforeMessages,
    after_messages: afterMessages,
    ...(duplicate_candidates ? { duplicate_candidates } : {}),
    text: ["# Codex Session Around", "", `Session: ${session.session_id}`, `Anchor: ${anchor}`,
      ...(before.truncated || after.truncated ? ["Transcript truncated by configured limits."] : []),
      ...(before.malformedRecords + after.malformedRecords ? [`Malformed JSONL records omitted in the scanned range: ${before.malformedRecords + after.malformedRecords}.`] : []),
      "", "## Transcript", "", transcript || "No readable transcript messages found."].join("\n")
  };
}
