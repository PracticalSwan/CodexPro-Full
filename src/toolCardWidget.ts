export const TOOL_CARD_URI = "ui://widget/codexpro-tool-card-v14.html";
export const TOOL_CARD_LEGACY_URIS = [
  "ui://widget/codexpro-tool-card-v13.html",
  "ui://widget/codexpro-tool-card-v12.html",
  "ui://widget/codexpro-tool-card-v11.html",
  "ui://widget/codexpro-tool-card-v10.html",
  "ui://widget/codexpro-tool-card-v9.html",
  "ui://widget/codexpro-tool-card-v8.html"
];
export const TOOL_CARD_MIME_TYPE = "text/html;profile=mcp-app";

// This widget deliberately stays self-contained. It receives tool results through the
// Apps SDK bridge and does not make network requests, invoke tools, or persist data.
export const toolCardWidgetHtml = String.raw`<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <style>
    :root {
      color-scheme: light;
      --card: #ffffff;
      --canvas: #f7f7f8;
      --ink: #202123;
      --muted: #66667a;
      --faint: #ececf1;
      --line: #dedee5;
      --code: #f1f1f3;
      --good: #1f7a4c;
      --warn: #a55200;
      --bad: #b42318;
      --shadow: 0 1px 2px rgba(15, 15, 20, .06), 0 8px 28px rgba(15, 15, 20, .05);
      --sp-1: 4px;
      --sp-2: 8px;
      --sp-3: 12px;
    }

    :root[data-theme="dark"] {
      color-scheme: dark;
      --card: #2f2f2f;
      --canvas: #212121;
      --ink: #ececf1;
      --muted: #b4b4bf;
      --faint: #3a3a3a;
      --line: #4a4a4a;
      --code: #242424;
      --good: #5ccf91;
      --warn: #f1a75b;
      --bad: #ff8a80;
      --shadow: 0 1px 2px rgba(0, 0, 0, .22), 0 10px 28px rgba(0, 0, 0, .18);
    }

    * { box-sizing: border-box; }
    html, body { margin: 0; min-width: 0; background: transparent; }
    body {
      color: var(--ink);
      font-family: ui-sans-serif, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
      font-size: 13px;
      line-height: 1.45;
      -webkit-font-smoothing: antialiased;
    }
    button, summary { font: inherit; }
    #root { width: 100%; }
    .card {
      width: 100%;
      max-width: 780px;
      overflow: hidden;
      border: 1px solid var(--line);
      border-radius: 16px;
      background: var(--card);
      box-shadow: var(--shadow);
    }
    .head {
      display: flex;
      align-items: center;
      gap: var(--sp-2);
      min-height: 50px;
      padding: var(--sp-3) 14px;
      border-bottom: 1px solid var(--faint);
    }
    .tool-icon {
      display: grid;
      width: 26px;
      height: 26px;
      flex: 0 0 auto;
      place-items: center;
      border: 1px solid var(--line);
      border-radius: 8px;
      background: var(--canvas);
      color: var(--muted);
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      font-size: 12px;
      font-weight: 700;
    }
    .title-group { min-width: 0; flex: 1; }
    .title {
      overflow: hidden;
      color: var(--ink);
      font-size: 13px;
      font-weight: 650;
      letter-spacing: -.01em;
      text-overflow: ellipsis;
      white-space: nowrap;
    }
    .subtitle {
      overflow: hidden;
      margin-top: 1px;
      color: var(--muted);
      font-size: 11px;
      text-overflow: ellipsis;
      white-space: nowrap;
    }
    .badge {
      flex: 0 0 auto;
      padding: var(--sp-1) var(--sp-2);
      border: 1px solid var(--line);
      border-radius: 999px;
      background: var(--canvas);
      color: var(--muted);
      font-size: 10px;
      font-weight: 650;
      letter-spacing: .01em;
    }
    .badge.good { color: var(--good); }
    .badge.warn { color: var(--warn); }
    .badge.bad { color: var(--bad); }
    .body { padding: var(--sp-3) 14px; }
    .summary { margin: 0 0 var(--sp-3); color: var(--muted); }
    .summary strong { color: var(--ink); font-weight: 600; }
    .metrics {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(96px, 1fr));
      gap: var(--sp-2);
      margin: 0 0 var(--sp-3);
    }
    .metric {
      min-width: 0;
      padding: var(--sp-2) var(--sp-3);
      border: 1px solid var(--faint);
      border-radius: 10px;
      background: var(--canvas);
    }
    .metric-value {
      overflow: hidden;
      color: var(--ink);
      font-size: 15px;
      font-weight: 680;
      letter-spacing: -.02em;
      text-overflow: ellipsis;
      white-space: nowrap;
    }
    .metric-label { margin-top: 1px; color: var(--muted); font-size: 10px; }
    .facts {
      display: grid;
      grid-template-columns: minmax(78px, auto) minmax(0, 1fr);
      gap: var(--sp-2) var(--sp-3);
      margin: 0;
    }
    .facts dt { color: var(--muted); }
    .facts dd {
      min-width: 0;
      margin: 0;
      overflow-wrap: anywhere;
      color: var(--ink);
    }
    .mono, code, pre {
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      font-size: 11px;
    }
    .mono { color: var(--ink); }
    .path { overflow-wrap: anywhere; }
    .chips { display: flex; flex-wrap: wrap; gap: var(--sp-2); }
    .chip {
      max-width: 100%;
      overflow: hidden;
      padding: var(--sp-1) var(--sp-2);
      border: 1px solid var(--line);
      border-radius: 7px;
      background: var(--canvas);
      color: var(--ink);
      font-size: 11px;
      text-overflow: ellipsis;
      white-space: nowrap;
    }
    .list { display: grid; gap: var(--sp-2); margin: 0; padding: 0; list-style: none; }
    .list li {
      display: flex;
      align-items: baseline;
      gap: var(--sp-2);
      min-width: 0;
      color: var(--ink);
    }
    .list li::before {
      width: 4px;
      height: 4px;
      flex: 0 0 auto;
      border-radius: 50%;
      background: var(--muted);
      content: "";
    }
    .list span { min-width: 0; overflow-wrap: anywhere; }
    .notice {
      padding: var(--sp-2) var(--sp-3);
      overflow-wrap: anywhere;
      border: 1px solid var(--faint);
      border-radius: 10px;
      background: var(--canvas);
      color: var(--muted);
    }
    .notice.warn { border-color: color-mix(in srgb, var(--warn) 30%, var(--line)); color: var(--warn); }
    .notice.bad { border-color: color-mix(in srgb, var(--bad) 34%, var(--line)); color: var(--bad); }
    details.fold { margin-top: var(--sp-3); border-top: 1px solid var(--faint); }
    details.fold summary {
      display: flex;
      cursor: pointer;
      align-items: center;
      min-height: 34px;
      color: var(--muted);
      font-size: 11px;
      list-style: none;
      user-select: none;
    }
    details.fold summary::-webkit-details-marker { display: none; }
    details.fold summary::after { margin-left: auto; content: "⌄"; content: "⌄" / ""; font-size: 14px; }
    details.fold[open] summary::after { content: "⌃"; content: "⌃" / ""; }
    .fold-content { padding: 0 0 var(--sp-1); }
    .code-shell { position: relative; overflow: hidden; border: 1px solid var(--faint); border-radius: 10px; background: var(--code); }
    .code-topline {
      display: flex;
      align-items: center;
      gap: var(--sp-2);
      flex-wrap: wrap;
      min-height: 34px;
      padding: 0 var(--sp-3);
      border-bottom: 1px solid var(--faint);
      color: var(--muted);
      font-size: 10px;
    }
    .copy-card-output {
      margin-left: auto;
      border: 0;
      border-radius: 7px;
      background: transparent;
      color: var(--muted);
      cursor: pointer;
      padding: var(--sp-1) var(--sp-2);
      min-height: 28px;
      font-size: 10px;
    }
    .copy-card-output:hover, .copy-card-output:focus-visible { background: var(--faint); color: var(--ink); }
    .copy-card-output:focus-visible, details.fold summary:focus-visible { outline: 2px solid var(--ink); outline-offset: 2px; }
    pre {
      max-height: 244px;
      margin: 0;
      padding: var(--sp-2) var(--sp-3);
      overflow: auto;
      color: var(--ink);
      line-height: 1.5;
      tab-size: 2;
      white-space: pre-wrap;
      word-break: break-word;
    }
    .session-transcript { margin-top: var(--sp-3); }
    .session-transcript pre { max-height: 420px; font-size: 12px; overflow-wrap: anywhere; word-break: normal; }
    .session-notice { margin-top: var(--sp-3); overflow-wrap: anywhere; }
    .empty { color: var(--muted); }
    @media (max-width: 420px) {
      .card { border-radius: 13px; }
      .head, .body { padding-left: var(--sp-3); padding-right: var(--sp-3); }
      .metrics { grid-template-columns: repeat(2, minmax(0, 1fr)); }
      .badge { max-width: 96px; overflow-wrap: anywhere; white-space: normal; }
      .copy-card-output { min-height: 36px; }
    }
  </style>
</head>
<body>
  <main id="root" aria-live="polite"><div style="font:14px/1.5 system-ui,sans-serif;padding:16px;color:#172230"><strong>CodexPro Full tool result</strong><div style="margin-top:8px;color:#536477">The interactive card is loading. If it does not start, the complete tool result remains available in this tool call's text output; reconcile the operation receipt before repeating any mutation.</div></div></main>
  <noscript><div style="font:14px/1.5 system-ui,sans-serif;padding:8px 16px;color:#536477">Scripting is unavailable for this card; the complete tool result remains in this tool call's text output.</div></noscript>
  <script>
    (() => {
      const root = document.getElementById("root");
      if (!root) return;
      // A top-level initialization failure must always leave a visible error
      // card, never a blank one: the display failure does not establish or
      // refute the tool outcome.
      const renderFatal = (message) => {
        const safe = String(message ?? "").replace(/[&<>"']/g, (character) => ({
          "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
        })[character]);
        root.innerHTML = '<main style="font:14px/1.5 system-ui,sans-serif;margin:0;padding:16px;color:#172230"><div style="border:1px solid #d5dce5;border-radius:8px;padding:12px;background:#fff"><strong>Widget error</strong> <span style="background:#fde8e4;color:#c34f36;border-radius:5px;padding:2px 8px;font-weight:600">Display error</span><div class="notice" style="margin-top:8px;color:#536477">The card could not initialize' + (safe ? ": " + safe : ".") + ' The tool result itself is not established by this display failure; inspect the underlying tool output in the conversation before repeating any mutation.</div></div></main>';
      };
      try {
      let copyableText = "";
      let fallbackTimer = null;
      let resultDelivered = false;
      const copyStates = new WeakMap();
      const host = window.parent;
      let initialized = false;
      let lastHeight = 0;
      function reportHeight() {
        if (!initialized || !host) return;
        const height = Math.ceil(root.getBoundingClientRect?.().height || 0);
        if (height > 0 && height !== lastHeight) {
          lastHeight = height;
          host.postMessage({ jsonrpc: "2.0", method: "ui/notifications/size-changed", params: { height } }, "*");
        }
      }
      if (typeof window.ResizeObserver === "function") new window.ResizeObserver(reportHeight).observe(root);

      const escapeHtml = (value) => String(value ?? "").replace(/[&<>\"']/g, (character) => ({
        "&": "&amp;", "<": "&lt;", ">": "&gt;", "\"": "&quot;", "'": "&#39;"
      })[character]);

      const toArray = (value) => Array.isArray(value) ? value : value == null ? [] : [value];
      const asText = (value, fallback = "") => typeof value === "string" ? value : value == null ? fallback : String(value);
      const number = (value, fallback = 0) => Number.isFinite(Number(value)) ? Number(value) : fallback;
      const truncate = (value, max = 2600) => {
        const text = asText(value);
        return text.length > max ? text.slice(0, max - 1) + "…" : text;
      };
      const fileName = (value) => {
        if (!value || typeof value !== "object") return asText(value);
        return asText(value.path || value.file || value.name || value.label || value.id || "");
      };
      const values = (items, limit = 12) => toArray(items).map(fileName).filter(Boolean).slice(0, limit);
      const list = (items, empty = "None") => {
        const entries = values(items);
        return entries.length
          ? '<ul class="list">' + entries.map((item) => '<li><span>' + escapeHtml(item) + '</span></li>').join("") + '</ul>'
          : '<div class="empty">' + escapeHtml(empty) + '</div>';
      };
      // Bounded list that states its own cap instead of silently hiding entries.
      const boundedList = (items, limit, empty = "None") => {
        const entries = toArray(items).map(fileName).filter(Boolean);
        const shown = entries.slice(0, limit);
        return (shown.length
          ? '<ul class="list">' + shown.map((item) => '<li><span>' + escapeHtml(item) + '</span></li>').join("") + '</ul>'
          : '<div class="empty">' + escapeHtml(empty) + '</div>') +
          (entries.length > shown.length ? notice("+" + (entries.length - shown.length) + " more not shown") : "");
      };
      const chips = (items, empty = "None") => {
        const entries = values(items, 18);
        return entries.length
          ? '<div class="chips">' + entries.map((item) => '<span class="chip mono">' + escapeHtml(item) + '</span>').join("") + '</div>'
          : '<div class="empty">' + escapeHtml(empty) + '</div>';
      };
      const metric = (value, label) => '<div class="metric"><div class="metric-value">' + escapeHtml(value) + '</div><div class="metric-label">' + escapeHtml(label) + '</div></div>';
      function factRows(entries) {
        return '<dl class="facts">' + entries.filter((entry) => entry[1] !== undefined && entry[1] !== null && entry[1] !== "").map((entry) => {
          const value = entry[2] ? entry[1] : escapeHtml(entry[1]);
          return '<dt>' + escapeHtml(entry[0]) + '</dt><dd>' + value + '</dd>';
        }).join("") + '</dl>';
      }

      function header(title, subtitle, badge, tone = "") {
        return '<header class="head"><div class="tool-icon" aria-hidden="true">›_</div><div class="title-group"><div class="title">' + escapeHtml(title) + '</div>' +
          (subtitle ? '<div class="subtitle">' + escapeHtml(subtitle) + '</div>' : '') +
          '</div>' + (badge ? '<span class="badge ' + escapeHtml(tone) + '">' + escapeHtml(badge) + '</span>' : '') + '</header>';
      }

      function card(title, subtitle, badge, tone, body, extraClass = "") {
        return '<section class="card ' + escapeHtml(extraClass) + '">' + header(title, subtitle, badge, tone) + '<div class="body">' + body + '</div></section>';
      }

      function fold(title, content, open = false) {
        return '<details class="fold"' + (open ? ' open' : '') + '><summary>' + escapeHtml(title) + '</summary><div class="fold-content">' + content + '</div></details>';
      }

      function codeBlock(label, text, copy = false) {
        const bounded = truncate(text, 9000);
        if (copy) copyableText = bounded;
        return '<div class="code-shell"><div class="code-topline"><span>' + escapeHtml(label) + '</span>' +
          (copy ? '<button type="button" class="copy-card-output" data-copy-card-output aria-label="Copy result">Copy</button>' : '') +
          '</div><pre tabindex="0">' + escapeHtml(bounded || "No output") + '</pre></div>';
      }

      function normalizedJson(value) {
        if (typeof value !== "string") return value;
        const text = value.trim();
        if (!text || (text[0] !== "{" && text[0] !== "[")) return value;
        try { return JSON.parse(text); } catch { return value; }
      }

      function extractStructuredContent(value, depth = 0, seen = new Set()) {
        const normalized = normalizedJson(value);
        if (!normalized || typeof normalized !== "object" || depth > 6 || seen.has(normalized)) return null;
        seen.add(normalized);
        if (Array.isArray(normalized)) {
          for (const item of normalized) {
            const match = extractStructuredContent(item, depth + 1, seen);
            if (match) return match;
          }
          return null;
        }
        if (normalized.isError === true) {
          const structured = normalized.structuredContent;
          const details = Array.isArray(normalized.content) ? normalized.content.find(item => item?.type === "text" && typeof item.text === "string")?.text : "";
          const tagged = structured && typeof structured === "object" && !Array.isArray(structured) ? structured : {};
          return { ...tagged, error: tagged.error || details || "The host returned a tool error without details." };
        }
        if (normalized.codexpro_tool || normalized.codexpro_title) return normalized;
        const candidates = [
          normalized.structuredContent,
          normalized.toolOutput,
          normalized.toolResponseMetadata,
          normalized.toolResult,
          normalized.tool_result,
          normalized.mcp_tool_result,
          normalized.call_tool_result,
          normalized.result,
          normalized.output,
          normalized.payload,
          normalized.data,
          normalized.params
        ];
        for (const candidate of candidates) {
          const match = extractStructuredContent(candidate, depth + 1, seen);
          if (match) return match;
        }
        return null;
      }

      function applyHostTheme(globals = window.openai || {}) {
        const theme = asText(globals.theme || window.openai?.theme || "light").toLowerCase();
        document.documentElement.dataset.theme = theme.includes("dark") ? "dark" : "light";
      }

      function renderWorkspace(data) {
        const rootPath = asText(data.root, "Workspace");
        const git = asText(data.git_status, "");
        // Mirror the server's git-failure markers so a failed status is never read as changes,
        // and an ordinary non-Git workspace is reported honestly instead of as a failure.
        // Authoritative Git outcome evidence is the first line of git's own
        // fatal output; a status that merely CONTAINS the phrase (a tracked
        // file named "not a git repository.txt") is valid status content.
        const firstLine = git.split(/\r?\n/, 1)[0].trim();
        const notARepository = /^fatal:\s*not a git repository/i.test(firstLine);
        const gitUnavailable = !notARepository && /^(?:fatal:|error:|git unavailable or failed:|git exited with status|usage: git )/.test(firstLine);
        const gitEvidenceAvailable = !!git.trim() && !gitUnavailable && !notARepository;
        const changed = gitEvidenceAvailable && (git.split(/\r?\n/).some(line => /^[ MADRCUT?!]{2} /.test(line)) ||
          (!git.startsWith("## ") && !/^(?:working tree clean|nothing to commit|no changes)/i.test(git)));
        if (typeof data.root !== "string" || !data.root.trim()) return renderGeneric(data);
        const incomplete = data.instructions_complete === false;
        const superseded = data.selection_applied === false;
        const selectionText = superseded ? "A newer selection request superseded this orientation. Use the explicit workspace ID or reopen it." : data.selection_applied === true ? "Selected for this MCP session." : "Workspace information returned; implicit selection is not established by this card.";
        const summary = '<div class="summary"><strong>' + (incomplete ? "Instructions incomplete." : superseded ? "Selection superseded." : "Workspace connected.") + '</strong> ' + escapeHtml((incomplete ? "Review the required instructions before editing. " : "") + selectionText) + '</div>' +
          factRows([
            ["Root", '<span class="mono path">' + escapeHtml(rootPath) + '</span>', true],
            ["Workspace ID", '<span class="mono path">' + escapeHtml(asText(data.workspace_id, "Not returned")) + '</span>', true],
            ...(superseded ? [["Selected ID", '<span class="mono path">' + escapeHtml(asText(data.selected_workspace_id, "None")) + '</span>', true]] : []),
            ["Instructions", data.instructions_complete === false ? "Incomplete - review warnings" : [data.global_agents_loaded ? "Global" : "", data.agents_loaded ? "Project" : ""].filter(Boolean).join(" + ") || "No AGENTS.md found"],
            ["Access", asText(data.tool_mode, "standard") + " tools · " + asText(data.write_mode, "off") + " writes"],
            ["Shell", asText(data.bash_mode, "off")]
          ]);
        const context = chips(data.ai_context_files || data.skills, "No extra workspace context");
        const status = git ? fold("Git status", codeBlock("Git", git), false) : "";
        const gitEvidenceMissing = !gitEvidenceAvailable && !notARepository && !gitUnavailable;
        return card("Connected workspace", rootPath, superseded ? "Superseded" : incomplete ? "Review" : notARepository ? "No Git repository" : gitUnavailable ? "Status unavailable" : changed ? "Changes" : data.selection_applied === true ? gitEvidenceMissing ? "Ready (Git evidence unavailable)" : "Ready" : "Result", superseded || incomplete || changed ? "warn" : gitUnavailable ? "bad" : data.selection_applied === true ? "good" : "", summary + fold("Available context", context, false) + status);
      }

      function renderWorkspaceAnalysis(data) {
        const coverage = data.coverage && typeof data.coverage === "object" ? data.coverage : {};
        const analyzed = number(coverage.analyzedFiles ?? data.returned?.files ?? toArray(data.files).length);
        const inventory = number(coverage.inventoryFiles, analyzed);
        const symbols = number(coverage.symbolCount ?? data.returned?.symbols ?? toArray(data.symbols).length);
        const relationships = number(coverage.relationshipCount ?? data.returned?.relationships ?? toArray(data.relationships).length);
        const warnings = values(data.warnings, 6);
        const metrics = '<div class="metrics">' + metric(analyzed + (inventory ? "/" + inventory : ""), "files analyzed") + metric(symbols, "symbols") + metric(relationships, "relationships") + '</div>';
        const overview = factRows([
          ["Scope", '<span class="mono path">' + escapeHtml(asText(data.path, ".")) + '</span>', true],
          ["Languages", escapeHtml(values(data.languages).join(", ") || "Not detected"), true],
          ["Projects", escapeHtml(values(data.project_types).join(", ") || "Not detected"), true]
        ]);
        const warningBlock = warnings.length ? '<div class="notice warn">' + escapeHtml(warnings.join(" ")) + '</div>' : "";
        const partial = data.output_limited === true || data.complete === false;
        return card("Workspace map", asText(data.root, "Workspace inspection"), partial ? "Partial" : data.complete === true ? "Ready" : "Result", partial ? "warn" : data.complete === true ? "good" : "", metrics + overview + warningBlock +
          fold("Entrypoints", list(data.entrypoints, "No entrypoints detected"), false) +
          fold("Important files", list(data.important_files || data.files, "No files returned"), false) +
          fold("Areas", list(data.areas, "No areas returned"), false));
      }

      function renderChanges(data) {
        const allFiles = toArray(data.changed_files).map(fileName).filter(Boolean);
        const failed = asText(data.status_error || data.diff_error, "");
        const hasChanges = Boolean(data.changed) || allFiles.length > 0 || number(data.additions) > 0 || number(data.deletions) > 0;
        if (!failed && !hasChanges && data.changed !== false) return renderGeneric(data);
        const metrics = '<div class="metrics">' + metric(allFiles.length, "files") + metric("+" + number(data.additions), "additions") + metric("−" + number(data.deletions), "deletions") + '</div>';
        const checkpointNote = data.review_checkpoint_hit === true
          ? notice("Review checkpoint hit: changed files were read from Git status, but the diff and +/- stats were not recomputed (Git is unchanged since the last shown review); the +/- counts are not measured change totals.", "warn")
          : "";
        const result = failed
          ? '<div class="notice bad">' + escapeHtml(failed) + '</div>'
          : hasChanges ? boundedList(allFiles, 18, "Changes detected") : '<div class="notice">No changes detected.</div>';
        const diff = asText(data.diff, "");
        return card("Changes", asText(data.path, "Workspace review"), failed ? "Unavailable" : hasChanges ? "Review" : "Clean", failed ? "bad" : hasChanges ? "warn" : "good", metrics + checkpointNote + result +
          (diff ? fold("Raw diff", codeBlock("Diff", diff), false) : "") +
          (data.status ? fold("Git status", codeBlock("Git", asText(data.status)), false) : ""));
      }

      function renderChangeAnalysis(data) {
        const analysis = data.analysis && typeof data.analysis === "object" ? data.analysis : {};
        const changeCard = renderChanges({ ...data, analysis: undefined });
        const risks = toArray(analysis.risk_signals).map((risk) => typeof risk === "object" ? risk.label || risk.message || risk.path : risk).filter(Boolean);
        const tests = toArray(analysis.related_tests).map(fileName).filter(Boolean);
        const supplemental = '<div class="body">' +
          (risks.length ? '<div class="notice warn">' + escapeHtml(values(risks, 5).join(" · ")) + '</div>' : '') +
          fold("Affected areas", list(analysis.affected_areas, "No affected areas identified"), false) +
          fold("Related tests", list(tests, "No related tests identified"), false) +
          fold("Recommended checks", list(analysis.recommended_commands, "No additional checks suggested"), false) +
          '</div>';
        return changeCard.replace('</section>', supplemental + '</section>');
      }

      function renderStatus(data) {
        const status = asText(data.status, "");
        const failed = asText(data.status_error, "");
        const files = toArray(data.changed_files).map(fileName).filter(Boolean);
        const changed = Boolean(data.changed) || files.length > 0;
        if (!failed && !changed && data.changed !== false) return renderGeneric(data);
        return card("Git status", asText(data.path, "Workspace"), failed ? "Unavailable" : changed ? "Changes" : "Clean", failed ? "bad" : changed ? "warn" : "good",
          failed ? '<div class="notice bad">' + escapeHtml(failed) + '</div>' : (changed ? boundedList(files, 20, "No changed files") : '<div class="notice">Working tree is clean.</div>') +
          (status ? fold("Full status", codeBlock("Git", status), false) : ""));
      }

      function renderHandoff(data) {
        if (typeof data.plan_path !== "string" || !data.plan_path.trim()) return renderGeneric(data);
        const target = asText(data.agent_name || data.agent, "agent");
        const details = factRows([
          ["Target", target],
          ["Plan", '<span class="mono path">' + escapeHtml(asText(data.plan_path, "Not recorded")) + '</span>', true],
          ["Status", '<span class="mono path">' + escapeHtml(asText(data.status_path, "Not recorded")) + '</span>', true],
          ["Changes", "+" + number(data.additions) + " −" + number(data.deletions)]
        ]);
        return card("Handoff ready", target, "Written", "good", '<div class="summary">The implementation plan is available to the selected local agent.</div>' + details +
          (data.diff ? fold("Handoff diff", codeBlock("Diff", asText(data.diff)), false) : ""));
      }

      function renderBash(data) {
        if (data.replayed) {
          return card("Command not repeated", asText(data.operation?.id, "Bash"), "Replay", "", '<div class="notice">The existing operation was ' + escapeHtml(asText(data.operation?.state, "recorded")) + '; the command was not repeated. Prior output is not reconstructed from its receipt.</div>');
        }
        if (data.error) {
          return card("Command error", "Bash", "Error", "bad", '<div class="notice bad">' + escapeHtml(truncate(data.error, 9000)) + '</div>' + recoveryNotice());
        }
        const exitCode = data.exitCode ?? data.exit_code;
        const success = (exitCode === 0 || exitCode === "0") && !data.signal && !data.error &&
          (!data.terminationReason || data.terminationReason === "normal");
        const title = success ? "Command completed" : "Command needs attention";
        const command = asText(data.command, "");
        const output = "$ " + command + "\n\n" + (asText(data.stdout, "") || "(no stdout)") + (data.stderr ? "\n\n[stderr]\n" + asText(data.stderr) : "");
        const factsBlock = factRows([
          ["Directory", '<span class="mono path">' + escapeHtml(asText(data.cwd || data.root, "Workspace")) + '</span>', true],
          ["Exit", asText(exitCode, "unknown") + (data.signal ? " · " + asText(data.signal) : "")],
          ["Duration", number(data.durationMs ?? data.duration_ms) ? number(data.durationMs ?? data.duration_ms) + " ms" : "Not reported"],
          ["Termination", asText(data.terminationReason, "Not reported") + (data.truncated ? " (output truncated)" : "")],
          ["Transcript", data.transcript_effective === "compact" ? "Compact" : "Full"]
        ]);
        const countLines = value => asText(value).split(String.fromCharCode(10)).filter(line => line.replaceAll(String.fromCharCode(13), "").length > 0).length;
        const compact = data.transcript_effective === "compact";
        const terminal = compact
          ? '<div class="notice">stdout ' + countLines(data.stdout) + ' lines · stderr ' + countLines(data.stderr) + ' lines. Raw output remains in the structured tool result.</div>'
          : codeBlock("Terminal", output, true) + (output.length > 9000 ? '<div class="notice">Card preview truncated; inspect the retained structured output.</div>' : "");
        return card(title, command || "Bash", success ? "Exit 0" : "Review", success ? "good" : "warn", factsBlock + terminal);
      }


      // Render only bounded, already-returned evidence. No extra tools or requests.
      const metrics = (entries) => '<div class="metrics">' + entries.map(([value,label]) => metric(value,label)).join("") + '</div>';
      const notice = (message, tone = "") => '<div class="notice ' + tone + '">' + escapeHtml(truncate(message, 400)) + '</div>';
      const records = (items, format, empty = "None") => {
        const rows = toArray(items).filter(item => item != null);
        return list(rows.slice(0, 10).map(item => truncate(format(item), 420)), empty) +
          (rows.length > 10 ? notice((rows.length - 10) + " more in the tool result") : "");
      };
      const stateTone = (state) => /^(?:failed|fail|error|interrupted)$/.test(state) ? "bad" :
        /^(?:pass|passed|healthy|completed)$/.test(state) ? "good" : "warn";

      function renderSelfTest(data) {
        const state = asText(data.health || data.status, "unknown");
        return card("CodexPro Full health check", asText(data.root, "Local runtime"), state, stateTone(state),
          metrics([[number(data.passed),"passed"],[number(data.failed),"failed"],[number(data.warned)+number(data.degraded),"warnings"],[number(data.skipped),"skipped"]]) +
          factRows([["Duration", data.duration_ms == null ? "" : data.duration_ms + " ms"],["Security posture",data.security_posture],["Tool mode",data.tool_mode]]) +
          fold("Check details", records(data.checks, c => asText(c.status) + " | " + asText(c.name) + ": " + asText(c.detail)), true));
      }

      function renderDiagnostics(data, surface) {
        if (surface) {
          const missing = toArray(data.missing_tools), unexpected = toArray(data.unexpected_tools);
          const matched = data.matches_expected === true;
          return card("Tool availability", "Effective runtime", matched ? "Matched" : "Review", matched ? "good" : "warn",
            metrics([[toArray(data.registered_tools).length,"registered"],[missing.length,"missing"],[unexpected.length,"unexpected"]]) +
            (missing.length ? fold("Missing tools",list(missing),true) : "") +
            (unexpected.length ? fold("Unexpected tools",list(unexpected),true) : "") +
            fold("Capabilities",records(data.capability_explanations,c => asText(c.id) + " | " + asText(c.state) + ": " + asText(c.reason)),true));
        }
        const state=asText(data.state,"unknown");
        return card("Connection health","MCP transport",state,stateTone(state),
          metrics([[number(data.active_sessions),"retained sessions"],[number(data.responses),"responses"],[number(data.dispatch_failures)+number(data.response_failures),"dispatch / response failures"],[number(data.auth_failures),"auth failures"]]) +
          factRows([["Requests",data.request_arrivals],["Last event",data.last_event_at]]) +
          fold("Capabilities",records(Object.entries(data.capabilities || {}), c => c[0]+": "+c[1]),false));
      }

      function verificationBody(data) {
        const selected=toArray(data.selectedChecks || data.checks).filter(item => item && typeof item === "object"), results=toArray(data.results).filter(item => item && typeof item === "object");
        const passed=results.filter(c => c.ok === true).length;
        const failed=results.filter(c => c.ok === false).length;
        const selectedIds = selected.map(item => item.id).filter(id => typeof id === "string" && id);
        const delivered = new Set(results.filter(item => item.ok === true || item.ok === false).map(item => item.check?.id));
        const unaccounted = new Set([...toArray(data.remainingCheckIds), ...selectedIds.filter(id => !delivered.has(id))]);
        const evidence=data.source_evidence || {};
        const provenance=evidence.current_matches === false || evidence.changed_during_run === true ? "Source changed; results may be stale." : evidence.warning;
        const failures=results.flatMap(c => toArray(c.structured?.failures));
        return metrics([[selected.length,data.executed === false ? "available" : "selected"],[passed,"checks passed"],[failed,"checks failed"],[data.executed === false ? "—" : unaccounted.size,"unaccounted"]]) +
          (verificationBadge(data) === "Incomplete" ? notice("Selected check results are missing or inconsistent; inspect the underlying evidence.", "warn") : "") +
          (provenance ? notice(provenance,"warn") : "") +
          (results.length ? fold("Check outcomes",records(results,c => (c.ok === true ? "Passed" : c.ok === false ? "Failed" : "Unknown") + " | " + asText(c.check?.command) + " | exit " + asText(c.exitCode,"unknown") + " | " + asText(c.durationMs,"?") + " ms"),true) :
            fold("Available / selected checks",records(selected,c => asText(c.command) + " | " + asText(c.id)),true)) +
          (failures.length ? fold("Failure evidence",records(failures,c => [c.file,c.line,c.test,c.message].filter(v=>v!=null&&v!=="").join(" | ")),true) : "") +
          (data.routing?.recommendedExecution ? factRows([["Recommended execution",data.routing.recommendedExecution],["Async tool",data.routing.asyncToolName]]) : "");
      }

      function verificationBadge(data) {
        const results = Array.isArray(data.results) ? data.results : [];
        const selected = Array.isArray(data.selectedChecks) ? data.selectedChecks : [];
        if (data.replayed) return "Replayed";
        if (data.executed === false) return "Not run";
        if (data.ok === false || results.some(item => item?.ok === false)) return "Failed";
        if (!results.length) return "No checks run";
        if (data.complete !== true || toArray(data.remainingCheckIds).length) return "Incomplete";
        if (data.source_evidence?.current_matches === false || data.source_evidence?.changed_during_run === true) return "Stale";
        const ids = selected.map(item => item?.id);
        const returned = results.map(item => item?.check?.id);
        if (!ids.length || ids.some(id => typeof id !== "string" || !id) ||
            new Set(ids).size !== ids.length || new Set(returned).size !== returned.length ||
            ids.length !== returned.length || returned.some(id => !ids.includes(id)) ||
            results.some(item => item?.ok !== true || (item.exitCode !== undefined && item.exitCode !== 0) ||
              item.signal || (item.terminationReason && item.terminationReason !== "normal"))) return "Incomplete";
        if (data.ok !== true) return "Unknown";
        return data.source_evidence?.current_matches === true && data.source_evidence?.changed_during_run === false
          ? "Passed" : "Freshness unknown";
      }

      function renderVerification(data) {
        const badge = verificationBadge(data);
        return card("Verification checks",asText(data.codexpro_title,"Trusted checks"),badge,badge==="Passed"?"good":badge==="Failed"?"bad":"warn",
          verificationBody(data) + (data.replayed ? notice("Existing receipt returned; checks were not repeated.") : ""));
      }

      function renderJob(data) {
        const job=data.job || {}, progress=job.progress || {}, result=job.result || {};
        const state=asText(job.state,"unknown");
        const checkBadge = state === "completed" ? verificationBadge(result) : "";
        const badge = state !== "completed" ? state : checkBadge === "Failed" ? "Checks failed" :
          data.verification_source_current === false ? "Stale results" :
          checkBadge === "Passed" && data.verification_source_current !== true ? "Freshness unknown" : checkBadge;
        const tone = badge === "Checks failed" ? "bad" : state === "completed" ? (badge === "Passed" ? "good" : "warn") : stateTone(state);
        const done=progress.completed, total=progress.total;
        return card("Verification job",asText(job.id || data.job_id,"Job"),badge,tone,
          factRows([["Phase",progress.phase],["Progress",done==null?"":asText(done)+(total==null?"":" / "+total)],["Updated",job.updatedAt],["Message",progress.message]]) +
          (job.error ? notice(job.error,"bad") : "") +
          (data.verification_source_current===false ? notice("Verification no longer matches current source.","warn") : "") +
          (Array.isArray(result.results) ? verificationBody(result) : "") +
          (state==="queued" || state==="running" ? notice("Snapshot only. Use job_status to refresh; completion has not been verified.") : ""));
      }

      function renderOperation(data) {
        const op=data.operation || {}, state=asText(op.state,"unknown");
        const historical=data.found===true && data.workspace_root_identity_current!==true;
        return card("Operation receipt",asText(op.id || data.operation_id,"Operation"),data.found===false?"Not found":historical?"Historical receipt":state,data.found===false||historical?"warn":state==="completed"?"":stateTone(state),
          factRows([["Kind",op.kind],["Started",op.startedAt],["Updated",op.updatedAt],["Note",op.summary?.note],["Exit code",op.summary?.exitCode]]) +
          (historical ? notice(data.workspace_root_identity_current===false?"Recorded directory identity differs from the current workspace. Do not replay.":"Recorded directory identity unknown. Reconcile actual state before any new operation.","warn") : "") +
          (op.error ? notice(typeof op.error==="string"?op.error:op.error.message || "Operation error","bad") : "") +
          (state==="started" ? notice("Operation is not settled. Check its receipt and actual workspace before retrying.","warn") : "") +
          (state==="completed" ? notice("Receipt completed; this is not independent proof that the requested outcome is correct.") : ""));
      }

      function renderPreflight(data) {
        const issues=toArray(data.issues), notices=toArray(data.notices), ok=data.ok===true;
        const describe=i => asText(i.path)+(i.line?":"+i.line:"")+" | "+asText(i.kind)+" | "+asText(i.detail);
        return card("Pre-commit safety scan","Selected paths",ok?"No blocking findings":data.ok===false?"Issues found":"Unknown",ok?"good":data.ok===false?"bad":"warn",
          metrics([[toArray(data.paths).length,"paths"],[issues.length,"blocking findings"],[notices.length,"notices"]]) +
          fold("Blocking findings",records(issues,describe),issues.length>0) +
          (notices.length?fold("Review notices",records(notices,describe),true):"") +
          notice("Bounded scan only; not a guarantee that the repository is secret-free."));
      }

      function renderTestLab(data) {
        const mutations=toArray(data.mutations), baseline=data.baseline || {};
        const detected=mutations.filter(m=>m.status==="detected").length, survived=mutations.filter(m=>m.status==="survived").length;
        const badge=data.mode==="discover"?"Discovery":baseline.status!=="passed"?"Baseline not established":survived?"Survived":mutations.length && detected===mutations.length?"All detected":"Review";
        return card("Counterfactual test lab","Disposable test snapshots",badge,badge==="All detected"?"good":"warn",
          (data.mode==="discover" ? fold("Eligible checks",records(data.checks,c=>asText(c.command)+" | "+asText(c.id)),true) :
          metrics([[asText(baseline.status,"unknown"),"baseline"],[detected,"detected"],[survived,"survived"],[mutations.length-detected-survived,"other"]]) +
          fold("Mutation outcomes",records(mutations,m=>asText(m.path)+" | "+asText(m.status)+": "+asText(m.reason)),true)) +
          (data.note?notice(data.note):""));
      }

      function renderContractLab(data) {
        const scenarios=toArray(data.scenarios);
        return card("Offline contract lab","Synthetic fixtures","Generated","",
          metrics([[scenarios.length,"scenarios"],[asText(data.seed,"unknown"),"seed"]]) +
          fold("Scenarios",records(scenarios,s=>asText(s.name)+" | HTTP "+asText(s.status)+": "+asText(s.expected)),true) +
          notice("Synthetic fixtures, not live endpoint test results.") + (data.note?notice(data.note):""));
      }

      function renderCodexSession(data) {
        const title = asText(data.codexpro_title, "Read Codex Session");
        if (data.error) return card(title, "Codex transcript", "Unavailable", "bad", notice(data.error, "bad"));
        if (!Array.isArray(data.messages)) return card(title, "Codex transcript", "Unavailable", "warn", notice("No transcript page was delivered.", "warn"));
        const session = data.session && typeof data.session === "object" ? data.session : {};
        const messages = data.messages.filter(message => message && typeof message === "object" && typeof message.content === "string");
        const malformedRecords = Number.isSafeInteger(data.malformed_records) && data.malformed_records > 0 ? data.malformed_records : 0;
        const partial = Boolean(data.truncated || malformedRecords || messages.length !== data.messages.length || data.has_more);
        const earlier = data.direction === "tail";
        const next = Number.isSafeInteger(data.next_cursor) && data.next_cursor >= 0 ? data.next_cursor : null;
        const around = data.codexpro_tool === "read_codex_session_around";
        const requestedAnchor = Number.isSafeInteger(data.requested_anchor) ? data.requested_anchor : null;
        const beforeCount = Number.isSafeInteger(data.before_messages) ? data.before_messages : null;
        const afterCount = Number.isSafeInteger(data.after_messages) ? data.after_messages : null;
        const page = messages.map(message => {
          const role = asText(message.role, "Unknown");
          const timestamp = typeof message.ts === "number" ? new Date(message.ts) : null;
          const when = timestamp && Number.isFinite(timestamp.getTime()) ? " · " + timestamp.toISOString() : "";
          return role.charAt(0).toUpperCase() + role.slice(1) + when + "\n\n" + message.content;
        }).join("\n\n");
        copyableText = page;
        const metadata = factRows([
          ["Title", session.title || "(untitled)"],
          ["Session", session.session_id],
          ...(around ? [
            ["Requested anchor", requestedAnchor],
            ["Window", beforeCount !== null && afterCount !== null ? beforeCount + " before · " + afterCount + " after" : null]
          ] : [["Page", data.direction === "tail" ? "Newest to earlier · chronological within page" : data.direction === "head" ? "Earliest to later · chronological within page" : "Search result context · chronological"]]),
          ["Messages", messages.length],
          ...(around ? [] : [
            ["Next cursor", data.has_more && next !== null ? next : null],
            ["Resume cursor", data.resume_cursor]
          ])
        ]);
        const transcript = page
          ? '<div class="code-shell session-transcript"><div class="code-topline"><span>Returned transcript</span><button type="button" class="copy-card-output" data-copy-card-output aria-label="Copy transcript page">Copy page</button></div><pre tabindex="0" aria-label="Transcript messages">' + escapeHtml(page) + '</pre></div>'
          : '<div class="notice session-notice">No transcript messages on this page.</div>';
        const navigation = data.has_more && next !== null
          ? '<div class="notice session-notice">' + (earlier ? "Earlier messages" : "Later messages") + ' available. Request the next page with the same session, direction and filters using cursor <code>' + escapeHtml(next) + '</code>.</div>'
          : "";
        const warning = data.truncated ? '<div class="notice warn session-notice">Transcript bounded by the requested limits; some content may be omitted.</div>' : "";
        const malformed = (messages.length !== data.messages.length ? '<div class="notice warn session-notice">Malformed message entries omitted.</div>' : "") +
          (malformedRecords ? '<div class="notice warn session-notice">' + escapeHtml(malformedRecords + " malformed JSONL record(s) omitted in the scanned range.") + '</div>' : "");
        return card(title, "Read-only local transcript", partial ? "Partial" : "Ready", partial ? "warn" : "good", metadata + transcript + navigation + warning + malformed);
      }

      function renderGeneric(data) {
        const title = asText(data.codexpro_title, "Tool result");
        const preview = JSON.stringify(data, null, 2);
        const partial = data.complete === false || data.truncated === true || data.output_limited === true;
        return card(title, "CodexPro Full", data.ok === false ? "Reported failure" : partial ? "Partial" : "Result",
          data.ok === false ? "bad" : partial ? "warn" : "", codeBlock("Result", preview) +
          (preview.length > 9000 ? notice("Card preview truncated; inspect the retained structured result.") : ""));
      }

      function recoveryNotice() {
        return notice("Execution outcome is not established by this display. Before repeating a mutation, check its operation receipt, job/process identity and actual target state. Retry only when reconciliation shows it is safe.", "warn");
      }

      function renderUnavailable() {
        if (resultDelivered) return;
        fallbackTimer = null;
        copyableText = "";
        root.innerHTML = card("Result unavailable", "CodexPro Full", "Outcome unknown", "warn", notice("No display data received. A missing card does not prove failure or completion.") + recoveryNotice());
      }

      function renderPending() {
        copyableText = "";
        root.innerHTML = card("Preparing result", "CodexPro Full", "Loading", "", '<div class="notice">Loading the tool result…</div>', "pending");
      }

      function render(data) {
        if (!data || typeof data !== "object") return false;
        resultDelivered = true;
        if (fallbackTimer) {
          window.clearTimeout(fallbackTimer);
          fallbackTimer = null;
        }
        copyableText = "";
        const tool = asText(data.codexpro_tool, "");
        if (data.error && tool !== "bash" && tool !== "read_codex_session" && tool !== "read_codex_session_around") {
          root.innerHTML = card(asText(data.codexpro_title, "Tool error"), "Error result", "Error", "bad", '<div class="notice bad">' + escapeHtml(truncate(data.error, 9000)) + '</div>' + recoveryNotice());
        } else if (tool === "open_current_workspace" || tool === "open_workspace" || tool === "workspace_snapshot") root.innerHTML = renderWorkspace(data);
        else if (tool === "inspect_workspace") root.innerHTML = renderWorkspaceAnalysis(data);
        else if (tool === "git_status") root.innerHTML = renderStatus(data);
        else if (tool === "show_changes") root.innerHTML = data.analysis ? renderChangeAnalysis(data) : renderChanges(data);
        else if (tool === "handoff_to_agent" || tool === "handoff_to_codex") root.innerHTML = renderHandoff(data);
        else if (tool === "bash") root.innerHTML = renderBash(data);
        else if (tool === "codexpro_self_test") root.innerHTML = renderSelfTest(data);
        else if (tool === "connection_diagnostics" || tool === "tool_surface_diagnostics") root.innerHTML = renderDiagnostics(data,tool === "tool_surface_diagnostics");
        else if (tool === "run_checks" || tool === "verify_changes") root.innerHTML = renderVerification(data);
        else if (tool === "start_checks" || tool === "start_verification" || tool === "job_status") root.innerHTML = renderJob(data);
        else if (tool === "operation_status") root.innerHTML = renderOperation(data);
        else if (tool === "preflight_changes") root.innerHTML = renderPreflight(data);
        else if (tool === "challenge_tests") root.innerHTML = renderTestLab(data);
        else if (tool === "simulate_contract") root.innerHTML = renderContractLab(data);
        else if (tool === "read_codex_session" || tool === "read_codex_session_around") root.innerHTML = renderCodexSession(data);
        else root.innerHTML = renderGeneric(data);
        return true;
      }

      function renderFromHost(value, explicitResult = false) {
        const data = extractStructuredContent(value);
        if (!data) {
          // An empty notification never overwrites an already rendered valid
          // result: "Result unavailable" is only shown when nothing valid has
          // been delivered at all.
          if (explicitResult && !resultDelivered) {
            if (fallbackTimer) window.clearTimeout(fallbackTimer);
            renderUnavailable();
          }
          return;
        }
        try { render(data); }
        catch {
          copyableText = "";
          root.innerHTML = card("Result display unavailable", "CodexPro Full", "Outcome unknown", "warn", notice("The returned display data could not be rendered. Inspect the underlying tool result.") + recoveryNotice());
        }
      }

      root.addEventListener("click", async (event) => {
        const target = event.target instanceof Element ? event.target.closest("[data-copy-card-output]") : null;
        if (!target || !copyableText) return;
        const state = copyStates.get(target) || { original: target.textContent || "Copy", generation: 0, timer: null };
        copyStates.set(target, state);
        const generation = ++state.generation;
        if (state.timer !== null) window.clearTimeout(state.timer);
        let feedback = "Copied";
        try {
          if (!navigator.clipboard || !navigator.clipboard.writeText) throw new Error("Clipboard unavailable");
          await navigator.clipboard.writeText(copyableText);
        } catch {
          feedback = "Copy unavailable";
        }
        if (generation !== state.generation) return;
        target.textContent = feedback;
        state.timer = window.setTimeout(() => {
          if (generation === state.generation) target.textContent = state.original;
        }, 1400);
      });

      applyHostTheme();
      renderPending();
      fallbackTimer = window.setTimeout(renderUnavailable, 10000);
      // Search the entire host envelope: a placeholder toolOutput object is
      // truthy, but may not contain the result delivered in toolResponseMetadata.
      renderFromHost(window.openai || {});
      window.addEventListener("openai:set_globals", (event) => {
        const globals = event.detail?.globals || window.openai || {};
        applyHostTheme(globals);
        renderFromHost(globals);
      });
      let handshakeFallback = 0;
      window.addEventListener("message", (event) => {
        if (!host || event.source !== host) return;
        const message = event.data || {};
        // Accept any id form and either a result or an error: hosts have been
        // observed answering with string ids and rejecting the negotiated
        // protocolVersion while still requiring the initialized notification.
        if (message.jsonrpc === "2.0" && message.id !== undefined && message.id !== null && String(message.id) === "1" && !initialized) {
          initialized = true;
          try { applyHostTheme(message.result?.hostContext || {}); } catch { /* a theme failure must not skip the handshake */ }
          try { host.postMessage({ jsonrpc: "2.0", method: "ui/notifications/initialized" }, "*"); } catch { /* a failed post must not break rendering */ }
          reportHeight();
          if (handshakeFallback) { window.clearTimeout(handshakeFallback); handshakeFallback = 0; }
          return;
        }
        if (message.jsonrpc === "2.0" && initialized && message.method === "ui/notifications/host-context-changed") {
          applyHostTheme(message.params || {});
        }
        // Tool results are accepted regardless of handshake state: a host may
        // deliver the result before the initialize response arrives.
        if ((message.jsonrpc === "2.0" && message.method === "ui/notifications/tool-result") ||
            (message.jsonrpc === undefined && (message.type === "ui/notifications/tool-result" || message.method === "ui/notifications/tool-result"))) {
          renderFromHost(message.params || message.data || message, true);
        }
      });
      if (host && host !== window) {
        host.postMessage({ jsonrpc: "2.0", id: 1, method: "ui/initialize",
          params: { appInfo: { name: "CodexPro Full Tool Card", version: "14.0.0" },
            appCapabilities: {}, protocolVersion: "2026-01-26" } }, "*");
        // Hosts have been observed never answering ui/initialize while keeping
        // the iframe hidden until ui/notifications/initialized arrives (the
        // ext-apps #671 deadlock). Never gate rendering on the response: send
        // it unconditionally after a short grace period.
        handshakeFallback = window.setTimeout(() => {
          handshakeFallback = 0;
          if (initialized) return;
          initialized = true;
          try { host.postMessage({ jsonrpc: "2.0", method: "ui/notifications/initialized" }, "*"); } catch { /* ignore */ }
          reportHeight();
        }, 1500);
      }
      } catch (error) {
        renderFatal(error && error.message);
      }
    })();
  </script>
</body>
</html>`;
