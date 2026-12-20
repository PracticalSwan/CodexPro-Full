import assert from "node:assert/strict";
import { toolCardWidgetHtml } from "../dist/toolCardWidget.js";

const scripts = [...toolCardWidgetHtml.matchAll(/<script>([\s\S]*?)<\/script>/g)];
const widgetScript = scripts.at(-1)?.[1];
if (!widgetScript) throw new Error("tool-card widget script missing");

class FakeElement {
  constructor() {
    this.innerHTML = "";
    this.textContent = "";
    this.listeners = new Map();
  }

  addEventListener(name, listener) {
    this.listeners.set(name, listener);
  }

  closest(selector) {
    return selector === "[data-copy-card-output]" ? this : null;
  }
}

function mount(openai = {}, hostOverride = null) {
  const root = new FakeElement();
  const timers = [];
  const listeners = new Map();
  const document = {
    documentElement: { dataset: {} },
    getElementById(id) {
      return id === "root" ? root : null;
    }
  };
  const sent = [];
  const host = hostOverride || { postMessage(message) { sent.push(message); } };
  const window = {
    parent: host,
    openai,
    setTimeout(callback, delay) {
      timers.push({ callback, delay });
      return timers.length;
    },
    clearTimeout() {},
    addEventListener(name, listener) {
      listeners.set(name, listener);
    }
  };
  let copied = "";
  const navigator = {
    clipboard: {
      async writeText(value) {
        copied = value;
      }
    }
  };
  new Function("window", "document", "navigator", "Element", widgetScript)(window, document, navigator, FakeElement);
  return {
    root,
    timers,
    listeners,
    document,
    copied: () => copied,
    sent, host
  };
}

const bashPayload = {
  codexpro_tool: "bash",
  command: "npm run check",
  cwd: "/tmp/workspace",
  exitCode: 0,
  durationMs: 437,
  stdout: "✓ checks passed",
  stderr: ""
};

const nested = mount({
  theme: "light",
  toolOutput: { result: { payload: { structuredContent: bashPayload } } }
});
assert.match(nested.root.innerHTML, /Command completed/);
assert.match(nested.root.innerHTML, /npm run check/);
assert.match(nested.root.innerHTML, /Exit 0/);
assert.equal(nested.document.documentElement.dataset.theme, "light");

const copyButton = new FakeElement();
await nested.root.listeners.get("click")({ target: copyButton });
assert.match(nested.copied(), /\$ npm run check/);
assert.equal(copyButton.textContent, "Copied");
await nested.root.listeners.get("click")({ target: copyButton });
const resets = nested.timers.filter(timer=>timer.delay===1400);
resets[0].callback();
assert.equal(copyButton.textContent,"Copied");
resets.at(-1).callback();
assert.equal(copyButton.textContent,"Copy");


const delayed = mount();
assert.match(delayed.root.innerHTML, /Preparing result/);
delayed.listeners.get("openai:set_globals")({
  detail: {
    globals: {
      theme: "dark",
      mcp_tool_result: {
        structuredContent: {
          codexpro_tool: "open_workspace",
          root: "/tmp/workspace",
          agents_loaded: true,
          tool_mode: "standard",
          write_mode: "handoff",
          bash_mode: "safe",
          git_status: "working tree clean"
        }
      }
    }
  }
});
assert.match(delayed.root.innerHTML, /Connected workspace/);
assert.equal(delayed.document.documentElement.dataset.theme, "dark");

const unavailable = mount();
// Two fallback timers now: the 10 s "result unavailable" renderer and the
// 1.5 s ui/initialize handshake fallback that keeps Claude's hidden iframe
// from deadlocking (ext-apps #671).
assert.equal(unavailable.timers.length, 2);
unavailable.timers[0].callback();
assert.match(unavailable.root.innerHTML, /Result unavailable/);
assert.match(unavailable.root.innerHTML, /Outcome unknown/);
assert.match(unavailable.root.innerHTML, /receipt/i);
assert.doesNotMatch(unavailable.root.innerHTML, /tool finished|try the action once more/i);
unavailable.listeners.get("openai:set_globals")({detail:{globals:{toolOutput:bashPayload}}});
assert.match(unavailable.root.innerHTML,/npm run check/);
unavailable.timers[0].callback(); // a stale fallback must not replace delivered evidence
assert.match(unavailable.root.innerHTML,/npm run check/);

for (const payload of [
  {codexpro_tool:"unknown_tool",codexpro_title:"Fixture",ok:false},
  {codexpro_tool:"git_status"},
  {codexpro_tool:"show_changes"},
  {codexpro_tool:"open_workspace"},
  {codexpro_tool:"verify_changes",complete:true,ok:true,selectedChecks:[{id:"a"},{id:"b"}],results:[{ok:true,check:{id:"a"}}]},
  {codexpro_tool:"verify_changes",complete:true,ok:true,selectedChecks:[{id:"a"}],results:[null]},
  {codexpro_tool:"verify_changes",complete:true,ok:true,selectedChecks:[{id:"a"},{id:"b"}],results:[{ok:true,check:{id:"a"}},{ok:true,check:{id:"a"}}]}
]) {
  const fixture=mount({toolOutput:payload});
  assert.doesNotMatch(fixture.root.innerHTML,/badge good|Ready to work|Working tree is clean|No changes detected/,payload.codexpro_tool);
}
const verifiedResult = {
  codexpro_tool:"verify_changes",complete:true,ok:true,
  selectedChecks:[{id:"check_fixture",command:"npm test"}],
  results:[{check:{id:"check_fixture",command:"npm test"},ok:true,exitCode:0}],
  remainingCheckIds:[],source_evidence:{current_matches:true,changed_during_run:false}
};
assert.match(mount({toolOutput:verifiedResult}).root.innerHTML,/badge good[^>]*>Passed/);
const missingEvidence=mount({toolOutput:{...verifiedResult,selectedChecks:[...verifiedResult.selectedChecks,{id:"missing"}]}});
assert.ok(missingEvidence.root.innerHTML.includes('metric-value">1</div><div class="metric-label">unaccounted'));
assert.doesNotMatch(mount({toolOutput:{...verifiedResult,results:[{...verifiedResult.results[0],exitCode:7}]}}).root.innerHTML,/badge good/);
assert.match(mount({toolOutput:{...verifiedResult,source_evidence:{current_matches:null,changed_during_run:null}}}).root.innerHTML,/Freshness unknown/);
assert.match(mount({toolOutput:{...verifiedResult,remainingCheckIds:["missing"]}}).root.innerHTML,/Incomplete/);
assert.match(mount({toolOutput:{...verifiedResult,results:[{...verifiedResult.results[0],ok:false}]}}).root.innerHTML,/Failed/);
assert.match(mount({toolOutput:{codexpro_tool:"job_status",job:{state:"completed",result:verifiedResult},verification_source_current:null}}).root.innerHTML,/Freshness unknown/);
assert.match(mount({toolOutput:{codexpro_tool:"job_status",job:{state:"completed",result:verifiedResult},verification_source_current:true}}).root.innerHTML,/badge good[^>]*>Passed/);
assert.match(mount({toolOutput:{codexpro_tool:"open_workspace",root:"fixture",instructions_complete:false}}).root.innerHTML,/Instructions incomplete/);
const supersededWorkspace=mount({toolOutput:{codexpro_tool:"open_workspace",root:"fixture",workspace_id:"ws_fixture_a",selected_workspace_id:"ws_fixture_b",selection_applied:false,instructions_complete:true}});
assert.match(supersededWorkspace.root.innerHTML,/Superseded/);
assert.match(supersededWorkspace.root.innerHTML,/ws_fixture_a/);
assert.doesNotMatch(supersededWorkspace.root.innerHTML,/badge good/);
assert.match(mount({toolOutput:{codexpro_tool:"open_current_workspace",root:"fixture",workspace_id:"ws_fixture_a",selected_workspace_id:"ws_fixture_a",selection_applied:true}}).root.innerHTML,/Selected for this MCP session/);
assert.match(mount({toolOutput:{codexpro_tool:"inspect_workspace",complete:false}}).root.innerHTML,/badge warn[^>]*>Partial/);
assert.doesNotMatch(mount({toolOutput:{...bashPayload,exitCode:""}}).root.innerHTML,/Exit 0/);
const generic = mount({toolOutput:{codexpro_tool:"goal_status",goal:{state:"running"}}});
assert.match(generic.root.innerHTML,/badge [^>]*>Result/);
assert.doesNotMatch(generic.root.innerHTML,/badge good/);
const untaggedError=mount({toolOutput:{isError:true,content:[{type:"text",text:"Fixture delivery error"}]}});
assert.match(untaggedError.root.innerHTML,/Fixture delivery error/);
assert.doesNotMatch(untaggedError.root.innerHTML,/badge good/);


const standard = mount();
assert.equal(standard.sent[0].method, "ui/initialize");
const message = standard.listeners.get("message");
message({ source: {}, data: { jsonrpc: "2.0", id: 1, result: { protocolVersion: "2026-01-26" } } });
assert.equal(standard.sent.length, 1);
message({ source: standard.host, data: { jsonrpc: "2.0", id: 1, result: { protocolVersion: "2026-01-26", hostContext: { theme: "dark" } } } });
assert.equal(standard.sent[1].method, "ui/notifications/initialized");
message({ source: standard.host, data: { jsonrpc: "2.0", method: "ui/notifications/tool-result", params: { structuredContent: bashPayload } } });
assert.match(standard.root.innerHTML, /Command completed/);
assert.equal(standard.document.documentElement.dataset.theme, "dark");
message({ source: standard.host, data: { jsonrpc: "2.0", method: "ui/notifications/host-context-changed", params: { theme: "light" } } });
assert.equal(standard.document.documentElement.dataset.theme, "light");
const beforeDuplicate = standard.sent.length;
message({source:standard.host,data:{jsonrpc:"2.0",id:1,result:{protocolVersion:"2026-01-26"}}});
assert.equal(standard.sent.length,beforeDuplicate);
message({source:standard.host,data:{jsonrpc:"2.0",method:"ui/notifications/tool-result",params:{isError:true,structuredContent:{codexpro_tool:"bash",error:"Late fixture error"}}}});
assert.match(standard.root.innerHTML,/Late fixture error/);
assert.doesNotMatch(standard.root.innerHTML,/Command completed/);
standard.listeners.get("openai:set_globals")({detail:{globals:{theme:"dark"}}});
assert.match(standard.root.innerHTML,/Late fixture error/);
message({source:standard.host,data:{jsonrpc:"2.0",method:"ui/notifications/tool-result",params:{structuredContent:{}}}});
// An empty notification must never overwrite an already rendered result
// (2026-12-14 contract: "Result unavailable" only before any valid delivery).
assert.match(standard.root.innerHTML,/Late fixture error/,"an empty notification must not replace a rendered card");
assert.doesNotMatch(standard.root.innerHTML,/Outcome unknown/);


const cardCases = [
  [{codexpro_tool:"codexpro_self_test",health:"pass",passed:15,failed:0,checks:[{name:"auth",status:"pass",detail:"configured"}]}, /CodexPro Full health check/, /15/],
  [{codexpro_tool:"connection_diagnostics",state:"degraded",auth_failures:2}, /Connection health/, /auth failures/],
  [{codexpro_tool:"tool_surface_diagnostics",matches_expected:false,missing_tools:["read"]}, /Tool availability/, /Missing tools/],
  [{codexpro_tool:"run_checks",executed:false,checks:[{id:"check_1",command:"npm test"}]}, /Not run/, /npm test/],
  [{codexpro_tool:"verify_changes",complete:true,ok:true,results:[]}, /No checks run/, /Verification checks/],
  [{codexpro_tool:"verify_changes",complete:true,ok:true,source_evidence:{current_matches:false},results:[{ok:true,check:{command:"npm test"}}]}, /Stale/, /Source changed/],
  [{codexpro_tool:"verify_changes",complete:true,ok:false,results:[{ok:false,check:{command:"npm test"},structured:{failures:[{message:"<script>bad</script>"}]}}]}, /Failure evidence/, /&lt;script&gt;bad/],
  [{codexpro_tool:"start_checks",job:{id:"job_1",state:"queued"}}, /Verification job/, /completion has not been verified/],
  [{codexpro_tool:"start_verification",job:{state:"running",progress:{completed:1,total:3}}}, /1 \/ 3/, /running/],
  [{codexpro_tool:"job_status",job:{state:"completed",result:{ok:false}}}, /Checks failed/, /Verification job/],
  [{codexpro_tool:"operation_status",found:true,operation:{id:"op_1",state:"started"}}, /not settled/, /Operation receipt/],
  [{codexpro_tool:"operation_status",found:true,workspace_root_identity_current:false,operation:{id:"op_2",state:"completed"}}, /Historical receipt/, /directory identity differs/],
  [{codexpro_tool:"operation_status",found:true,workspace_root_identity_current:null,operation:{id:"op_3",state:"completed"}}, /Historical receipt/, /identity unknown/],
  [{codexpro_tool:"preflight_changes",ok:false,paths:["a"],issues:[{path:"a",kind:"secret",detail:"value withheld"}]}, /Issues found/, /value withheld/],
  [{codexpro_tool:"challenge_tests",mode:"experiment",baseline:{status:"inconclusive"},mutations:[{path:"a",status:"not_run"}]}, /Baseline not established/, /not_run/],
  [{codexpro_tool:"simulate_contract",seed:1,scenarios:[{name:"rate limited",status:429,expected:"retry"}]}, /Offline contract lab/, /HTTP 429/]
];
for (const [payload,first,second] of cardCases) {
  const mounted=mount({toolOutput:{structuredContent:payload}});
  assert.match(mounted.root.innerHTML,first,payload.codexpro_tool);
  assert.match(mounted.root.innerHTML,second,payload.codexpro_tool);
  assert.doesNotMatch(mounted.root.innerHTML, /<script>bad/);
}

// Tagged MCP errors must never appear as successful work or a clean repository.
for (const tool of ['open_workspace','git_status','show_changes','job_status','operation_status','simulate_contract','unknown_tool']) {
  const result=mount({toolOutput:{structuredContent:{codexpro_tool:tool,codexpro_title:'Fixture tool',error:'<denied> fixture'}}});
  assert.match(result.root.innerHTML,/badge bad[^>]*>Error<\/span>/,tool);
  assert.match(result.root.innerHTML,/&lt;denied&gt; fixture/,tool);
  assert.doesNotMatch(result.root.innerHTML,/Ready to work|Working tree is clean/,tool);
}

// A placeholder toolOutput must not mask the canonical MCP envelope.
const placeholder = mount({toolOutput:{},toolResponseMetadata:{call_tool_result:{structuredContent:bashPayload}}});
assert.match(placeholder.root.innerHTML,/npm run check/);
const partial = mount();
partial.listeners.get("openai:set_globals")({detail:{globals:{toolOutput:{},toolResponseMetadata:{mcp_tool_result:{structuredContent:bashPayload}}}}});
assert.match(partial.root.innerHTML,/npm run check/);
const compact = mount({toolOutput:{...bashPayload,transcript_effective:"compact",stdout:"fixture-hidden-output"}});
assert.match(compact.root.innerHTML,/Compact/);
assert.doesNotMatch(compact.root.innerHTML,/fixture-hidden-output/);
const failure = mount({toolOutput:{...bashPayload,transcript_effective:"full",exitCode:7,terminationReason:"timeout",truncated:true,stderr:"fixture-error"}});
assert.match(failure.root.innerHTML,/timeout/);
assert.match(failure.root.innerHTML,/truncated/);
assert.match(failure.root.innerHTML,/fixture-error/);
const replay = mount({toolOutput:{codexpro_tool:"bash",replayed:true,operation:{id:"op_fixture",state:"completed"}}});
assert.match(replay.root.innerHTML,/not repeated/);
assert.doesNotMatch(replay.root.innerHTML,/Command needs attention/);
const err = mount({toolOutput:{codexpro_tool:"bash",error:"fixture command rejected"}});
assert.match(err.root.innerHTML,/fixture command rejected/);
const sessionPage = {
  codexpro_tool: "read_codex_session",
  codexpro_title: "Read Codex Session",
  session: { session_id: "fixture-session", title: "Session reader fixture" },
  messages: [
    { role: "user", content: "Inspect <script>fixture</script>", ts: 1790000000000 },
    { role: "assistant", content: "Long transcript " + "x".repeat(12000) + "\nEND OF RETURNED PAGE" }
  ],
  message_count: 2, direction: "tail", truncated: true,
  cursor: 42000, next_cursor: 17000, resume_cursor: 42000, has_more: true
};
const transcriptCard = mount({toolOutput:{structuredContent:sessionPage}});
assert.match(transcriptCard.root.innerHTML, /Session reader fixture/);
assert.match(transcriptCard.root.innerHTML, /Earlier messages/);
assert.match(transcriptCard.root.innerHTML, /17000/);
assert.match(transcriptCard.root.innerHTML, /END OF RETURNED PAGE/);
assert.match(transcriptCard.root.innerHTML, /&lt;script&gt;fixture/);
assert.doesNotMatch(transcriptCard.root.innerHTML, /<script>fixture/);
assert.doesNotMatch(transcriptCard.root.innerHTML, /&quot;messages&quot;/);
const transcriptCopy = new FakeElement();
await transcriptCard.root.listeners.get("click")({target:transcriptCopy});
assert.match(transcriptCard.copied(), /END OF RETURNED PAGE/);
const emptyTranscript = mount({toolOutput:{...sessionPage,messages:[],message_count:0,has_more:false,truncated:false,next_cursor:null}});
assert.match(emptyTranscript.root.innerHTML, /No transcript messages/);
const corruptTranscript=mount({toolOutput:{...sessionPage,messages:[],message_count:0,has_more:false,truncated:false,malformed_records:1}});
assert.match(corruptTranscript.root.innerHTML,/1 malformed JSONL record/);
assert.match(corruptTranscript.root.innerHTML,/badge warn[^>]*>Partial/);

const missingTranscript = mount({toolOutput:{codexpro_tool:"read_codex_session",error:"Fixture session not found"}});
assert.match(missingTranscript.root.innerHTML, /Fixture session not found/);
assert.match(missingTranscript.root.innerHTML, /Unavailable/);
const headTranscript = mount({toolOutput:{...sessionPage,direction:"head"}});
assert.match(headTranscript.root.innerHTML, /Later messages/);
const malformedTranscript = mount({toolOutput:{...sessionPage,messages:[null,{role:"user",content:"Valid",ts:1e30}]}});
assert.match(malformedTranscript.root.innerHTML, /Malformed message entries omitted/);
assert.match(malformedTranscript.root.innerHTML, /Valid/);
const aroundTranscript = mount({toolOutput:{...sessionPage,codexpro_tool:"read_codex_session_around",direction:undefined,has_more:undefined,next_cursor:undefined}});
// The around tool has no pager: direction, next-cursor and resume rows must not apply to it.
assert.doesNotMatch(aroundTranscript.root.innerHTML, /Search result context|Next cursor|Resume cursor|undefined/);

// Truthful changes card: the files metric states the true total and the list discloses its own cap.
const manyChanges = mount({toolOutput:{structuredContent:{
  codexpro_tool:"show_changes",codexpro_title:"Show Changes",changed:true,
  changed_files:Array.from({length:25},(unused,index)=>"changed_"+index+".txt"),
  additions:3,deletions:1
}}});
assert.match(manyChanges.root.innerHTML,/metric-value">25<\/div><div class="metric-label">files/,"changes metric shows the capped count as the total");
assert.match(manyChanges.root.innerHTML,/\+7 more not shown/,"changes list hides overflow silently");
assert.equal((manyChanges.root.innerHTML.match(/<li><span>/g)||[]).length,18,"changes list is unbounded");
const manyStatusFiles = mount({toolOutput:{structuredContent:{
  codexpro_tool:"git_status",status:"## fixture",changed:true,
  changed_files:Array.from({length:25},(unused,index)=>"status_"+index+".txt")
}}});
assert.match(manyStatusFiles.root.innerHTML,/\+5 more not shown/,"git status list hides overflow silently");
assert.equal((manyStatusFiles.root.innerHTML.match(/<li><span>/g)||[]).length,20,"git status list is unbounded");

// A failed git status must not be badged as real workspace changes.
const failedWorkspaceStatus = mount({toolOutput:{structuredContent:{
  codexpro_tool:"open_workspace",root:"fixture-root",selection_applied:true,
  git_status:"git unavailable or failed: fatal: unable to read tree object"
}}});
assert.doesNotMatch(failedWorkspaceStatus.root.innerHTML,/badge warn[^>]*>Changes/,"failed git status badged as Changes");
assert.match(failedWorkspaceStatus.root.innerHTML,/badge bad[^>]*>Status unavailable/,"failed git status not distinguished");
assert.match(failedWorkspaceStatus.root.innerHTML,/fatal: unable to read tree object/);
const realWorkspaceChanges = mount({toolOutput:{structuredContent:{
  codexpro_tool:"open_workspace",root:"fixture-root",selection_applied:true,
  git_status:"## main\n M edited.txt"
}}});
assert.match(realWorkspaceChanges.root.innerHTML,/badge warn[^>]*>Changes/,"real workspace changes lost the Changes badge");

// The around-tool card must show the requested anchor and window, not pager rows.
const aroundPage = {
  codexpro_tool:"read_codex_session_around",codexpro_title:"Read Codex Session Around",
  session:{session_id:"fixture-around",title:"Around fixture"},
  messages:[{role:"user",content:"Around fixture message",ts:1790000000000}],
  truncated:false,malformed_records:0,anchor:7,source_size_bytes:4096,
  requested_anchor:9,before_messages:3,after_messages:5
};
const aroundCard = mount({toolOutput:{structuredContent:aroundPage}});
assert.match(aroundCard.root.innerHTML,/Requested anchor/,"around card drops the requested anchor");
assert.match(aroundCard.root.innerHTML,/dd>9<\/dd>/,"around card drops the requested anchor value");
assert.match(aroundCard.root.innerHTML,/3 before · 5 after/,"around card drops the requested window");
assert.doesNotMatch(aroundCard.root.innerHTML,/Page<|Next cursor|Resume cursor|undefined/,"around card keeps pager rows");
const aroundFallback = mount({toolOutput:{structuredContent:{...aroundPage,requested_anchor:undefined,before_messages:undefined,after_messages:undefined}}});
assert.doesNotMatch(aroundFallback.root.innerHTML,/Requested anchor|Window|Page<|undefined/,"around fallback prints placeholders");
assert.match(aroundFallback.root.innerHTML,/Around fixture message/);

// A checkpoint hit must say what was and was not read instead of a bare +0 / -0.
const checkpointHit = mount({toolOutput:{structuredContent:{
  codexpro_tool:"show_changes",codexpro_title:"Show Changes",changed:true,
  review_checkpoint_hit:true,review_checkpoint_scope:"mcp_session",
  changed_files:["carry_over.txt"],additions:0,deletions:0
}}});
assert.match(checkpointHit.root.innerHTML,/Review checkpoint hit/,"checkpoint hit reads as no changes");
assert.match(checkpointHit.root.innerHTML,/not recomputed/,"checkpoint note misses what was not read");
assert.doesNotMatch(checkpointHit.root.innerHTML,/badge good/);
const freshChanges = mount({toolOutput:{structuredContent:{
  codexpro_tool:"show_changes",changed:true,changed_files:["fresh.txt"],additions:2,deletions:0
}}});
assert.doesNotMatch(freshChanges.root.innerHTML,/Review checkpoint hit/,"fresh changes flagged as a checkpoint hit");

// --- Card UX/accessibility CSS contract: spacing scale, narrow-surface behavior,
// focus visibility, touch targets, contrast, and decorative-label hygiene. ---
const cardStyle = toolCardWidgetHtml.match(/<style>([\s\S]*?)<\/style>/)?.[1];
if (!cardStyle) throw new Error("tool-card widget style block missing");

// Sections share one 4/8/12px spacing scale; the 14px outer horizontal padding is unchanged.
assert.match(cardStyle, /--sp-1: 4px;[\s\S]*--sp-2: 8px;[\s\S]*--sp-3: 12px;/, "spacing tokens missing");
assert.match(cardStyle, /\.head \{[^}]*gap: var\(--sp-2\);[^}]*padding: var\(--sp-3\) 14px;/, "head spacing off the scale");
assert.match(cardStyle, /\.body \{ padding: var\(--sp-3\) 14px; \}/, "body spacing off the scale");
assert.match(cardStyle, /\.summary \{ margin: 0 0 var\(--sp-3\);/, "summary rhythm off the scale");
assert.match(cardStyle, /\.metrics \{[^}]*gap: var\(--sp-2\);[^}]*margin: 0 0 var\(--sp-3\);/, "metrics spacing off the scale");
assert.match(cardStyle, /\.metric \{[^}]*padding: var\(--sp-2\) var\(--sp-3\);/, "metric padding off the scale");
assert.match(cardStyle, /\.facts \{[^}]*gap: var\(--sp-2\) var\(--sp-3\);/, "facts spacing off the scale");
assert.match(cardStyle, /\.chips \{[^}]*gap: var\(--sp-2\);/, "chips spacing off the scale");
assert.match(cardStyle, /\.chip \{[^}]*padding: var\(--sp-1\) var\(--sp-2\);/, "chip padding off the scale");
assert.match(cardStyle, /\.list \{[^}]*gap: var\(--sp-2\);/, "list spacing off the scale");
assert.match(cardStyle, /\.list li \{[^}]*gap: var\(--sp-2\);/, "list item spacing off the scale");
assert.match(cardStyle, /\.notice \{[^}]*padding: var\(--sp-2\) var\(--sp-3\);/, "notice padding off the scale");
assert.match(cardStyle, /details\.fold \{ margin-top: var\(--sp-3\);/, "fold rhythm off the scale");
assert.match(cardStyle, /\.fold-content \{ padding: 0 0 var\(--sp-1\); \}/, "fold-content padding off the scale");
assert.match(cardStyle, /\.copy-card-output \{[^}]*padding: var\(--sp-1\) var\(--sp-2\);/, "copy button padding off the scale");
assert.match(cardStyle, /pre \{[^}]*padding: var\(--sp-2\) var\(--sp-3\);/, "code padding off the scale");
for (const legacy of ["13px 14px 14px", "12px 14px;", "10px 11px", "9px 10px", "7px 12px", "4px 7px", "4px 6px", "0 8px 0 10px", "0 0 3px", "gap: 6px", "gap: 7px 12px", "gap: 10px", "margin: 0 0 12px", "margin-top: 10px", "margin-top: 12px", "padding: 10px;"]) {
  assert.doesNotMatch(cardStyle, new RegExp(legacy.replaceAll(" ", "\\s+")), `off-scale spacing remains: ${legacy}`);
}

// Narrow surface (~360-390px): metrics collapse to two columns, the topline wraps,
// code keeps its scroll affordance, and the copy button grows its touch target.
assert.match(cardStyle, /@media \(max-width: 420px\) \{[\s\S]*?\.metrics \{ grid-template-columns: repeat\(2, minmax\(0, 1fr\)\); \}/, "narrow metrics do not collapse to two columns");
assert.match(cardStyle, /@media \(max-width: 420px\) \{[\s\S]*?\.copy-card-output \{ min-height: 36px; \}/, "narrow copy-button touch target missing");
assert.match(cardStyle, /\.code-topline \{[^}]*gap: var\(--sp-2\);[^}]*flex-wrap: wrap;/, "code topline cannot wrap on narrow surfaces");
assert.match(cardStyle, /pre \{[^}]*overflow: auto;/, "code block lost its scroll affordance");

// Focus must stay visible (no suppressed outlines) on every interactive control,
// and the copy button must clear the 24px touch-target minimum at any width.
assert.doesNotMatch(cardStyle, /outline: none/, "a focus outline is suppressed");
assert.match(cardStyle, /\.copy-card-output:focus-visible, details\.fold summary:focus-visible \{ outline: 2px solid var\(--ink\); outline-offset: 2px; \}/, "focus ring missing");
assert.match(cardStyle, /\.copy-card-output \{[^}]*min-height: 28px;/, "copy button below the 24px touch-target minimum");

// Muted text must clear 4.5:1 on light surfaces including the code topline (#f1f1f3);
// the dark muted tone already clears it on every dark surface.
assert.match(cardStyle, /--muted: #66667a;/, "light muted text contrast below 4.5:1 on the code topline");
assert.match(cardStyle, /--muted: #b4b4bf;/, "dark muted tone lost");

// Decorative icon stays hidden from assistive tech; the fold chevron is presentational
// (alternative-text content with a plain-content fallback for older engines) and every
// scrollable code block is keyboard-reachable.
assert.match(toolCardWidgetHtml, /aria-hidden="true">›_</, "tool icon not hidden from assistive tech");
assert.match(cardStyle, /content: "⌄" \/ "";[\s\S]*content: "⌃" \/ "";/, "fold chevron not marked presentational");
assert.ok((toolCardWidgetHtml.match(/<pre tabindex="0"/g) ?? []).length >= 2, "scrollable code blocks are not keyboard-focusable");

// Lifecycle regressions (2026-12-14): early results, empty notifications,
// initialization failures and non-Git workspaces.
const earlyResult = mount();
assert.match(earlyResult.root.innerHTML, /Preparing result/);
// A result arriving BEFORE the initialize response must render, not be dropped.
earlyResult.listeners.get("message")({ source: earlyResult.host, data: { jsonrpc: "2.0", method: "ui/notifications/tool-result", params: { structuredContent: bashPayload } } });
assert.match(earlyResult.root.innerHTML, /Command completed/, "an early tool result must render before handshake completion");

// A later EMPTY notification must never overwrite a rendered valid result.
const deliverThenEmpty = mount({ toolOutput: bashPayload });
assert.match(deliverThenEmpty.root.innerHTML, /Command completed/);
deliverThenEmpty.listeners.get("message")({ source: deliverThenEmpty.host, data: { jsonrpc: "2.0", method: "ui/notifications/tool-result", params: {} } });
assert.match(deliverThenEmpty.root.innerHTML, /Command completed/, "an empty notification must not replace a rendered card");
assert.doesNotMatch(deliverThenEmpty.root.innerHTML, /Result unavailable/);

// An initialization failure (host bridge throwing at init) must leave a
// visible error card with recovery guidance, never a blank surface.
const bridgingHost = {
  postMessage() { throw new Error("host bridge unavailable"); }
};
const initFailure = mount({}, bridgingHost);
assert.match(initFailure.root.innerHTML, /Widget error/, "an initialization failure must leave a visible error card");
assert.match(initFailure.root.innerHTML, /host bridge unavailable/, "the error card should carry the failure detail");
assert.doesNotMatch(initFailure.root.innerHTML, /Preparing result/, "the blank pending surface must be replaced by the error card");

// An ordinary non-Git workspace is reported honestly, not as a status failure.
const nonGitWorkspace = mount({ toolOutput: { codexpro_tool: "open_workspace", root: "/tmp/academic", workspace_id: "ws_fixture", selection_applied: true, git_status: "fatal: not a git repository (or any of the parent directories): .git" } });
assert.match(nonGitWorkspace.root.innerHTML, /No Git repository/, "a non-Git workspace must show an honest neutral badge");
assert.doesNotMatch(nonGitWorkspace.root.innerHTML, /Status unavailable/, "a non-Git workspace must not be presented as a status failure");
// A genuine Git failure keeps the failure badge.
const gitFailure = mount({ toolOutput: { codexpro_tool: "open_workspace", root: "/tmp/academic", workspace_id: "ws_fixture", selection_applied: true, git_status: "fatal: unable to access 'https://example.invalid/repo.git/': fixture failure" } });
assert.match(gitFailure.root.innerHTML, /Status unavailable/, "a genuine git failure keeps the failure badge");

// A VALID status that merely CONTAINS the phrase (a tracked file named
// "not a git repository.txt") must not be classified as a non-Git workspace.
const phraseStatus = " M docs/not a git repository.txt" + "\n" + "?? notes/not a git repository.txt";
const phraseInFilename = mount({ toolOutput: { codexpro_tool: "open_workspace", root: "/tmp/academic", workspace_id: "ws_fixture", selection_applied: true, git_status: phraseStatus } });
assert.doesNotMatch(phraseInFilename.root.innerHTML, /No Git repository/, "a valid status containing the phrase must not read as a non-Git workspace");
assert.match(phraseInFilename.root.innerHTML, /Changes/, "the valid status with the phrase must still read as changes");
// Empty or missing Git status must be badged as an evidence gap, not plain Ready.
const gapBadge = mount({ toolOutput: { codexpro_tool: "open_workspace", root: "/tmp/academic", workspace_id: "ws_fixture", selection_applied: true, git_status: "" } });
assert.match(gapBadge.root.innerHTML, /Git evidence unavailable/, "missing Git evidence must be badged distinctly");
assert.doesNotMatch(gapBadge.root.innerHTML, /badge good[^>]*>Ready</, "plain Ready must not hide the missing Git evidence");
// The static HTML fallback keeps the card non-blank if the script never executes.
assert.doesNotMatch(toolCardWidgetHtml, /<main id="root" aria-live="polite"><\/main>/, "the initial widget root must not be empty");
assert.match(toolCardWidgetHtml, /CodexPro Full tool result/, "the static fallback must describe the card and point at the text result");
assert.match(toolCardWidgetHtml, /<noscript>/, "a script-unavailable notice must be present");

console.log("✓ widget smoke test passed");
