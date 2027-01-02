// Shared launcher output redaction, extracted from codexpro.mjs so the
// chunk-boundary behavior can be regression-tested directly. Redaction must
// see whole logical lines: applying the patterns to each raw stream chunk
// lets a credential whose bytes straddle a chunk boundary escape redaction,
// because neither chunk alone contains a complete credential-shaped literal.
// The launcher process is not importable (it runs main() unconditionally),
// so the helpers live in this plain module instead.

export function redactForLog(value) {
  return String(value)
    .replace(/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]{8,})?/g, '[REDACTED_SECRET]')
    .replace(/\bsk-[A-Za-z0-9_-]{10,}\b/g, '[REDACTED_SECRET]')
    .replace(/\b(?:sk-ant-[A-Za-z0-9_-]{10,}|gh[opsru]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|npm_[A-Za-z0-9_-]{20,})\b/g, '[REDACTED_SECRET]')
    .replace(/\b(?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16}\b/g, '[REDACTED_SECRET]')
    .replace(/\b(Authorization\s*:\s*Bearer\s+)[A-Za-z0-9._~+/=-]{12,}/gi, '$1[REDACTED_SECRET]')
    .replace(/((?:\bngrok\s+config\s+add-authtoken|\bcloudflared\s+service\s+install|--(?:token|access-token|auth-token|api[_-]?key|authtoken))(?:=|\s+))[A-Za-z0-9._~+/=-]{8,}/gi, '$1[REDACTED_SECRET]')
    .replace(/([?&](?:codexpro_token|token|access_token|auth_token|api[_-]?key)=)[^&\s"'`<>]{8,}/gi, '$1[REDACTED_SECRET]')
    .replace(/\b(codexpro_token\s*=\s*)(?:"[^"\r\n]{8,512}"|'[^'\r\n]{8,512}'|`[^`\r\n]{8,512}`|[A-Za-z0-9_./+=-]{8,512})/gi, '$1[REDACTED_SECRET]')
    .replace(/(["']?codexpro_token["']?\s*:\s*)(?:"[^"\r\n]{8,512}"|'[^'\r\n]{8,512}'|`[^`\r\n]{8,512}`|[A-Za-z0-9_./+=-]{8,512})/gi, '$1[REDACTED_SECRET]')
    .replace(/(["']?[A-Za-z0-9_]{0,64}(?:API[_-]?KEY|TOKEN|SECRET|PASSWORD|PRIVATE[_-]?KEY)[A-Za-z0-9_]{0,64}["']?\s*:\s*)(?:"[^"\r\n]{12,512}"|'[^'\r\n]{12,512}'|`[^`\r\n]{12,512}`|[A-Za-z0-9_./+=-]{20,512})/gi, '$1[REDACTED_SECRET]')
    .replace(/\b[A-Za-z0-9_]{0,64}(?:API[_-]?KEY|TOKEN|SECRET|PASSWORD|PRIVATE[_-]?KEY)[A-Za-z0-9_]{0,64}\s*=\s*(?:"[^"\r\n]{12,512}"|'[^'\r\n]{12,512}'|`[^`\r\n]{12,512}`|[A-Za-z0-9_./+=-]{20,512})/gi, (match) => {
      const index = match.indexOf('=');
      return index < 0 ? '[REDACTED_SECRET]' : `${match.slice(0, index).trimEnd()}= [REDACTED_SECRET]`;
    });
}

// A credential-shaped fragment can also end mid-token when a child exits or a
// writer stops mid-line. Applied at flush time only: a credential-prefixed run
// at the end of the final partial line is treated as a truncated credential
// rather than ordinary text. Word boundaries keep ordinary words like
// "task-12345" out; the shapes must start a token.
const TRAILING_JWT_FRAGMENT_PATTERN = /\b(?:eyJ[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]*){0,2}|sk-[A-Za-z0-9_-]{6,}|gh[opsru]_[A-Za-z0-9_]{8,}|github_pat_[A-Za-z0-9_]{8,}|npm_[A-Za-z0-9_-]{8,}|(?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{8,})$/;

// A chatty child that never emits a newline must not grow the pending buffer
// without bound; past this cap the pending text is emitted as its own line.
const MAX_PENDING_LINE = 1024 * 1024;

export function createLineBufferedRedactor() {
  let pending = '';
  const completeLines = (text) => redactForLog(text).split(/\r?\n/).filter(Boolean);
  return {
    write(chunk) {
      pending += String(chunk);
      if (!pending) return [];
      if (pending.length > MAX_PENDING_LINE) {
        const lines = completeLines(pending);
        pending = '';
        return lines;
      }
      const cut = pending.lastIndexOf('\n');
      if (cut < 0) return [];
      const complete = pending.slice(0, cut + 1);
      pending = pending.slice(cut + 1);
      return completeLines(complete);
    },
    flush() {
      if (!pending) return [];
      const text = pending;
      pending = '';
      const lines = completeLines(text);
      if (lines.length) {
        lines[lines.length - 1] = lines[lines.length - 1].replace(TRAILING_JWT_FRAGMENT_PATTERN, '[REDACTED_SECRET]');
      }
      return lines;
    }
  };
}
