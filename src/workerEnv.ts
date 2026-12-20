// Shared restricted environment for detached long-lived workers (durable
// verification jobs and Goals). The allowlist is identical by design across
// both routes: workers never inherit unrelated host environment content, and
// route-specific seeds (e.g. the job worker nonce) are passed by the caller.
const WORKER_ENV_KEYS = ["PATH", "Path", "SystemRoot", "WINDIR", "ComSpec", "PATHEXT", "TEMP", "TMP", "HOME", "USERPROFILE", "LOCALAPPDATA", "APPDATA", "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "ProgramData", "CommonProgramFiles", "CommonProgramFiles(x86)", "CommonProgramW6432"];

export function restrictedWorkerEnvironment(seed: NodeJS.ProcessEnv): NodeJS.ProcessEnv {
  const normalize = (name: string) => process.platform === "win32" ? name.toUpperCase() : name;
  const allow = new Set(WORKER_ENV_KEYS.map(normalize));
  const env: NodeJS.ProcessEnv = { ...seed };
  for (const [key, value] of Object.entries(process.env)) if (value !== undefined && allow.has(normalize(key))) env[key] = value;
  // Windows identity probing spawns PowerShell, whose module autoload breaks
  // when PSModulePath is absent or points at a stale location (observed on
  // hosted runners). Set the system module path deterministically instead of
  // inheriting one.
  if (process.platform === "win32") {
    const systemRoot = env.SystemRoot ?? "C:\\Windows";
    env.PSModulePath = `${systemRoot}\\System32\\WindowsPowerShell\\v1.0\Modules`;
  }
  return env;
}
