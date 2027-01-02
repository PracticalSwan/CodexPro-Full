export type RecordedProcessState = "gone" | "live" | "unknown";
export function processStartIdentity(pid: number): string | null;
export function recordedProcessState(pid: number, startKey: string | null | undefined): RecordedProcessState;
export function processIsGone(pid: number): boolean;
export function captureStartIdentity(pid: number | undefined, state: { identity?: string | null }, attempts?: number, intervalMs?: number): void;
export function waitForRecordedProcessExit(pid: number, startKey: string | null | undefined, timeoutMs?: number): boolean;
export function warmSelfStartIdentityInBackground(): void;
export function selfIdentityCached(): boolean;
