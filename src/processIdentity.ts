// The implementation lives in scripts/process-identity.mjs so the launcher,
// the server and the detached shutdown watchdog share one identity format.
export {
  captureStartIdentity,
  processIsGone,
  processStartIdentity,
  recordedProcessState,
  waitForRecordedProcessExit,
  warmSelfStartIdentityInBackground,
  selfIdentityCached,
  type RecordedProcessState,
} from "../scripts/process-identity.mjs";
