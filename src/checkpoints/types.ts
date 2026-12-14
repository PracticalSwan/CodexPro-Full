export interface CheckpointFileState {
  canonicalPath: string;
  parentPath: string;
  parentIdentity: string;
  fileIdentity: string | null;
  mode: number | null;
  links: string | null;
}

export interface FileCheckpointEntry {
  path: string;
  beforeSha256: string | null;
  afterSha256: string | null;
  beforeBlobSha256: string | null;
  beforeState?: CheckpointFileState;
  afterState?: CheckpointFileState;
}

export interface FileCheckpoint {
  schemaVersion: 1;
  id: string;
  workspaceId: string;
  workspaceRootIdentity?: string;
  createdAt: string;
  operationId?: string;
  state: "captured" | "finalized" | "restored";
  entries: FileCheckpointEntry[];
}
