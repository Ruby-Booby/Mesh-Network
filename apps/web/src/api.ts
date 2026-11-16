import { invoke, isTauri } from "@tauri-apps/api/core";
export interface Contact {
  identity_id: string;
  display_name: string;
  blocked: boolean;
  name_conflict: boolean;
}
export interface Draft {
  id: string;
  contact_id: string;
  text: string;
  created_at: number;
}
export interface Snapshot {
  identity_id: string;
  device_key: string;
  display_name: string;
  claim_expires_at: number;
  contact_card: string;
  history: string[];
  contacts: Contact[];
  drafts: Draft[];
  retention_seconds: number;
  volunteer: boolean;
}
export interface Status {
  exists: boolean;
  unlocked: boolean;
}
export const native = isTauri;
export async function command<T>(
  name: string,
  args?: Record<string, unknown>,
): Promise<T> {
  if (!isTauri())
    throw new Error(
      "The encrypted vault requires the native Tri-Path application.",
    );
  return invoke<T>(name, args);
}
