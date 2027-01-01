import { MajikContactManagerJSON } from "./contacts/types.js";
import { MajikSignatureStampJSON } from "./stamp/majik-signature-stamp.js";
import { UserAppPreferences } from "./storage/index.js";

export interface MAJIK_API_RESPONSE {
  success: boolean;
  message: string;
  data?: unknown;
}

// ─── Shared API Types ─────────────────────────────────────────────────────────

export interface AppBackUpData {
  contacts: MajikContactManagerJSON;
  stamps?: MajikSignatureStampJSON[];

  preferences?: UserAppPreferences;
}


