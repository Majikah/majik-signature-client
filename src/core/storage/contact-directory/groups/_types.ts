import { SerializedMajikContactGroup } from "@majikah/majik-contact";
import { MajikStorageAdapter } from "../../storage-adapter.js";

export type MajikContactGroupStorageAdapter =
  MajikStorageAdapter<SerializedMajikContactGroup>;
