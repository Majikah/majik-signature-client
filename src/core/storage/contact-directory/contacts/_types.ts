import type {
  SerializedMajikContactV1,
  SerializedMajikContactV2,
} from "@majikah/majik-contact";
import type { MajikStorageAdapter } from "../../storage-adapter.js";

export type SerializedContactRecord =
  | SerializedMajikContactV1
  | SerializedMajikContactV2;

export type MajikContactStorageAdapter =
  MajikStorageAdapter<SerializedContactRecord>;
