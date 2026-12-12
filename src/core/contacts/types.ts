/* -------------------------------
 * Types
 * ------------------------------- */

import {
  SerializedMajikContactV1,
  SerializedMajikContactV2,
  SerializedMajikContactGroup,
} from "@majikah/majik-contact";

export interface MajikContactManagerJSON {
  contacts: MajikContactDirectoryData;
  groups: MajikContactGroupManagerData;
}

export interface MajikContactDirectoryData {
  contacts: Array<SerializedMajikContactV1 | SerializedMajikContactV2>;
}

export interface MajikContactGroupManagerData {
  groups: SerializedMajikContactGroup[];
}
