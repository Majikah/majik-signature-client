import { UserActivityLogJSON } from "../../../log/core/types.js";
import { MajikStorageAdapter } from "../../storage-adapter.js";

export type UserActivityLogStorageAdapter = MajikStorageAdapter<UserActivityLogJSON>;
