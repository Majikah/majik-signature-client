import { HistoryLogJSON } from "../../../log/core/types.js";
import { MajikStorageAdapter } from "../../storage-adapter.js";

export type HistoryLogStorageAdapter = MajikStorageAdapter<HistoryLogJSON>;
