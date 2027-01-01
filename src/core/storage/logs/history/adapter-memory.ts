import { HistoryLogJSON } from "../../../log/core/types.js";
import { InMemoryLogAdapter } from "../core/adapter-memory.js";


export const IN_MEMORY_ADAPTER_HISTORY_LOG = new InMemoryLogAdapter<HistoryLogJSON>();
