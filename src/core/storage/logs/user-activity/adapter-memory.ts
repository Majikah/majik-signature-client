import { UserActivityLogJSON } from "../../../log/core/types.js";
import { InMemoryLogAdapter } from "../core/adapter-memory.js";

export const IN_MEMORY_ADAPTER_USER_ACTIVITY_LOG =
  new InMemoryLogAdapter<UserActivityLogJSON>();
