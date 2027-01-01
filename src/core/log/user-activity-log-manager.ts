// src/log/user-activity-log-manager.ts

import { UserActivityLogJSON } from "./core/types.js";

import { BaseLogManager } from "./core/log-manager.js";

import { StorageSource } from "../storage/index.js";
import { IN_MEMORY_ADAPTER_USER_ACTIVITY_LOG } from "../storage/logs/user-activity/adapter-memory.js";
import {
  CreateUserActivityLogOptions,
  UserActivityLog,
} from "./core/user-activity-log.js";
import { UserActivityLogStorageAdapter } from "../storage/logs/user-activity/_types.js";
import { AuditAction } from "./core/enums.js";

export class UserActivityLogManager extends BaseLogManager<
  UserActivityLogJSON,
  UserActivityLog
> {
  protected readonly entityName = "UserActivityLog";

  constructor(adapter?: UserActivityLogStorageAdapter) {
    super(adapter ?? IN_MEMORY_ADAPTER_USER_ACTIVITY_LOG);
  }

  protected deserialize(
    json: UserActivityLogJSON,
    binary?: Uint8Array,
  ): UserActivityLog {
    return UserActivityLog.fromJSON(json, binary);
  }

  async create(
    options: CreateUserActivityLogOptions,
    source?: StorageSource,
  ): Promise<UserActivityLog> {
    const entry = await UserActivityLog.create(options);
    return this._store(entry, source);
  }

  static async fromJSON(
    data: UserActivityLogJSON[],
    adapter?: UserActivityLogStorageAdapter,
  ): Promise<UserActivityLogManager> {
    const manager = new UserActivityLogManager(adapter);
    await manager.bulkRestoreFromJSON(data);
    return manager;
  }

  // ── UserActivityLog-specific convenience filter ─────────────────────────

  listByAction(action: AuditAction): UserActivityLog[] {
    return this.list().filter((e) => e.action === action);
  }
}
