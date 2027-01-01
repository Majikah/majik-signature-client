// src/storage/adapters/log/sql-audit-log-adapter.ts
import { UserActivityLogJSON } from "../../../log/core/types.js";
import { SQLiteDatabase } from "../../sql-db-manager.js";
import { MAJIKAH_SQL_TABLES } from "../../sql-schema.js";
import { SQLiteLogAdapterBase, SQLiteLogColumn } from "../core/adapter-sql.js";

export class SQLiteUserActivityLogAdapter extends SQLiteLogAdapterBase<UserActivityLogJSON> {
  protected readonly tableName = MAJIKAH_SQL_TABLES.USER_ACTIVITY_LOGS;

  protected readonly extraColumns: SQLiteLogColumn<UserActivityLogJSON>[] = [
    { name: "action", value: (i) => i.action },
  ];

  constructor(db: SQLiteDatabase) {
    super(db);
  }
}
