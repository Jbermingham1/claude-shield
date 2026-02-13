import Database from "better-sqlite3";
import { existsSync, mkdirSync } from "node:fs";
import { join } from "node:path";
import { getShieldDir } from "./config.js";

const SCHEMA = `
CREATE TABLE IF NOT EXISTS blocked_attempts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL DEFAULT (datetime('now')),
    session_id TEXT,
    tool_name TEXT NOT NULL,
    command TEXT,
    file_path TEXT,
    rule_type TEXT NOT NULL,
    rule_pattern TEXT NOT NULL,
    reason TEXT
);

CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL DEFAULT (datetime('now')),
    session_id TEXT,
    tool_name TEXT NOT NULL,
    action TEXT NOT NULL,
    file_path TEXT,
    command TEXT,
    details TEXT
);

CREATE INDEX IF NOT EXISTS idx_blocked_timestamp ON blocked_attempts(timestamp);
CREATE INDEX IF NOT EXISTS idx_blocked_session ON blocked_attempts(session_id);
CREATE INDEX IF NOT EXISTS idx_blocked_rule_type ON blocked_attempts(rule_type);
CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_log(timestamp);
CREATE INDEX IF NOT EXISTS idx_audit_session ON audit_log(session_id);
CREATE INDEX IF NOT EXISTS idx_audit_tool ON audit_log(tool_name);
`;

export interface BlockedRecord {
  id: number;
  timestamp: string;
  session_id: string | null;
  tool_name: string;
  command: string | null;
  file_path: string | null;
  rule_type: string;
  rule_pattern: string;
  reason: string | null;
}

export interface AuditRecord {
  id: number;
  timestamp: string;
  session_id: string | null;
  tool_name: string;
  action: string;
  file_path: string | null;
  command: string | null;
  details: string | null;
}

export interface BlockedByTypeRow {
  rule_type: string;
  count: number;
}

export interface SessionSummaryRow {
  tool_name: string;
  action: string;
  count: number;
}

export function ensureDb(shieldDir?: string): Database.Database {
  const dir = getShieldDir(shieldDir);
  const dbPath = join(dir, "audit.db");

  if (!existsSync(dir)) {
    mkdirSync(dir, { recursive: true });
  }

  const db = new Database(dbPath);
  db.pragma("journal_mode = WAL");
  db.exec(SCHEMA);
  return db;
}

export function insertBlocked(
  db: Database.Database,
  sessionId: string,
  toolName: string,
  command: string,
  filePath: string,
  ruleType: string,
  rulePattern: string,
  reason: string,
): void {
  const stmt = db.prepare(
    `INSERT INTO blocked_attempts (session_id, tool_name, command, file_path, rule_type, rule_pattern, reason)
     VALUES (?, ?, ?, ?, ?, ?, ?)`,
  );
  stmt.run(sessionId, toolName, command, filePath, ruleType, rulePattern, reason);
}

export function insertAudit(
  db: Database.Database,
  sessionId: string,
  toolName: string,
  action: string,
  filePath: string,
  command: string,
  details: string,
): void {
  const stmt = db.prepare(
    `INSERT INTO audit_log (session_id, tool_name, action, file_path, command, details)
     VALUES (?, ?, ?, ?, ?, ?)`,
  );
  stmt.run(sessionId, toolName, action, filePath, command, details);
}

export function blockedToday(db: Database.Database): number {
  const row = db
    .prepare(
      "SELECT COUNT(*) as count FROM blocked_attempts WHERE date(timestamp) = date('now')",
    )
    .get() as { count: number };
  return row.count;
}

export function blockedSession(
  db: Database.Database,
  sessionId: string,
): number {
  const row = db
    .prepare(
      "SELECT COUNT(*) as count FROM blocked_attempts WHERE session_id = ?",
    )
    .get(sessionId) as { count: number };
  return row.count;
}

export function recentBlocked(
  db: Database.Database,
  limit = 10,
): BlockedRecord[] {
  return db
    .prepare(
      `SELECT id, timestamp, session_id, tool_name, command, file_path, rule_type, rule_pattern, reason
       FROM blocked_attempts ORDER BY timestamp DESC LIMIT ?`,
    )
    .all(limit) as BlockedRecord[];
}

export function recentAudit(
  db: Database.Database,
  limit = 20,
): AuditRecord[] {
  return db
    .prepare(
      `SELECT id, timestamp, session_id, tool_name, action, file_path, command, details
       FROM audit_log ORDER BY timestamp DESC LIMIT ?`,
    )
    .all(limit) as AuditRecord[];
}

export function auditToday(db: Database.Database): number {
  const row = db
    .prepare(
      "SELECT COUNT(*) as count FROM audit_log WHERE date(timestamp) = date('now')",
    )
    .get() as { count: number };
  return row.count;
}

export function blockedByType(db: Database.Database): BlockedByTypeRow[] {
  return db
    .prepare(
      `SELECT rule_type, COUNT(*) as count FROM blocked_attempts GROUP BY rule_type ORDER BY count DESC`,
    )
    .all() as BlockedByTypeRow[];
}

export function purgeOld(db: Database.Database, days = 30): void {
  db.prepare(
    `DELETE FROM audit_log WHERE timestamp < datetime('now', '-' || ? || ' days')`,
  ).run(days);
  db.prepare(
    `DELETE FROM blocked_attempts WHERE timestamp < datetime('now', '-' || ? || ' days')`,
  ).run(days);
}

export function sessionAuditSummary(
  db: Database.Database,
  sessionId: string,
): SessionSummaryRow[] {
  return db
    .prepare(
      `SELECT tool_name, action, COUNT(*) as count FROM audit_log
       WHERE session_id = ? GROUP BY tool_name, action ORDER BY count DESC`,
    )
    .all(sessionId) as SessionSummaryRow[];
}
