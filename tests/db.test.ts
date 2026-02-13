import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { mkdtempSync, rmSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import Database from "better-sqlite3";
import {
  ensureDb,
  insertBlocked,
  insertAudit,
  blockedToday,
  blockedSession,
  recentBlocked,
  auditToday,
  blockedByType,
  purgeOld,
  sessionAuditSummary,
} from "../src/db.js";

let tempDir: string;
let db: Database.Database;

beforeEach(() => {
  tempDir = mkdtempSync(join(tmpdir(), "claude-shield-test-"));
  db = ensureDb(tempDir);
});

afterEach(() => {
  db.close();
  rmSync(tempDir, { recursive: true, force: true });
});

describe("Database", () => {
  it("ensureDb creates database", () => {
    expect(db).toBeDefined();
    expect(db.open).toBe(true);
  });

  it("schema has blocked_attempts table", () => {
    const tables = db
      .prepare(
        "SELECT name FROM sqlite_master WHERE type='table' AND name='blocked_attempts'",
      )
      .all();
    expect(tables).toHaveLength(1);
  });

  it("schema has audit_log table", () => {
    const tables = db
      .prepare(
        "SELECT name FROM sqlite_master WHERE type='table' AND name='audit_log'",
      )
      .all();
    expect(tables).toHaveLength(1);
  });

  it("insertBlocked records data", () => {
    insertBlocked(
      db,
      "session-001",
      "Bash",
      "rm -rf /",
      "",
      "destructive_command",
      "rm.*-rf",
      "Blocked destructive command",
    );
    const count = db
      .prepare("SELECT COUNT(*) as count FROM blocked_attempts")
      .get() as { count: number };
    expect(count.count).toBe(1);
  });

  it("insertAudit records data", () => {
    insertAudit(
      db,
      "session-001",
      "Write",
      "write",
      "/src/app.ts",
      "",
      "File created",
    );
    const count = db
      .prepare("SELECT COUNT(*) as count FROM audit_log")
      .get() as { count: number };
    expect(count.count).toBe(1);
  });

  it("blockedToday counts correctly", () => {
    insertBlocked(
      db,
      "session-001",
      "Bash",
      "rm -rf /",
      "",
      "destructive_command",
      "rm.*-rf",
      "Blocked",
    );
    insertBlocked(
      db,
      "session-001",
      "Write",
      "",
      "/app/.env",
      "protected_file",
      ".env",
      "Blocked",
    );
    expect(blockedToday(db)).toBe(2);
  });

  it("blockedSession filters by session", () => {
    insertBlocked(
      db,
      "session-001",
      "Bash",
      "rm -rf /",
      "",
      "destructive_command",
      "rm.*-rf",
      "Blocked",
    );
    insertBlocked(
      db,
      "session-002",
      "Bash",
      "rm -rf /tmp",
      "",
      "destructive_command",
      "rm.*-rf",
      "Blocked",
    );
    expect(blockedSession(db, "session-001")).toBe(1);
  });

  it("recentBlocked returns ordered results", () => {
    insertBlocked(
      db,
      "session-001",
      "Bash",
      "rm -rf /",
      "",
      "destructive_command",
      "rm.*-rf",
      "First",
    );
    insertBlocked(
      db,
      "session-001",
      "Write",
      "",
      "/app/.env",
      "protected_file",
      ".env",
      "Second",
    );
    const results = recentBlocked(db, 10);
    expect(results).toHaveLength(2);
    // Most recent first
    expect(results[0].reason).toBe("Second");
  });

  it("auditToday counts correctly", () => {
    insertAudit(db, "session-001", "Bash", "execute", "", "ls", "");
    insertAudit(db, "session-001", "Write", "write", "/app.ts", "", "");
    expect(auditToday(db)).toBe(2);
  });

  it("blockedByType groups correctly", () => {
    insertBlocked(
      db,
      "s1",
      "Bash",
      "rm -rf /",
      "",
      "destructive_command",
      "p",
      "r",
    );
    insertBlocked(
      db,
      "s1",
      "Bash",
      "rm -rf /tmp",
      "",
      "destructive_command",
      "p",
      "r",
    );
    insertBlocked(
      db,
      "s1",
      "Write",
      "",
      ".env",
      "protected_file",
      "p",
      "r",
    );
    const groups = blockedByType(db);
    expect(groups).toHaveLength(2);
    expect(groups[0].rule_type).toBe("destructive_command");
    expect(groups[0].count).toBe(2);
  });

  it("purgeOld removes old entries", () => {
    insertAudit(db, "old-session", "Bash", "execute", "", "ls", "");
    db.prepare(
      "UPDATE audit_log SET timestamp = datetime('now', '-60 days') WHERE session_id = 'old-session'",
    ).run();
    insertAudit(db, "new-session", "Bash", "execute", "", "pwd", "");
    purgeOld(db, 30);
    const oldCount = db
      .prepare(
        "SELECT COUNT(*) as count FROM audit_log WHERE session_id = 'old-session'",
      )
      .get() as { count: number };
    const newCount = db
      .prepare(
        "SELECT COUNT(*) as count FROM audit_log WHERE session_id = 'new-session'",
      )
      .get() as { count: number };
    expect(oldCount.count).toBe(0);
    expect(newCount.count).toBe(1);
  });

  it("sessionAuditSummary groups correctly", () => {
    insertAudit(db, "session-001", "Bash", "execute", "", "ls", "");
    insertAudit(db, "session-001", "Bash", "execute", "", "pwd", "");
    insertAudit(db, "session-001", "Write", "write", "/app.ts", "", "");
    const summary = sessionAuditSummary(db, "session-001");
    expect(summary).toHaveLength(2);
    const bashEntry = summary.find((s) => s.tool_name === "Bash");
    expect(bashEntry!.count).toBe(2);
  });
});
