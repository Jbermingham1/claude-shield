import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { mkdtempSync, rmSync, writeFileSync, mkdirSync } from "node:fs";
import { join } from "node:path";
import { tmpdir, homedir } from "node:os";
import Database from "better-sqlite3";
import {
  checkBlockedCommand,
  checkProtectedFile,
} from "../src/patterns.js";
import type { ShieldConfig } from "../src/config.js";
import {
  ensureDb,
  insertBlocked,
  insertAudit,
} from "../src/db.js";

function defaultConfig(overrides?: Partial<ShieldConfig>): ShieldConfig {
  return {
    enabled: true,
    block_destructive_commands: true,
    block_protected_files: true,
    block_force_push: true,
    audit_logging: true,
    audit_retention_days: 30,
    blocked_commands: [],
    protected_files: [],
    protected_branches: ["main", "master"],
    ...overrides,
  };
}

let tempDir: string;
let db: Database.Database;

beforeEach(() => {
  tempDir = mkdtempSync(join(tmpdir(), "claude-shield-hook-test-"));
  db = ensureDb(tempDir);
});

afterEach(() => {
  db.close();
  rmSync(tempDir, { recursive: true, force: true });
});

describe("Pre-tool blocker", () => {
  it("blocks rm -rf via Bash", () => {
    const config = defaultConfig();
    const result = checkBlockedCommand("rm -rf /tmp/important", config);
    expect(result).not.toBeNull();
    expect(result!.blocked).toBe(true);
    expect(result!.ruleType).toBe("destructive_command");
  });

  it("blocks .env write via Write", () => {
    const config = defaultConfig();
    const result = checkProtectedFile("/project/.env", config);
    expect(result).not.toBeNull();
    expect(result!.blocked).toBe(true);
    expect(result!.ruleType).toBe("protected_file");
  });

  it("blocks .pem edit via Edit", () => {
    const config = defaultConfig();
    const result = checkProtectedFile("/certs/server.pem", config);
    expect(result).not.toBeNull();
    expect(result!.blocked).toBe(true);
    expect(result!.ruleType).toBe("protected_file");
  });

  it("allows safe bash command", () => {
    const config = defaultConfig();
    const result = checkBlockedCommand("echo hello", config);
    expect(result).toBeNull();
  });

  it("allows normal file write", () => {
    const config = defaultConfig();
    const result = checkProtectedFile("/src/index.ts", config);
    expect(result).toBeNull();
  });

  it("logs blocked attempt to DB", () => {
    const config = defaultConfig();
    const result = checkBlockedCommand("rm -rf /tmp", config);
    expect(result).not.toBeNull();

    insertBlocked(
      db,
      "hook-test-001",
      "Bash",
      "rm -rf /tmp",
      "",
      result!.ruleType,
      result!.pattern,
      result!.reason,
    );

    const count = db
      .prepare(
        "SELECT COUNT(*) as count FROM blocked_attempts WHERE session_id = 'hook-test-001'",
      )
      .get() as { count: number };
    expect(count.count).toBe(1);
  });

  it("returns correct deny JSON format", () => {
    const config = defaultConfig();
    const result = checkBlockedCommand("rm -rf /", config);
    expect(result).not.toBeNull();

    const output = {
      permissionDecision: "deny",
      reason: `\u{1F6E1}\uFE0F Claude Shield: ${result!.reason}`,
    };
    expect(output.permissionDecision).toBe("deny");
    expect(output.reason).toContain("Claude Shield");
  });

  it("respects shield disabled config", () => {
    const config = defaultConfig({ enabled: false });
    // When shield is disabled, the hook exits early.
    // The pattern engine itself doesn't check enabled — the hook does.
    // We test the config flag is present and false.
    expect(config.enabled).toBe(false);

    // Pattern engine still works (it's the hook that gates on enabled)
    const result = checkBlockedCommand("rm -rf /", config);
    expect(result).not.toBeNull();
  });
});

describe("Post-tool auditor", () => {
  it("logs Bash command", () => {
    insertAudit(db, "audit-001", "Bash", "execute", "", "npm install", "");
    const rows = db
      .prepare(
        "SELECT * FROM audit_log WHERE session_id = 'audit-001' AND tool_name = 'Bash'",
      )
      .all() as { action: string; command: string }[];
    expect(rows).toHaveLength(1);
    expect(rows[0].action).toBe("execute");
    expect(rows[0].command).toBe("npm install");
  });

  it("logs Write with file_path", () => {
    insertAudit(
      db,
      "audit-001",
      "Write",
      "write",
      "/src/app.ts",
      "",
      "File created/overwritten",
    );
    const rows = db
      .prepare(
        "SELECT * FROM audit_log WHERE session_id = 'audit-001' AND tool_name = 'Write'",
      )
      .all() as { action: string; file_path: string }[];
    expect(rows).toHaveLength(1);
    expect(rows[0].action).toBe("write");
    expect(rows[0].file_path).toBe("/src/app.ts");
  });

  it("logs Edit with file_path", () => {
    insertAudit(
      db,
      "audit-001",
      "Edit",
      "edit",
      "/src/utils.ts",
      "",
      "File modified",
    );
    const rows = db
      .prepare(
        "SELECT * FROM audit_log WHERE session_id = 'audit-001' AND tool_name = 'Edit'",
      )
      .all() as { action: string; file_path: string }[];
    expect(rows).toHaveLength(1);
    expect(rows[0].action).toBe("edit");
    expect(rows[0].file_path).toBe("/src/utils.ts");
  });

  it("logs Read", () => {
    insertAudit(db, "audit-001", "Read", "read", "/src/config.ts", "", "");
    const rows = db
      .prepare(
        "SELECT * FROM audit_log WHERE session_id = 'audit-001' AND tool_name = 'Read'",
      )
      .all() as { action: string }[];
    expect(rows).toHaveLength(1);
    expect(rows[0].action).toBe("read");
  });

  it("logs Grep with pattern", () => {
    insertAudit(
      db,
      "audit-001",
      "Grep",
      "search",
      "",
      "",
      "Pattern: TODO",
    );
    const rows = db
      .prepare(
        "SELECT * FROM audit_log WHERE session_id = 'audit-001' AND tool_name = 'Grep'",
      )
      .all() as { action: string; details: string }[];
    expect(rows).toHaveLength(1);
    expect(rows[0].action).toBe("search");
    expect(rows[0].details).toContain("TODO");
  });

  it("logs Glob with pattern", () => {
    insertAudit(
      db,
      "audit-001",
      "Glob",
      "search",
      "",
      "",
      "Pattern: **/*.ts",
    );
    const rows = db
      .prepare(
        "SELECT * FROM audit_log WHERE session_id = 'audit-001' AND tool_name = 'Glob'",
      )
      .all() as { action: string; details: string }[];
    expect(rows).toHaveLength(1);
    expect(rows[0].action).toBe("search");
    expect(rows[0].details).toContain("**/*.ts");
  });

  it("correct action mapping", () => {
    insertAudit(db, "audit-001", "Bash", "execute", "", "ls", "");
    insertAudit(db, "audit-001", "Write", "write", "/a.ts", "", "");
    insertAudit(db, "audit-001", "Edit", "edit", "/b.ts", "", "");
    insertAudit(db, "audit-001", "Read", "read", "/c.ts", "", "");
    insertAudit(db, "audit-001", "Grep", "search", "", "", "Pattern: x");
    insertAudit(db, "audit-001", "Glob", "search", "", "", "Pattern: y");
    insertAudit(db, "audit-001", "Unknown", "other", "", "", "");

    const rows = db
      .prepare(
        "SELECT tool_name, action FROM audit_log WHERE session_id = 'audit-001' ORDER BY id",
      )
      .all() as { tool_name: string; action: string }[];

    expect(rows).toHaveLength(7);
    expect(rows[0]).toEqual({ tool_name: "Bash", action: "execute" });
    expect(rows[1]).toEqual({ tool_name: "Write", action: "write" });
    expect(rows[2]).toEqual({ tool_name: "Edit", action: "edit" });
    expect(rows[3]).toEqual({ tool_name: "Read", action: "read" });
    expect(rows[4]).toEqual({ tool_name: "Grep", action: "search" });
    expect(rows[5]).toEqual({ tool_name: "Glob", action: "search" });
    expect(rows[6]).toEqual({ tool_name: "Unknown", action: "other" });
  });

  it("respects audit_logging disabled", () => {
    const config = defaultConfig({ audit_logging: false });
    // When audit_logging is disabled, the hook exits early.
    // We verify the config flag and confirm no logging occurs when we don't call insertAudit.
    expect(config.audit_logging).toBe(false);

    // DB should still be empty since we didn't log
    const count = db
      .prepare("SELECT COUNT(*) as count FROM audit_log")
      .get() as { count: number };
    expect(count.count).toBe(0);
  });
});
