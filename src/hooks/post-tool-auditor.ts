#!/usr/bin/env node
import { loadConfig, getShieldDir } from "../config.js";
import { ensureDb, insertAudit } from "../db.js";

interface HookInput {
  session_id?: string;
  tool_name?: string;
  tool_input?: {
    command?: string;
    file_path?: string;
    pattern?: string;
  };
}

async function main(): Promise<void> {
  const chunks: Buffer[] = [];
  for await (const chunk of process.stdin) {
    chunks.push(chunk as Buffer);
  }
  const raw = Buffer.concat(chunks).toString("utf-8");

  let input: HookInput;
  try {
    input = JSON.parse(raw) as HookInput;
  } catch {
    process.exit(0);
  }

  const sessionId = input.session_id ?? "";
  const toolName = input.tool_name ?? "";

  if (!toolName) {
    process.exit(0);
  }

  const config = loadConfig();

  if (!config.audit_logging) {
    process.exit(0);
  }

  const shieldDir = getShieldDir();
  const db = ensureDb(shieldDir);

  switch (toolName) {
    case "Bash": {
      const command = input.tool_input?.command ?? "";
      insertAudit(db, sessionId, toolName, "execute", "", command, "");
      break;
    }
    case "Write": {
      const filePath = input.tool_input?.file_path ?? "";
      insertAudit(
        db,
        sessionId,
        toolName,
        "write",
        filePath,
        "",
        "File created/overwritten",
      );
      break;
    }
    case "Edit": {
      const filePath = input.tool_input?.file_path ?? "";
      insertAudit(
        db,
        sessionId,
        toolName,
        "edit",
        filePath,
        "",
        "File modified",
      );
      break;
    }
    case "Read": {
      const filePath = input.tool_input?.file_path ?? "";
      insertAudit(db, sessionId, toolName, "read", filePath, "", "");
      break;
    }
    case "Glob":
    case "Grep": {
      const pattern = input.tool_input?.pattern ?? "";
      insertAudit(
        db,
        sessionId,
        toolName,
        "search",
        "",
        "",
        `Pattern: ${pattern}`,
      );
      break;
    }
    default: {
      insertAudit(db, sessionId, toolName, "other", "", "", "");
      break;
    }
  }

  db.close();
  process.exit(0);
}

main().catch(() => {
  process.exit(0);
});
