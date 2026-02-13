#!/usr/bin/env node
import { loadConfig, getShieldDir } from "../config.js";
import { checkBlockedCommand, checkProtectedFile } from "../patterns.js";
import { ensureDb, insertBlocked } from "../db.js";

interface HookInput {
  session_id?: string;
  tool_name?: string;
  tool_input?: {
    command?: string;
    file_path?: string;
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

  if (!config.enabled) {
    process.exit(0);
  }

  // Handle Bash tool — check for destructive commands
  if (toolName === "Bash") {
    const command = input.tool_input?.command ?? "";
    if (!command) {
      process.exit(0);
    }

    if (config.block_destructive_commands || config.block_force_push) {
      const result = checkBlockedCommand(command, config);
      if (result) {
        // Skip force push blocks if disabled
        if (result.ruleType === "force_push" && !config.block_force_push) {
          process.exit(0);
        }
        // Skip destructive command blocks if disabled
        if (
          result.ruleType === "destructive_command" &&
          !config.block_destructive_commands
        ) {
          process.exit(0);
        }

        const shieldDir = getShieldDir();
        const db = ensureDb(shieldDir);
        insertBlocked(
          db,
          sessionId,
          toolName,
          command,
          "",
          result.ruleType,
          result.pattern,
          result.reason,
        );
        db.close();

        const output = {
          permissionDecision: "deny",
          reason: `\u{1F6E1}\uFE0F Claude Shield: ${result.reason}`,
        };
        process.stdout.write(JSON.stringify(output));
        process.exit(0);
      }
    }
  }

  // Handle Write/Edit tool — check for protected files
  if (toolName === "Write" || toolName === "Edit") {
    const filePath = input.tool_input?.file_path ?? "";
    if (!filePath) {
      process.exit(0);
    }

    if (config.block_protected_files) {
      const result = checkProtectedFile(filePath, config);
      if (result) {
        const shieldDir = getShieldDir();
        const db = ensureDb(shieldDir);
        insertBlocked(
          db,
          sessionId,
          toolName,
          "",
          filePath,
          result.ruleType,
          result.pattern,
          result.reason,
        );
        db.close();

        const output = {
          permissionDecision: "deny",
          reason: `\u{1F6E1}\uFE0F Claude Shield: ${result.reason}`,
        };
        process.stdout.write(JSON.stringify(output));
        process.exit(0);
      }
    }
  }

  // Allow — no issues found
  process.exit(0);
}

main().catch(() => {
  process.exit(0);
});
