import { describe, it, expect } from "vitest";
import {
  checkBlockedCommand,
  checkProtectedFile,
  loadProtectedBranches,
} from "../src/patterns.js";
import type { ShieldConfig } from "../src/config.js";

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

describe("Destructive commands", () => {
  const config = defaultConfig();

  it("blocks rm -rf /", () => {
    const result = checkBlockedCommand("rm -rf /", config);
    expect(result).not.toBeNull();
    expect(result!.ruleType).toBe("destructive_command");
  });

  it("blocks rm -fr /tmp", () => {
    const result = checkBlockedCommand("rm -fr /tmp", config);
    expect(result).not.toBeNull();
    expect(result!.ruleType).toBe("destructive_command");
  });

  it("blocks rm -Rf ./dir", () => {
    const result = checkBlockedCommand("rm -Rf ./dir", config);
    expect(result).not.toBeNull();
    expect(result!.ruleType).toBe("destructive_command");
  });

  it("blocks rm -r -f path", () => {
    const result = checkBlockedCommand("rm -r -f /important", config);
    expect(result).not.toBeNull();
    expect(result!.ruleType).toBe("destructive_command");
  });

  it("blocks rm -f -r path", () => {
    const result = checkBlockedCommand("rm -f -r /data", config);
    expect(result).not.toBeNull();
    expect(result!.ruleType).toBe("destructive_command");
  });

  it("blocks DROP TABLE", () => {
    const result = checkBlockedCommand(
      "sqlite3 test.db 'DROP TABLE users;'",
      config,
    );
    expect(result).not.toBeNull();
    expect(result!.ruleType).toBe("destructive_command");
  });

  it("blocks DROP DATABASE", () => {
    const result = checkBlockedCommand("DROP DATABASE mydb", config);
    expect(result).not.toBeNull();
    expect(result!.ruleType).toBe("destructive_command");
  });

  it("blocks TRUNCATE TABLE", () => {
    const result = checkBlockedCommand("TRUNCATE TABLE logs", config);
    expect(result).not.toBeNull();
    expect(result!.ruleType).toBe("destructive_command");
  });

  it("blocks git commit --no-verify", () => {
    const result = checkBlockedCommand(
      "git commit --no-verify -m 'skip'",
      config,
    );
    expect(result).not.toBeNull();
    expect(result!.ruleType).toBe("destructive_command");
  });

  it("blocks chmod 777", () => {
    const result = checkBlockedCommand("chmod 777 /etc/passwd", config);
    expect(result).not.toBeNull();
    expect(result!.ruleType).toBe("destructive_command");
  });

  it("blocks chmod -R 777", () => {
    const result = checkBlockedCommand("chmod -R 777 /var", config);
    expect(result).not.toBeNull();
    expect(result!.ruleType).toBe("destructive_command");
  });

  it("blocks mkfs.ext4", () => {
    const result = checkBlockedCommand("mkfs.ext4 /dev/sda", config);
    expect(result).not.toBeNull();
    expect(result!.ruleType).toBe("destructive_command");
  });

  it("blocks echo > /dev/sda", () => {
    const result = checkBlockedCommand("echo > /dev/sda", config);
    expect(result).not.toBeNull();
    expect(result!.ruleType).toBe("destructive_command");
  });

  it("blocks git reset --hard", () => {
    const result = checkBlockedCommand("git reset --hard HEAD~3", config);
    expect(result).not.toBeNull();
    expect(result!.ruleType).toBe("destructive_command");
  });

  it("blocks git clean -f", () => {
    const result = checkBlockedCommand("git clean -f", config);
    expect(result).not.toBeNull();
    expect(result!.ruleType).toBe("destructive_command");
  });

  it("blocks git clean -fd", () => {
    const result = checkBlockedCommand("git clean -fd", config);
    expect(result).not.toBeNull();
    expect(result!.ruleType).toBe("destructive_command");
  });

  it("blocks git checkout .", () => {
    const result = checkBlockedCommand("git checkout .", config);
    expect(result).not.toBeNull();
    expect(result!.ruleType).toBe("destructive_command");
  });

  it("blocks git restore .", () => {
    const result = checkBlockedCommand("git restore .", config);
    expect(result).not.toBeNull();
    expect(result!.ruleType).toBe("destructive_command");
  });
});

describe("Protected files", () => {
  const config = defaultConfig();

  it("blocks .env", () => {
    const result = checkProtectedFile("/path/to/.env", config);
    expect(result).not.toBeNull();
    expect(result!.ruleType).toBe("protected_file");
  });

  it("blocks .env.local", () => {
    const result = checkProtectedFile("/app/.env.local", config);
    expect(result).not.toBeNull();
    expect(result!.ruleType).toBe("protected_file");
  });

  it("blocks .env.production", () => {
    const result = checkProtectedFile("/app/.env.production", config);
    expect(result).not.toBeNull();
    expect(result!.ruleType).toBe("protected_file");
  });

  it("blocks credentials.json", () => {
    const result = checkProtectedFile("/secrets/credentials.json", config);
    expect(result).not.toBeNull();
    expect(result!.ruleType).toBe("protected_file");
  });

  it("blocks server.pem", () => {
    const result = checkProtectedFile("/certs/server.pem", config);
    expect(result).not.toBeNull();
    expect(result!.ruleType).toBe("protected_file");
  });

  it("blocks private.key", () => {
    const result = checkProtectedFile("/ssl/private.key", config);
    expect(result).not.toBeNull();
    expect(result!.ruleType).toBe("protected_file");
  });

  it("blocks cert.p12", () => {
    const result = checkProtectedFile("/certs/cert.p12", config);
    expect(result).not.toBeNull();
    expect(result!.ruleType).toBe("protected_file");
  });

  it("blocks id_rsa", () => {
    const result = checkProtectedFile("/home/user/.ssh/id_rsa", config);
    expect(result).not.toBeNull();
    expect(result!.ruleType).toBe("protected_file");
  });

  it("blocks id_ed25519.pub", () => {
    const result = checkProtectedFile("/home/user/.ssh/id_ed25519.pub", config);
    expect(result).not.toBeNull();
    expect(result!.ruleType).toBe("protected_file");
  });

  it("blocks secrets.yaml", () => {
    const result = checkProtectedFile("/config/secrets.yaml", config);
    expect(result).not.toBeNull();
    expect(result!.ruleType).toBe("protected_file");
  });

  it("blocks .npmrc", () => {
    const result = checkProtectedFile("/project/.npmrc", config);
    expect(result).not.toBeNull();
    expect(result!.ruleType).toBe("protected_file");
  });

  it("allows normal file", () => {
    const result = checkProtectedFile("/src/index.ts", config);
    expect(result).toBeNull();
  });
});

describe("Force push + branches", () => {
  const config = defaultConfig();

  it("blocks git push --force origin main", () => {
    const result = checkBlockedCommand(
      "git push --force origin main",
      config,
    );
    expect(result).not.toBeNull();
    expect(result!.ruleType).toBe("force_push");
  });

  it("blocks git push --force origin master", () => {
    const result = checkBlockedCommand(
      "git push --force origin master",
      config,
    );
    expect(result).not.toBeNull();
    expect(result!.ruleType).toBe("force_push");
  });

  it("blocks git push -f origin main", () => {
    const result = checkBlockedCommand("git push -f origin main", config);
    expect(result).not.toBeNull();
    expect(result!.ruleType).toBe("force_push");
  });

  it("blocks git push -f origin master", () => {
    const result = checkBlockedCommand("git push -f origin master", config);
    expect(result).not.toBeNull();
    expect(result!.ruleType).toBe("force_push");
  });

  it("allows git push --force origin feature", () => {
    const result = checkBlockedCommand(
      "git push --force origin feature-branch",
      config,
    );
    expect(result).toBeNull();
  });

  it("allows git push origin main (no force)", () => {
    const result = checkBlockedCommand("git push origin main", config);
    expect(result).toBeNull();
  });

  it("blocks custom protected branch from config", () => {
    const customConfig = defaultConfig({
      protected_branches: ["main", "master", "production"],
    });
    const result = checkBlockedCommand(
      "git push --force origin production",
      customConfig,
    );
    expect(result).not.toBeNull();
    expect(result!.ruleType).toBe("force_push");
  });

  it("allows non-protected branch", () => {
    const customConfig = defaultConfig({
      protected_branches: ["main", "master", "production"],
    });
    const result = checkBlockedCommand(
      "git push --force origin staging",
      customConfig,
    );
    expect(result).toBeNull();
  });
});

describe("Custom rules", () => {
  it("blocks custom command pattern", () => {
    const config = defaultConfig({
      blocked_commands: ["npm\\s+publish"],
    });
    const result = checkBlockedCommand("npm publish --access public", config);
    expect(result).not.toBeNull();
    expect(result!.ruleType).toBe("custom_command");
  });

  it("allows safe command with custom pattern", () => {
    const config = defaultConfig({
      blocked_commands: ["npm\\s+publish"],
    });
    const result = checkBlockedCommand("npm install", config);
    expect(result).toBeNull();
  });

  it("blocks custom protected file pattern", () => {
    const config = defaultConfig({
      protected_files: ["*.secret"],
    });
    const result = checkProtectedFile("/app/database.secret", config);
    expect(result).not.toBeNull();
    expect(result!.ruleType).toBe("custom_file");
  });

  it("allows normal file with custom pattern", () => {
    const config = defaultConfig({
      protected_files: ["*.secret"],
    });
    const result = checkProtectedFile("/app/database.json", config);
    expect(result).toBeNull();
  });

  it("handles multiple custom patterns", () => {
    const config = defaultConfig({
      blocked_commands: ["npm\\s+publish", "yarn\\s+publish"],
    });
    const result1 = checkBlockedCommand("npm publish", config);
    const result2 = checkBlockedCommand("yarn publish", config);
    expect(result1).not.toBeNull();
    expect(result2).not.toBeNull();
  });

  it("handles empty custom patterns", () => {
    const config = defaultConfig({
      blocked_commands: [],
      protected_files: [],
    });
    const result = checkBlockedCommand("npm publish", config);
    // Should only match built-in patterns, not custom
    expect(result).toBeNull();
  });
});
