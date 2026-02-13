import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { homedir } from "node:os";

export interface ShieldConfig {
  enabled: boolean;
  block_destructive_commands: boolean;
  block_protected_files: boolean;
  block_force_push: boolean;
  audit_logging: boolean;
  audit_retention_days: number;
  blocked_commands: string[];
  protected_files: string[];
  protected_branches: string[];
}

const DEFAULT_CONFIG: ShieldConfig = {
  enabled: true,
  block_destructive_commands: true,
  block_protected_files: true,
  block_force_push: true,
  audit_logging: true,
  audit_retention_days: 30,
  blocked_commands: [],
  protected_files: [],
  protected_branches: ["main", "master"],
};

export function getShieldDir(overrideDir?: string): string {
  return overrideDir ?? join(homedir(), ".claude-shield");
}

export function getConfigPath(shieldDir: string): string {
  return join(shieldDir, "config.json");
}

export function loadConfig(shieldDir?: string): ShieldConfig {
  const dir = getShieldDir(shieldDir);
  const configPath = getConfigPath(dir);

  if (!existsSync(configPath)) {
    mkdirSync(dir, { recursive: true });
    writeFileSync(configPath, JSON.stringify(DEFAULT_CONFIG, null, 4), "utf-8");
    return { ...DEFAULT_CONFIG };
  }

  const raw = readFileSync(configPath, "utf-8");
  const parsed = JSON.parse(raw) as Partial<ShieldConfig>;

  return {
    ...DEFAULT_CONFIG,
    ...parsed,
  };
}
