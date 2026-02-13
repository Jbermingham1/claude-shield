import type { ShieldConfig } from "./config.js";

export interface BlockResult {
  blocked: boolean;
  ruleType: string;
  pattern: string;
  reason: string;
}

// Destructive bash command patterns (regex)
const BLOCKED_COMMANDS: RegExp[] = [
  /rm\s+-[a-zA-Z]*r[a-zA-Z]*f/i,        // rm -rf, rm -Rf, rm -fR (combined flags)
  /rm\s+-[a-zA-Z]*f[a-zA-Z]*r/i,         // rm -fr (combined flags)
  /rm\s+-r\s+-f/i,                        // rm -r -f (separate flags)
  /rm\s+-f\s+-r/i,                        // rm -f -r (separate flags)
  /DROP\s+TABLE/i,                        // SQL drop table
  /DROP\s+DATABASE/i,                     // SQL drop database
  /TRUNCATE\s+TABLE/i,                    // SQL truncate
  /git\s+commit\s+.*--no-verify/i,        // skip git hooks
  /chmod\s+777/i,                         // world-writable permissions
  /chmod\s+-R\s+777/i,                    // recursive world-writable
  /mkfs\./i,                              // format filesystem
  />\s*\/dev\/sd/i,                       // redirect to raw disk
  /git\s+reset\s+--hard/i,               // destructive git reset
  /git\s+clean\s+-[a-zA-Z]*f/i,          // git clean -f/-fd
  /git\s+checkout\s+\./i,                // discard all changes
  /git\s+restore\s+\./i,                 // discard all changes (new syntax)
];

// Protected file patterns (glob-style, matched against basename)
const PROTECTED_FILES: string[] = [
  ".env",
  ".env.*",
  ".env.local",
  ".env.production",
  ".env.staging",
  "credentials.*",
  "*.pem",
  "*.key",
  "*.p12",
  "*.pfx",
  "id_rsa",
  "id_rsa.*",
  "id_ed25519",
  "id_ed25519.*",
  "*.keystore",
  "secrets.*",
  "service-account*.json",
  "firebase-adminsdk*.json",
  ".npmrc",
  ".pypirc",
];

// Force push patterns
const FORCE_PUSH_PATTERNS: RegExp[] = [
  /git\s+push\s+.*--force( |$)/i,
  /git\s+push\s+-f( |$)/i,
];

function globToRegex(pattern: string): RegExp {
  const escaped = pattern
    .replace(/\./g, "\\.")
    .replace(/\*/g, "[^/]*")
    .replace(/\?/g, ".");
  return new RegExp(`^${escaped}$`, "i");
}

export function loadProtectedBranches(config: ShieldConfig): string[] {
  if (config.protected_branches && config.protected_branches.length > 0) {
    return config.protected_branches;
  }
  return ["main", "master"];
}

export function checkBlockedCommand(
  cmd: string,
  config: ShieldConfig,
): BlockResult | null {
  // Check force push to protected branches FIRST (more specific)
  for (const fpPattern of FORCE_PUSH_PATTERNS) {
    if (fpPattern.test(cmd)) {
      const branches = loadProtectedBranches(config);
      for (const branch of branches) {
        const branchRegex = new RegExp(
          `(^|[^a-zA-Z0-9])${branch.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}([^a-zA-Z0-9]|$)`,
          "i",
        );
        if (branchRegex.test(cmd)) {
          return {
            blocked: true,
            ruleType: "force_push",
            pattern: `force_push_${branch}`,
            reason: `Blocked force push to protected branch: ${branch}`,
          };
        }
      }
      // Force push to non-protected branch — allow
    }
  }

  // Check built-in destructive command patterns
  for (const pattern of BLOCKED_COMMANDS) {
    if (pattern.test(cmd)) {
      return {
        blocked: true,
        ruleType: "destructive_command",
        pattern: pattern.source,
        reason: `Blocked destructive command matching: ${pattern.source}`,
      };
    }
  }

  // Check custom blocked patterns from config
  if (config.blocked_commands && config.blocked_commands.length > 0) {
    for (const customPattern of config.blocked_commands) {
      if (customPattern) {
        const regex = new RegExp(customPattern, "i");
        if (regex.test(cmd)) {
          return {
            blocked: true,
            ruleType: "custom_command",
            pattern: customPattern,
            reason: `Blocked by custom rule: ${customPattern}`,
          };
        }
      }
    }
  }

  return null;
}

export function checkProtectedFile(
  filepath: string,
  config: ShieldConfig,
): BlockResult | null {
  const basename = filepath.split("/").pop() ?? filepath;

  // Check built-in patterns
  for (const pattern of PROTECTED_FILES) {
    const regex = globToRegex(pattern);
    if (regex.test(basename)) {
      return {
        blocked: true,
        ruleType: "protected_file",
        pattern,
        reason: `Blocked write to protected file matching: ${pattern}`,
      };
    }
  }

  // Check custom protected patterns from config
  if (config.protected_files && config.protected_files.length > 0) {
    for (const customPattern of config.protected_files) {
      if (customPattern) {
        const regex = globToRegex(customPattern);
        if (regex.test(basename)) {
          return {
            blocked: true,
            ruleType: "custom_file",
            pattern: customPattern,
            reason: `Blocked by custom file rule: ${customPattern}`,
          };
        }
      }
    }
  }

  return null;
}
