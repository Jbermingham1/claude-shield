export {
  type ShieldConfig,
  loadConfig,
  getShieldDir,
  getConfigPath,
} from "./config.js";

export {
  type BlockResult,
  loadProtectedBranches,
  checkBlockedCommand,
  checkProtectedFile,
} from "./patterns.js";

export {
  type BlockedRecord,
  type AuditRecord,
  type BlockedByTypeRow,
  type SessionSummaryRow,
  ensureDb,
  insertBlocked,
  insertAudit,
  blockedToday,
  blockedSession,
  recentBlocked,
  recentAudit,
  auditToday,
  blockedByType,
  purgeOld,
  sessionAuditSummary,
} from "./db.js";

export {
  fmtCount,
  fmtTime,
  fmtStatusEmoji,
  fmtRuleType,
  fmtProtectionStatus,
} from "./format.js";
