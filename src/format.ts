export function fmtCount(count: number, label: string): string {
  if (count === 1) {
    // Singularize by stripping trailing 's'
    label = label.replace(/s$/, "");
  }
  return `${count} ${label}`;
}

export function fmtTime(timestamp: string): string {
  // Strip seconds from timestamp (remove trailing :SS)
  return timestamp.replace(/:\d{2}$/, "");
}

export function fmtStatusEmoji(blocked: number): string {
  return blocked > 0 ? "\u{1F6E1}\uFE0F" : "\u2705";
}

export function fmtRuleType(type: string): string {
  const labels: Record<string, string> = {
    destructive_command: "Destructive Command",
    protected_file: "Protected File",
    force_push: "Force Push",
    custom_command: "Custom Command Rule",
    custom_file: "Custom File Rule",
  };
  return labels[type] ?? type;
}

export function fmtProtectionStatus(
  feature: string,
  enabled: boolean,
): string {
  const icon = enabled ? "\u2705" : "\u274C";
  const status = enabled ? "enabled" : "disabled";
  return `  ${icon} ${feature}: ${status}`;
}
