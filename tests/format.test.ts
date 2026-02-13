import { describe, it, expect } from "vitest";
import {
  fmtCount,
  fmtTime,
  fmtStatusEmoji,
  fmtRuleType,
  fmtProtectionStatus,
} from "../src/format.js";

describe("Format utilities", () => {
  it("fmtCount singular", () => {
    expect(fmtCount(1, "attempts")).toBe("1 attempt");
  });

  it("fmtCount plural", () => {
    expect(fmtCount(5, "attempts")).toBe("5 attempts");
  });

  it("fmtTime strips seconds", () => {
    expect(fmtTime("2026-02-12 14:30:45")).toBe("2026-02-12 14:30");
  });

  it("fmtStatusEmoji blocked", () => {
    expect(fmtStatusEmoji(3)).toBe("\u{1F6E1}\uFE0F");
  });

  it("fmtStatusEmoji clean", () => {
    expect(fmtStatusEmoji(0)).toBe("\u2705");
  });

  it("fmtRuleType all types", () => {
    expect(fmtRuleType("destructive_command")).toBe("Destructive Command");
    expect(fmtRuleType("protected_file")).toBe("Protected File");
    expect(fmtRuleType("force_push")).toBe("Force Push");
    expect(fmtRuleType("custom_command")).toBe("Custom Command Rule");
    expect(fmtRuleType("custom_file")).toBe("Custom File Rule");
    expect(fmtRuleType("unknown_type")).toBe("unknown_type");
  });

  it("fmtProtectionStatus enabled/disabled", () => {
    expect(fmtProtectionStatus("Destructive Commands", true)).toContain(
      "enabled",
    );
    expect(fmtProtectionStatus("Destructive Commands", true)).toContain(
      "\u2705",
    );
    expect(fmtProtectionStatus("Audit Logging", false)).toContain("disabled");
    expect(fmtProtectionStatus("Audit Logging", false)).toContain("\u274C");
  });
});
