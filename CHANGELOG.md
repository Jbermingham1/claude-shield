# Changelog

## 1.0.0 (2026-02-13)

### Features

- Destructive command blocking (rm -rf, DROP TABLE, git reset --hard, etc.)
- Sensitive file write protection (.env, *.pem, *.key, credentials)
- Force push prevention on protected branches (main/master)
- SQLite audit trail for all blocked actions and tool executions
- Customizable rules via JSON config (commands, files, branches)
- Claude Code hook integration (PreToolUse + PostToolUse)
