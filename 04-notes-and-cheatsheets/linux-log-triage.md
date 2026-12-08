# Linux Fundamentals & Log Triage (SOC Cheatsheet)

Essential Linux commands practiced in TryHackMe (`Linux Fundamentals Pt.1`) for navigating servers and hunting through log files.

---

## 1. System & Navigation
- `whoami` — Check current user/privilege context.
- `pwd` — Print current working directory.
- `ls` — List files and directories in the current folder.
- `cd <folder>` / `cd ..` — Change directory / move up one level.
- `cat <file>` — Display file contents.

---

## 2. Searching & Hunting in Logs
- `find -name <filename>` — Search for a file by name across directories.
- `grep "<pattern>" <file>` — Search inside log files (e.g., `grep "THM" access.log` or `grep "Failed" auth.log`).

---

## 3. Shell Operators for Triage Workflows
- `cmd1 && cmd2` — Run `cmd2` only after `cmd1` finishes successfully.
- `cmd > file` — Write command output to a file (overwrites existing content).
- `cmd >> file` — Append command output to the end of a file (preserves previous findings when collecting IOCs).
