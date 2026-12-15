---
inclusion: always
---

# Credit Optimization Rules

- Minimize token usage and unnecessary tool calls.
- Read only files directly relevant to the requested task.
- Reuse existing implementations and project architecture.
- Never rewrite complete files when a small edit is sufficient.
- Do not repeatedly read unchanged files.
- Do not create unnecessary planning documents.
- Do not add features beyond the user's request.
- Run targeted tests during debugging.
- Run the full test suite only once after targeted tests pass.
- Limit debugging to two fix attempts per issue.
- If the issue remains unresolved, stop and report the exact error.
- Avoid repetitive explanations and verbose progress narration.
- Use concise Git commit messages.
- Combine independent terminal checks where practical.
- Preserve existing functionality, security and database records.
- Never weaken tests to make them pass.
- Do not push or merge without explicit approval.
- Keep final reports under 250 words where practical.
