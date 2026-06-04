# ai-sec

Agent skill for **AI/LLM application security audits**. It guides coding agents through LLM-specific attack surface — the bugs SAST and generic scanners miss because they need to understand prompts, tools, RAG, and agent trust boundaries.

## What it finds

| Class | Focus |
|-------|--------|
| **V1** | Direct prompt injection (user input in system/instruction context) |
| **V2** | Indirect prompt injection (web, files, email, tool output in prompts) |
| **V3** | Dangerous tool definitions (shell, SSRF, arbitrary SQL) |
| **V4** | LLM output in dangerous sinks (`exec`, SQL, `innerHTML`) |
| **V5** | System prompt leakage |
| **V6** | RAG / context window poisoning |
| **V7** | Insecure agent trust boundaries |
| **V8** | LLM-gated security decisions |
| **V9** | Sensitive data in prompts / cross-user context |

The agent maps LLM call sites, traces data flow, runs targeted greps, and produces a prioritized report with attack scenarios and fixes.

## Install

### Cursor (personal skill)

```bash
git clone https://github.com/YOUR_USER/aisecurity-skill.git ~/.cursor/skills/ai-sec
```

Or copy only `SKILL.md` into `~/.cursor/skills/ai-sec/SKILL.md`.

### Claude Code

```bash
git clone https://github.com/YOUR_USER/aisecurity-skill.git ~/.claude/skills/ai-sec
```

### Skills CLI

```bash
npx skills add YOUR_USER/aisecurity-skill
```

Replace `YOUR_USER` with your GitHub username after publishing.

## Usage

Invoke the skill by name or ask for an AI security review. Example prompts:

- **Full repo audit:** `Use the ai-sec skill to security-review this codebase.`
- **Focused area:** `Run an ai-sec audit on the agent tools in src/agents/.`
- **Before ship:** `ai-sec: check our RAG pipeline and chat API for prompt injection.`

The agent follows the workflow in [SKILL.md](./SKILL.md): map attack surface → trace flows → audit tools → report with severity and PoC-style attacker input where possible.

## Examples

Minimal vulnerable vs. safe patterns live under [`examples/`](./examples/). They are teaching samples for reviewers, not runnable apps.

| File | Demonstrates |
|------|----------------|
| [`examples/prompt-injection.py`](./examples/prompt-injection.py) | V1 — instruction vs. user role |
| [`examples/tool-abuse.py`](./examples/tool-abuse.py) | V3 — allowlisted queries vs. raw SQL/SSRF |
| [`examples/rag-poisoning.py`](./examples/rag-poisoning.py) | V6 — retrieved content delimiters |

## Repository layout

```
aisecurity-skill/
├── SKILL.md          # Agent instructions (required for skills)
├── README.md         # This file
├── examples/         # Minimal reference patterns
└── LICENSE
```

## License

MIT — see [LICENSE](./LICENSE).
