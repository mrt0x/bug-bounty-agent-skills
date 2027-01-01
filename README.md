# Bug Bounty Agent Skills — WebApp · API · Android

A **compact, carefully engineered** library of **15 agent skills** for authorized
bug-bounty and application security testing, focused on three domains and nothing
else: **web applications, APIs, and Android apps**. Every skill is a single
`SKILL.md` written to the open [Agent Skills standard](https://agentskills.io/specification) —
one file, every AI coding agent.

> **Authorization required.** These skills are for **authorized security testing
> only** — assets you own or have explicit written permission to test (a bug-bounty
> program's scope, a signed engagement). Unauthorized testing is illegal in most
> jurisdictions and breaks the rules of every bug-bounty platform. The skills are a
> methodology; the discipline and the authorization are yours.

---

## Design principles

This is a deliberate rebuild around **quality over quantity**. It replaces an
earlier 90-plus-skill library that had heavy overlap, inconsistent quality, and
scope far beyond its name.

- **Three domains, on purpose.** WebApp, API, Android. Cloud/infra, iOS, OSINT,
  Web3, and LLM-specific skills were removed so what remains is deep and
  maintainable.
- **Grouped by testing mental-model, not one-skill-per-CVE.** Related classes that
  share a setup and workflow live together, so you load less to do more.
- **A shared core, referenced not repeated.** `methodology`, `recon`, and
  `reporting` hold the discipline every domain reuses (scope/authz gating, the
  two-account test method, verify-or-kill gates, evidence hygiene). The domain
  skills point at the core instead of restating it — minimal duplication.
- **Evidence-based, low false-positive.** Every class carries explicit validation
  gates ("what counts as proof"), false-positive traps, and remediation — not
  payload dumps.
- **Clear activation triggers.** Each skill's `description` says exactly when to
  use it and when not, and names the skill that owns adjacent territory.

---

## The 15 skills

### Core (shared by every domain)
| Skill | What it owns |
|---|---|
| `methodology` | Scope/authz gate, ownership & soft-404 triage, hypothesis-driven coverage, the 7-Question verify-or-kill gate, false-positive elimination (layer-ordering trap, marker discipline, body-diff, cross-validation), pre-severity gate, data-minimization, blocker decision trees, retraction discipline |
| `recon` | Attack-surface mapping: passive-first subdomain enum, source-leak discovery (maps/.git/.env/swagger), SPA→API route extraction, shadow-API diffing, param discovery, stack→bug-class map |
| `reporting` | Impact-first report templates (H1/Bugcrowd/Intigriti/YWH), CVSS 3.1/4.0, downgrade counters, evidence capture & redaction, pre-submit checklist |

### Web application
| Skill | Classes |
|---|---|
| `web-auth-access-control` | AuthN, sessions, MFA, password reset, JWT crypto, OAuth/OIDC, SAML/SSO, IDOR & broken access control, ATO chains |
| `web-injection` | SQLi, NoSQLi, LDAP/XPath, command and argument injection, SSTI, XXE (input→interpreter) |
| `web-server-side` | SSRF (+ cloud-metadata), LFI/traversal, deserialization, file-upload→RCE, file processors, CRLF/header injection, HTTP request smuggling, host-header, foothold→RCE map |
| `web-cache` | Web cache deception, cache poisoning, cache-key flaws, Next.js cache bugs, safe two-account proof |
| `web-client-side` | XSS (reflected/stored/DOM), HTML injection, DOM clobbering/postMessage, CSRF, CORS, clickjacking, open redirect, WebSocket/CSWSH |
| `web-business-logic` | Price/numeric abuse, workflow & state confusion, coupon/credit abuse, race conditions (HTTP/2 single-packet) |
| `web-framework-bugs` | Framework-specific, version-gated surfaces after fingerprinting: Spring Boot (Actuator, H2, Spring4Shell), Laravel (Ignition, Telescope, APP_KEY), Next.js (React2Shell and the 2026 RCEs, middleware bypass, `/_next/image`, Server Actions), ASP.NET/IIS (ViewState, machineKey, SharePoint ToolShell) |

### API
| Skill | Classes |
|---|---|
| `api-discovery-testing` | REST/GraphQL/gRPC discovery, OpenAPI/Swagger mining, shadow/versioned APIs, excessive data exposure, rate-limit/resource abuse, misconfig, SSRF-via-arg, protocol mechanics |
| `api-auth-authorization` | BOLA (object-level), BFLA (function-level), broken API auth, mass assignment, sensitive-flow abuse, server-side parameter pollution |

### Android
| Skill | Classes |
|---|---|
| `android-static-analysis` | APK acquisition, MobSF, jadx/apktool, manifest review, hardcoded secrets/endpoints, Firebase, pinning config, crypto/storage indicators |
| `android-dynamic-analysis` | Frida/Objection, TLS interception, cert-pinning & root-detection bypass, runtime hooking, insecure-storage proof, MobSF dynamic |
| `android-components-network` | Exported components, deep links & App Links, intent injection/redirection, WebView, content providers, Android→API chaining |

A typical flow: **`methodology` → `recon` → one or more domain skills → `reporting`.**

---

## Install — one `SKILL.md`, every agent

Keep the clone in your home folder (for example `~/bug-bounty-agent-skills`), **not inside a
target or program folder**, so the skills are not tied to one target.

```bash
git clone https://github.com/mrt0x/bug-bounty-agent-skills.git ~/bug-bounty-agent-skills
cd ~/bug-bounty-agent-skills
```

Then pick **one** of these. Both install into every agent found on your machine.

**Link** (recommended): edits and `git pull` go live at once.
```bash
./install.sh --link
```

**Copy**: run it again after every update.
```bash
./install.sh
```

For Claude Code the skills go to `~/.claude/skills`, which is user-wide, so they apply to every
project and target. An existing real folder with the same name is moved to
`~/.claude/skills-backup` (outside `skills/`, so it is never loaded twice).

Skills live **flat** under `skills/<name>/SKILL.md`, which every agent discovers.

| Agent | Global skills dir |
|---|---|
| Claude Code | `~/.claude/skills/` |
| opencode | `~/.config/opencode/skills/` |
| Gemini CLI | `~/.gemini/skills/` |
| GitHub Copilot | `~/.config/github-copilot/skills/` |
| Codex CLI | `~/.codex/skills/` |
| Cursor | `~/.cursor/skills/` |
| Universal | `~/.agents/skills/` |

Manual install for a single agent:
```bash
cp -r skills/* ~/.claude/skills/            # Claude Code (global)
cp -r skills/* ~/.config/opencode/skills/   # opencode (global)
```

Start a new session after installing. Only a skill's `name` + `description` occupy
context until your request matches it — installing all 15 costs little (descriptions are ~450 characters each)
until one activates. Hint explicitly by name when you want to, e.g. "use the
`web-auth-access-control` skill."

---

## Validation

```bash
python3 scripts/validate.py skills
```
Checks every skill for valid frontmatter, `name`↔directory match, kebab-case names,
description length (≤1024 chars) and a trigger clause, dead cross-references, and
the doubled-delimiter artifact. The same check runs in CI on every push/PR
(`.github/workflows/validate.yml`).

---

## Scope — what's intentionally *not* here

To keep the library deep and maintainable, these are out of scope: cloud/infra and
Kubernetes, enterprise/IdP (Entra/Okta/VPN/vCenter) attack chains, iOS, OSINT
tradecraft, Web3/smart-contract auditing, and LLM/AI-specific testing. If you need
those, they belong in a different, dedicated library.

---

## License & attribution

MIT — see [LICENSE](LICENSE). This project traces its lineage to
[Agentic-Bug-Hunter](https://github.com/Awarexone/Agentic-Bug-Hunter) (MIT) by
Awarexone, which remains the credited origin of the original bug-bounty workflow.
The current library is a ground-up rebuild: re-scoped to three domains,
consolidated to 15 skills, and substantially rewritten.

## Security & terms

Found a skill that leaks something it shouldn't, or teaches something
irresponsible? See [SECURITY.md](SECURITY.md). Usage terms: [TERMS.md](TERMS.md).
