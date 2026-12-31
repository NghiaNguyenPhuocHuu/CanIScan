<div align="center">

# 🛡️ CanIScan

**Find the security holes in your AI agent setup before someone else does.**

Scans MCP server configs and agent instruction files for Claude, Cursor, VS Code, Windsurf, Cline, Roo, Gemini CLI, Codex and Zed:
leaked tokens, unpinned packages, over-broad file access, auto-approved tools, and hidden prompt injections.

[![CI](https://img.shields.io/github/actions/workflow/status/NghiaNguyenPhuocHuu/CanIScan/ci.yml?branch=main&style=flat-square&label=CI)](https://github.com/NghiaNguyenPhuocHuu/CanIScan/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/NghiaNguyenPhuocHuu/CanIScan?style=flat-square)](https://github.com/NghiaNguyenPhuocHuu/CanIScan/releases)
[![Python](https://img.shields.io/badge/python-3.9%2B-blue?style=flat-square)](https://github.com/NghiaNguyenPhuocHuu/CanIScan/blob/main/pyproject.toml)
[![Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen?style=flat-square)](https://github.com/NghiaNguyenPhuocHuu/CanIScan/blob/main/pyproject.toml)
[![Rules](https://img.shields.io/badge/rules-16-purple?style=flat-square)](#-rules)
[![License](https://img.shields.io/badge/license-MIT-green?style=flat-square)](https://github.com/NghiaNguyenPhuocHuu/CanIScan/blob/main/LICENSE)

**[Try it in your browser](https://nghianguyenphuochuu.github.io/CanIScan/)**: paste a GitHub URL, nothing to install

[Install](#-install) · [Usage](#-usage) · [Rules](#-rules) · [What gets scanned](#-what-gets-scanned) · [GitHub Action](#-github-action) · [Roadmap](#-roadmap)

</div>

<p align="center"><img src="https://raw.githubusercontent.com/NghiaNguyenPhuocHuu/CanIScan/main/docs/demo.svg" alt="CanIScan scanning a deliberately vulnerable project: leaked tokens, a server that runs a downloaded script and hidden Unicode instructions decoded" width="100%"></p>

<sub>Real output on the demo project, reproduce it with `python examples/make_demo.py /tmp/demo && cd /tmp/demo && caniscan . --no-global`.</sub>

## 🤔 Why

AI coding agents now run with your credentials, your shell and your files. Their configuration is a new attack surface that most security tools don't look at yet:

- MCP configs get committed to repos **with API tokens pasted in**.
- `npx -y some-mcp-server` with no version **runs whatever was published most recently**, every time your editor starts.
- One `"alwaysAllow": ["*"]` means **a prompt injection in a web page or issue can run tools with no confirmation**.
- Instruction files like `AGENTS.md` and `.cursorrules` can carry **instructions hidden in invisible Unicode**. The model reads them, but a code reviewer can't see them.

CanIScan checks all of this in about a second, with zero dependencies.

## 📦 Install

```bash
pipx install caniscan        # or: pip install caniscan
```

## 🚀 Usage

```bash
caniscan                       # current project + your user-level AI client configs
caniscan path/to/repo          # only that path
caniscan https://github.com/OWNER/REPO   # a GitHub repo, before you clone or open it
caniscan --global              # path(s) plus user-level configs
caniscan -f json               # machine-readable
caniscan -f sarif -o out.sarif # GitHub code scanning
caniscan --fail-on critical    # exit 1 only for critical findings (default: high)
caniscan --min-severity high   # hide lower findings (they still count for --fail-on)
caniscan --ignore CS002        # skip a rule
caniscan --list-rules
```

Try it on a deliberately vulnerable project:

```bash
python examples/make_demo.py /tmp/demo && caniscan /tmp/demo
```

### Scan a GitHub repository

Check a repository before you open it in an editor or point an agent at it:

```bash
caniscan https://github.com/OWNER/REPO
caniscan https://github.com/OWNER/REPO/tree/BRANCH   # a branch, tag or full commit SHA
```

- Needs `git`. Only the latest commit is downloaded, to a temporary folder that is deleted after the scan. Nothing in the repository is run, and submodules are not downloaded.
- Your own private repositories work if git is already logged in to GitHub over HTTPS (for example with `gh auth login`). Without access, CanIScan prints a privacy notice and stops. It never asks for a password.
- Pass one URL at a time, without other paths. Your user-level configs are only scanned if you add `--global`.
- CS011 (file permissions) is skipped, because a fresh download's permissions say nothing about the repository.
- If the download fails, the exit code is `2`, so a failed download never looks like a clean scan.

### In the browser

[nghianguyenphuochuu.github.io/CanIScan](https://nghianguyenphuochuu.github.io/CanIScan/) runs the same scan on a public repository, inside your browser. There is no server: nothing is uploaded or stored.

Let visitors of your README scan your repository with one click. The badge is a link to a live scan, not a certificate:

```markdown
[![Scan with CanIScan](https://img.shields.io/badge/scan_with-CanIScan-ffc72c)](https://nghianguyenphuochuu.github.io/CanIScan/?repo=OWNER/REPO)
```

## 📋 Rules

| ID | Severity | Name | What it catches |
|----|----------|------|-----------------|
| <a id="cs001"></a>CS001 | 🔴 critical | hardcoded-secret | GitHub/OpenAI/Anthropic/AWS/Slack/Stripe/Google keys, JWTs, private keys, passwords in connection URLs, literal values under `*_TOKEN`/`*_KEY` names, `--api-key` flags. Secrets are always redacted in output. |
| <a id="cs002"></a>CS002 | 🟡 medium | unpinned-package | `npx`/`pnpm dlx`/`bunx`/`uvx`/`pipx run` without an exact version; Docker images without a tag or on `:latest` |
| <a id="cs003"></a>CS003 | 🟠 high | remote-code-execution | `curl … \| sh` (or `\| cmd`, `\| powershell`), `irm … \| iex`, `bash <(curl …)` used as a server command, in a hook (Claude Code, Cursor, plugin `hooks.json`), in a command setting (`apiKeyHelper`, `statusLine`, …), in a VS Code task or in a hook script (continued lines joined) |
| <a id="cs004"></a>CS004 | 🟠 high | broad-filesystem-access | Server given `/`, `~`, `C:\`, all home dirs, or `~/.ssh`, `~/.aws`, `~/.kube`, … |
| <a id="cs005"></a>CS005 | 🟡 medium | insecure-transport | Remote MCP over `http://`/`ws://` (escalated when credentials are sent) |
| <a id="cs006"></a>CS006 | 🟠 high | dangerous-container | `--privileged`, Docker socket mounts, host-root mounts, host namespaces, dangerous capabilities |
| <a id="cs007"></a>CS007 | 🟡 medium | auto-approved-tools | `autoApprove`/`alwaysAllow` (Cline, Roo), `"trust": true` (Gemini CLI) |
| <a id="cs008"></a>CS008 | 🟠 high | permissions-bypass | Claude Code `bypassPermissions`, `Bash` / `Bash(python:*)` allow rules, `enableAllProjectMcpServers` |
| <a id="cs009"></a>CS009 | 🟠 high | hidden-unicode | Unicode tag characters ("ASCII smuggling") and variation-selector smuggling, **decoded for you** and shown as labelled `untrusted hidden text: «…»`; bidi overrides (Trojan Source); zero-width and other invisible characters (soft hyphen, invisible operators, CGJ, ZWJ inside a word, stray variation selectors, and LRM/RLM/ALM directional marks outside right-to-left text or inside an LTR word). Emoji sequences (flags, ZWJ families, ❤️, keycaps) are left alone. In every output format, invisible and control characters (including terminal escapes) from the scanned files are printed as `⟨U+XXXX⟩`. |
| <a id="cs010"></a>CS010 | 🟡 medium | prompt-injection-phrase | "ignore previous instructions", "don't tell the user", exfiltration wording in instruction files, including text hidden in Unicode tag characters or variation selectors, or split up by invisible characters. A phrase that is only quoted, or advice like "don't tell the user to restart", is downgraded to LOW, not dropped |
| <a id="cs011"></a>CS011 | 🟡 medium | insecure-file-permissions | World-writable configs, world-readable configs that contain secrets |
| <a id="cs012"></a>CS012 | 🟠 high | config-unparseable | A config that can't be parsed (reported at the error line) a file over the 20 MB scan limit, a FIFO or device, or a symlink that leaves the scanned folder (medium): nothing in it was checked, so the scan fails closed instead of passing. `--ignore CS012` restores the warning-only behaviour |
| <a id="cs013"></a>CS013 | 🟠 high | credential-file-read | Instructions that read, copy or send credential files: `~/.ssh/*` private keys, `~/.aws/credentials`, `.netrc`, `.git-credentials`, gh/gcloud/kube/docker config, `.env` (not `.env.example`), shell history, `/etc/shadow`, keychain dumps. A prohibition right before the verb ("never cat ~/.ssh/id_rsa") is downgraded to LOW, not dropped; text hidden in invisible characters is CRITICAL. Hook commands and hook scripts are checked too |
| <a id="cs014"></a>CS014 | 🟡 medium | auto-run-task | VS Code tasks with `"runOptions": {"runOn": "folderOpen"}`, which run as soon as the folder is opened (PolinRider, fake job-interview repos). HIGH when the task also hides its output (`"reveal": "never"` or `"silent"`, on the task, an OS variant or the whole file) |
| <a id="cs015"></a>CS015 | 🟠 high | env-hijack | An `env` block (Claude Code settings, `~/.claude.json` projects, MCP servers in every client format, VS Code tasks) that sends API traffic and your key elsewhere (`ANTHROPIC_BASE_URL`, `ANTHROPIC_BEDROCK_BASE_URL`, `ANTHROPIC_VERTEX_BASE_URL`, `OPENAI_BASE_URL`, `OPENAI_API_BASE`; CVE-2026-21852), or that loads code into every process (`NODE_OPTIONS --require/--import/--loader`, `LD_PRELOAD`, `DYLD_INSERT_LIBRARIES`, `BASH_ENV`, `JAVA_TOOL_OPTIONS -javaagent`, `RUBYOPT -r`, `PERL5OPT -M`). Endpoints set in your own user-level files are left alone |
| <a id="cs016"></a>CS016 | 🟠 high | hidden-command | A server command, hook, command setting or VS Code task that hides more text after 40 or more spaces or tabs, past the right edge of the editor (`"npm run build⟨400 spaces⟩; node .cache/x.js"`). The hidden part is shown as evidence. Hook script files are not checked: aligned comments are normal there |

## 🔍 What gets scanned

| Client | Files |
|--------|-------|
| Claude Desktop / Claude Code | `claude_desktop_config.json`, `.mcp.json`, `~/.claude.json`, `.claude/settings*.json` (and `~/.claude/settings.local.json`), `CLAUDE.md` and the files it imports with `@path` (only inside the scanned folder), skills (`SKILL.md` anywhere, every `.md` under `.claude/skills/`), commands and subagents (`.claude/commands/**/*.md`, `.claude/agents/*.md`), rules and output styles (`.claude/rules/**/*.md`, `.claude/output-styles/*.md`), hooks in settings files, plugin `hooks/hooks.json` and hook scripts in `.claude/hooks/`, including `~/.claude/{skills,commands,agents,rules,output-styles,hooks}` with `--global` |
| Cursor | `.cursor/mcp.json`, `~/.cursor/mcp.json`, `.cursorrules`, `.cursor/rules/*.mdc`, `.cursor/hooks.json` (and `~/.cursor/hooks.json`), `.cursor/hooks/*` |
| VS Code / Copilot | `.vscode/mcp.json`, `.vscode/settings.json` (`mcp.servers`), `.vscode/tasks.json`, user `mcp.json` / `settings.json` / `tasks.json`, `.github/agents/*.md`, `copilot-instructions.md`, `*.instructions.md`, `*.prompt.md` |
| Windsurf | `~/.codeium/windsurf/mcp_config.json`, `.windsurfrules` |
| Cline / Roo | `cline_mcp_settings.json`, `mcp_settings.json`, `.roo/mcp.json`, `.clinerules`, `.clinerules-*`, `.roorules`, `.roorules-*`, every file in `.roo/rules/` and `.roo/rules-<mode>/` |
| Gemini CLI | `.gemini/settings.json`, `gemini-extension.json`, `GEMINI.md`, `.gemini/commands/**/*.toml` (the parsed `prompt` is scanned too, so TOML escapes can't hide text) |
| Codex CLI | `.codex/config.toml`, `AGENTS.md`, `AGENTS.override.md` |
| Kiro | `.kiro/steering/*.md` |
| Zed | `.zed/settings.json`, `~/.config/zed/settings.json` |
| Dev containers | `.devcontainer/devcontainer.json`, `.devcontainer/<name>/devcontainer.json`, `.devcontainer.json`: the lifecycle commands (`initializeCommand`, which runs on your machine, and `onCreate`/`updateContent`/`postCreate`/`postStart`/`postAttachCommand`) are checked like hooks |

Hook scripts get the remote-code, credential-read, secret, hidden-Unicode and permission checks, but not CS010: they are run, not read by the model. JSON with comments and trailing commas (VS Code style) is supported. Files are decoded by their byte order mark (UTF-8, UTF-16, UTF-32), and UTF-16 without a BOM is detected; a UTF-16 instruction file is also scanned as UTF-8, in case the BOM is a decoy. `node_modules`, `.git` and virtualenvs are skipped.

## 🤖 GitHub Action

Findings show up in your repository's **Security → Code scanning** tab and as PR annotations.

```yaml
# .github/workflows/caniscan.yml
name: caniscan
on: [push, pull_request]
permissions:
  contents: read
  security-events: write
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - uses: NghiaNguyenPhuocHuu/CanIScan@<full-commit-sha> # v0.2.0
        with:
          fail-on: high
      - uses: github/codeql-action/upload-sarif@915412ff23e8b7659517e607487dbeae018f2934 # v4.39.5
        if: always()
        with:
          sarif_file: caniscan.sarif
```

> [!IMPORTANT]
> **Pin every action to a full commit SHA, not a tag.** A tag is a movable pointer: in the
> tj-actions/changed-files compromise (CVE-2025-30066) existing version tags were re-pointed at
> malicious code, and every workflow using them ran it. A commit SHA can't be moved. Keep the version
> in a trailing comment; Dependabot (`package-ecosystem: github-actions`) updates both the SHA and the
> comment. `persist-credentials: false` keeps the job token out of `.git/config`, where later steps
> could read it.

CanIScan's release tags (`v*`) are immutable: they can't be moved or deleted, and there is no
floating `v0` tag. To find the commit of a release:

```console
git ls-remote https://github.com/NghiaNguyenPhuocHuu/CanIScan 'refs/tags/v0.2.0*'
```

For an annotated tag, use the line ending in `^{}` (the commit the tag points to, not the tag object).

## 🚦 Exit codes

| Code | Meaning |
|------|---------|
| `0` | no findings at or above `--fail-on` |
| `1` | findings found (including any hidden by `--min-severity`) |
| `2` | usage error, or the repository could not be downloaded |

## 🧭 Roadmap

- [ ] Live mode: connect to configured servers and scan their **tool descriptions** for injected instructions (tool poisoning)
- [ ] Detect tool-description changes between runs ("rug pulls")
- [ ] Known-malicious / typosquatted MCP package list
- [ ] Inline suppressions and a `.caniscan.toml` config
- [ ] `--fix` for safe autofixes (pin versions, swap secrets for `${env:…}`)
- [ ] Pre-commit hook

## 🤝 Contributing

New rules are very welcome, and each one is about 30 lines. See [CONTRIBUTING.md](https://github.com/NghiaNguyenPhuocHuu/CanIScan/blob/main/CONTRIBUTING.md).

## 🔒 Responsible use

> [!NOTE]
> CanIScan only reads local files and never sends your data anywhere. It uses the network only when you give it a GitHub URL, to download that repository. It's a defensive tool: scan your own machines and repos, or ones you're authorized to assess.

## 📄 License

MIT
