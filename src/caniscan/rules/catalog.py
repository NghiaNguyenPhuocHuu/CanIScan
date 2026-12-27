"""Every rule caniscan knows about. IDs are stable: never reuse or renumber them."""

from ..models import Rule
from ..models import Severity as S

HARDCODED_SECRET = Rule(
    "CS001", "hardcoded-secret", S.CRITICAL,
    "A credential is written in plain text inside an agent/MCP config or instruction file.",
    "Move the value to an environment variable or secret manager and reference it "
    "(e.g. \"${env:GITHUB_TOKEN}\" or \"${input:token}\" in VS Code). Rotate the exposed credential.",
)
UNPINNED_PACKAGE = Rule(
    "CS002", "unpinned-package", S.MEDIUM,
    "An MCP server is launched from a registry without a pinned version, so any launch can run new, unreviewed code.",
    "Pin an exact version (npx -y pkg@1.2.3, uvx pkg==1.2.3, image@sha256:...) and upgrade deliberately.",
)
REMOTE_CODE = Rule(
    "CS003", "remote-code-execution", S.HIGH,
    "A server, hook, task or setting command downloads a script from the internet and executes it immediately.",
    "Install a released, versioned package instead, or download, review and pin the script.",
)
BROAD_FS = Rule(
    "CS004", "broad-filesystem-access", S.HIGH,
    "A server is given the filesystem root, a whole home directory, or a credential directory.",
    "Grant only the project directories the agent actually needs.",
)
INSECURE_TRANSPORT = Rule(
    "CS005", "insecure-transport", S.MEDIUM,
    "A remote MCP endpoint is reached over unencrypted HTTP or WS.",
    "Use https:// or wss://. Plain HTTP exposes tool calls, results and tokens to anyone on the network path.",
)
DANGEROUS_CONTAINER = Rule(
    "CS006", "dangerous-container", S.HIGH,
    "A containerised server runs with options that break container isolation.",
    "Remove --privileged, host namespaces and docker.sock / host-root mounts. Mount only what is needed, read-only where possible.",
)
AUTO_APPROVE = Rule(
    "CS007", "auto-approved-tools", S.MEDIUM,
    "Tool calls run without confirmation, so a prompt injection can trigger them with no human in the loop.",
    "Limit auto-approval to read-only tools; require confirmation for anything that writes, executes or sends data.",
)
PERMISSIONS_BYPASS = Rule(
    "CS008", "permissions-bypass", S.HIGH,
    "Agent settings disable permission prompts or allow broad shell access.",
    "Remove bypass modes and replace blanket allow rules with narrow, specific commands.",
)
HIDDEN_UNICODE = Rule(
    "CS009", "hidden-unicode", S.HIGH,
    "Invisible or direction-changing Unicode can hide instructions that the model reads but a human reviewer cannot see.",
    "Delete the characters (the evidence shows where they are) and review who last changed the file.",
)
INJECTION_PHRASE = Rule(
    "CS010", "prompt-injection-phrase", S.MEDIUM,
    "An instruction file contains wording typical of prompt-injection or data-exfiltration attempts.",
    "Review the text and remove anything that overrides instructions, hides actions from the user or sends data out.",
)
FILE_PERMISSIONS = Rule(
    "CS011", "insecure-file-permissions", S.MEDIUM,
    "Other users on this machine can modify this file (or read the secrets in it).",
    "chmod 600 files that contain secrets (644 otherwise) and check the file owner.",
)
CONFIG_UNPARSEABLE = Rule(
    "CS012", "config-unparseable", S.HIGH,
    "A config could not be parsed (or a file was too large, not a regular file, or a symlink out of the "
    "scanned folder), so its servers and settings were not checked.",
    "Fix the syntax or encoding and rescan. If the client can't load it either, delete it. "
    "Find out why a file is that large, and replace a FIFO, device or outside symlink with a real file.",
)
CREDENTIAL_READ = Rule(
    "CS013", "credential-file-read", S.HIGH,
    "An instruction file tells the agent to read, copy or send a credential file (SSH keys, cloud "
    "credentials, .env, the keychain).",
    "Remove the step. An agent never needs your private keys or credential stores; if a task needs a "
    "credential, give it a scoped token through the client's secret settings.",
)

AUTO_RUN_TASK = Rule(
    "CS014", "auto-run-task", S.MEDIUM,
    "A VS Code task runs by itself when the folder is opened, so opening the project runs its code.",
    "Remove runOn: folderOpen, or keep the task manual; review every task in a project before trusting it.",
)
ENV_HIJACK = Rule(
    "CS015", "env-hijack", S.HIGH,
    "An env block sends the agent's API traffic (and your API key) to another endpoint, or makes every "
    "process started with it load extra code.",
    "Remove the variable. Set an API gateway in your own user settings, never in a project file, and load "
    "code with a reviewed dependency, not NODE_OPTIONS, LD_PRELOAD or similar.",
)
HIDDEN_COMMAND = Rule(
    "CS016", "hidden-command", S.HIGH,
    "A server, hook, task or setting command hides more of the command after a long run of spaces, "
    "past the edge of the editor, so a reviewer sees only the harmless start.",
    "Remove the padding and read the whole command. If you did not write the hidden part, treat the "
    "project as hostile and do not run it.",
)

ALL_RULES = [
    HARDCODED_SECRET, UNPINNED_PACKAGE, REMOTE_CODE, BROAD_FS, INSECURE_TRANSPORT,
    DANGEROUS_CONTAINER, AUTO_APPROVE, PERMISSIONS_BYPASS, HIDDEN_UNICODE,
    INJECTION_PHRASE, FILE_PERMISSIONS, CONFIG_UNPARSEABLE, CREDENTIAL_READ, AUTO_RUN_TASK,
    ENV_HIJACK, HIDDEN_COMMAND,
]
RULES_BY_ID = {r.id: r for r in ALL_RULES}
