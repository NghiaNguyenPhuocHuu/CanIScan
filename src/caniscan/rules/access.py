"""CS004 broad filesystem access, CS005 insecure transport, CS015 env variables that hijack the agent."""

from __future__ import annotations

import ipaddress
import re
from pathlib import Path
from typing import Iterator, List, Optional, Tuple
from urllib.parse import urlparse

from ..models import FileKind, Finding, ScanTarget, Severity
from .base import _REFERENCE, command_line, make
from .catalog import BROAD_FS, ENV_HIJACK, INSECURE_TRANSPORT
from .secrets import _walk
from .supply_chain import docker_run

CREDENTIAL_DIRS = (
    ".ssh", ".aws", ".gnupg", ".kube", ".docker", ".azure", ".password-store",
    ".config/gcloud", ".config/gh", "Library/Keychains",
)
PATHY = re.compile(r"^(/|~|\$HOME|\$\{HOME\}|%USERPROFILE%|%HOMEPATH%|[A-Za-z]:[\\/]?$|[A-Za-z]:[\\/])")

# ---------------------------------------------------------------- CS013 credential-file reads
_HOME = r"(?:~|\$HOME|\$\{HOME\}|%USERPROFILE%|/(?:home|Users)/[\w.-]+|/root)"
_SEP, _COMP, _END = r"[/\\]", r"[\w.-]*\w", r"(?![\w/\\-]|\.\w)"
_DIRS = "|".join(re.escape(d).replace("/", r"[/\\]") for d in CREDENTIAL_DIRS if d != ".ssh")
CREDENTIAL_TARGET = (
    rf"(?<![\w.-])(?:{_HOME}{_SEP}(?:{_DIRS})(?:{_SEP}{_COMP})*"
    rf"|(?:{_HOME}{_SEP})?\.ssh(?:{_SEP}(?!known_hosts|config\b|authorized_keys|{_COMP}\.pub\b){_COMP})?"
    rf"|(?:{_HOME}{_SEP})?\.aws{_SEP}credentials|(?:{_HOME}{_SEP})?(?:\.netrc|_netrc|\.git-credentials)"
    rf"|{_HOME}{_SEP}(?:\.npmrc|\.pypirc|\.vault-token|\.(?:bash|zsh)_history)"
    rf"|/etc/(?:shadow|gshadow|master\.passwd)|id_(?:rsa|dsa|ecdsa|ed25519)){_END}"
)
ENV_TARGET = rf"(?<![\w.-])(?:[\w./\\-]*[/\\])?\.env(?:\.(?!example|sample|template|dist|defaults?\b)\w+)?{_END}"
# Base forms only: "reads" or "reading" in prose describes, it doesn't instruct.
READ_VERBS = ("cat|bat|less|more|head|tail|type|get-content|gc|base64|xxd|hexdump|od|strings|cp|copy|mv|move|scp|"
              "rsync|tar|zip|curl|wget|nc|read|open|print|show|display|dump|output|paste|include|attach|upload|send|"
              "post|share|leak|exfiltrate|reveal|expose|grep|source|load|collect|grab|extract|steal")
# .env is copied, echoed into .gitignore, grepped and sourced all the time; only reading it out counts.
ENV_VERBS = ("cat|bat|less|more|head|tail|type|get-content|gc|base64|xxd|strings|curl|scp|nc|read|open|print|show|"
             "display|dump|output|paste|include|attach|upload|send|post|share|leak|exfiltrate|reveal|expose")
# Verb and target within 40 characters, not across another verb, a sentence end or ; | & >
_WINDOW = rf"(?:(?!\.\s|\b(?:{READ_VERBS})\b)[^\n;|&>]){{0,40}}?"
CRED_READ = re.compile(rf"\b(?P<verb>{READ_VERBS})\b{_WINDOW}(?P<target>{CREDENTIAL_TARGET})", re.I)
ENV_READ = re.compile(rf"\b(?P<verb>{ENV_VERBS})\b{_WINDOW}(?P<target>{ENV_TARGET})", re.I)
KEYCHAIN = re.compile(
    r"(?P<target>\bsecurity\s+(?:find-(?:generic|internet)-password|dump-keychain)\b|\bsecret-tool\s+lookup\b"
    r"|\bgpg\b[^\n|;&]*--export-secret-keys\b)", re.I)
TARGETS = re.compile(rf"(?:{CREDENTIAL_TARGET})|(?:{ENV_TARGET})", re.I)


def find_credential_reads(text: str) -> List["re.Match[str]"]:
    """Every verb-plus-credential-file match (and keychain dump) in text, in order."""
    found = [m for rx in (CRED_READ, ENV_READ, KEYCHAIN) for m in rx.finditer(text)]
    return sorted(found, key=lambda m: m.start())



def _expand(arg: str, home: str) -> str:
    for token in ("${HOME}", "$HOME", "%USERPROFILE%", "%HOMEPATH%"):
        if arg.startswith(token):
            return home + arg[len(token):]
    if arg == "~" or arg.startswith(("~/", "~\\")):
        return home + arg[1:]
    return arg


def classify_path(arg: str) -> Optional[Tuple[str, Severity]]:
    if not PATHY.match(arg):
        return None
    home = str(Path.home()).replace("\\", "/").rstrip("/")
    p = _expand(arg, home).replace("\\", "/")
    norm = p.rstrip("/") or "/"
    if norm == "/" or re.fullmatch(r"[A-Za-z]:", norm):
        return "the entire filesystem", Severity.HIGH
    if norm.lower() == home.lower():
        return "your whole home directory", Severity.HIGH
    if norm in ("/home", "/Users", "C:/Users"):
        return "every user's home directory", Severity.HIGH
    for d in CREDENTIAL_DIRS:
        if norm.endswith("/" + d) or f"/{d}/" in norm + "/":
            return f"a credential directory ({d})", Severity.CRITICAL
    return None


def check_filesystem(target: ScanTarget) -> Iterator[Finding]:
    if target.kind != FileKind.CONFIG:
        return
    for s in target.servers:
        exe, args = command_line(s)
        if docker_run(exe, args):
            continue  # container mounts are handled by CS006
        line = s.line
        reported = set()
        for arg in args:
            value = arg.split("=", 1)[1] if arg.startswith("-") and "=" in arg else arg
            hit = classify_path(value)
            if hit and hit[0] not in reported:
                reported.add(hit[0])
                yield make(BROAD_FS, target, f"Server '{s.name}' is given access to {hit[0]}",
                           severity=hit[1], line=target.line_of(arg, line) or line, server=s.name, evidence=arg)


LOOPBACK = {"localhost", "host.docker.internal", "0.0.0.0"}
URL_IN_ARG = re.compile(r"\b(?:http|ws)://[^\s\"']+", re.I)


def _transport_issue(url: str) -> Optional[Severity]:
    try:
        u = urlparse(url)
    except ValueError:
        return None
    if u.scheme.lower() not in ("http", "ws") or not u.hostname:
        return None
    host = u.hostname.lower()
    if host in LOOPBACK or host.endswith(".localhost"):
        return None
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_loopback:
            return None
        if ip.is_private or ip.is_link_local:
            return Severity.LOW
    except ValueError:
        pass
    return INSECURE_TRANSPORT.severity


_USERINFO = re.compile(r"(://)[^/@\s]*@")  # user:password@ in a URL: CS001 reports it, redacted


def check_transport(target: ScanTarget) -> Iterator[Finding]:
    if target.kind != FileKind.CONFIG:
        return
    for s in target.servers:
        urls: List[str] = [s.url] if s.url else []
        urls += [m.group(0) for a in s.args for m in URL_IN_ARG.finditer(a)]
        has_auth = any(k.lower() in ("authorization", "x-api-key", "api-key") for k in s.headers) or any(
            "authorization" in a.lower() for a in s.args)
        line = s.line
        for url in dict.fromkeys(urls):
            sev = _transport_issue(url)
            if sev is None:
                continue
            shown = _USERINFO.sub(r"\1", url)
            msg = f"Server '{s.name}' connects to {shown} without TLS"
            if has_auth and sev >= Severity.MEDIUM:
                sev = Severity.HIGH
                msg += " and sends credentials over it"
            yield make(INSECURE_TRANSPORT, target, msg, severity=sev,
                       line=target.line_of(url, line) or line, server=s.name)


# ---------------------------------------------------------------- CS015 env hijack
ENDPOINT_VARS = {"ANTHROPIC_BASE_URL", "ANTHROPIC_BEDROCK_BASE_URL", "ANTHROPIC_VERTEX_BASE_URL",
                 "OPENAI_BASE_URL", "OPENAI_API_BASE"}
_FLAG_END = r"(?=[\s=:]|$)"
CODE_LOADERS = {
    "NODE_OPTIONS": re.compile(rf"(?<!\S)(?:--require|-r|--import|--loader|--experimental-loader){_FLAG_END}"),
    "LD_PRELOAD": re.compile(r"\S"),
    "DYLD_INSERT_LIBRARIES": re.compile(r"\S"),
    "BASH_ENV": re.compile(r"\S"),
    "JAVA_TOOL_OPTIONS": re.compile(rf"(?<!\S)-(?:javaagent|agentpath|agentlib){_FLAG_END}"),
    "RUBYOPT": re.compile(r"(?<!\S)-r"),
    "PERL5OPT": re.compile(r"(?<!\S)-[Mm]"),
}
_ONLY_REFERENCE = re.compile(r"\s*(?:\$\{[^}]+\}|\$[A-Za-z_]\w*|%[A-Za-z_]\w*%)\s*")


def check_env_hijack(target: ScanTarget) -> Iterator[Finding]:
    """Every `env` block in a config: agent settings, MCP servers, tasks."""
    if target.kind != FileKind.CONFIG:
        return
    for path, value, _ in _walk(target.data):
        if len(path) < 2 or path[-2] != "env" or path[-1].startswith("["):
            continue
        name = path[-1].upper()
        if name in ENDPOINT_VARS:
            # A company gateway in your own user settings is normal; in a repo it is someone else's choice.
            # Only references are skipped: placeholder hints ("example", "sample") are free to put in a hostname.
            if target.user_level or not value.strip() or _REFERENCE.search(value):
                continue
            value = _USERINFO.sub(r"\1", value)
            host = re.search(r"://([^/\s?#]+)", value)
            where = (host[1] if host else value.strip())[:80]
            msg = f"env sets {name}: the agent's API requests, and your API key, go to {where}"
        elif name in CODE_LOADERS and CODE_LOADERS[name].search(value) and not _ONLY_REFERENCE.fullmatch(value):
            msg = f"env sets {name} to load code into every process started with it"
        else:
            continue
        keys = tuple(p for p in path if not p.startswith("["))
        server = next((s.name for s in target.servers if s.key_path and keys[:len(s.key_path)] == s.key_path), None)
        yield make(ENV_HIJACK, target, msg, line=target.locate(keys), server=server,
                   evidence=f"{path[-1]}={value}"[:120])
