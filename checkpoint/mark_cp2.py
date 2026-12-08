#!/usr/bin/env python3
"""
INF 345 - Checkpoint 2 marker. Tuesday 8 December 2026.      THIS FILE IS THE RUBRIC.

Run it from the root of your repository (Linux, macOS or WSL; Python 3.9+, git, PyYAML):

    python3 checkpoint/mark_cp2.py                     # all six blocks, on your last COMMIT
    python3 checkpoint/mark_cp2.py --pr-body pr.md     # also checks a copy of your PR description
    python3 checkpoint/mark_cp2.py --block gitops      # one block, exactly as the Checks run does

You do not have to run it. The Checks workflow runs it on every push, and its log is the
evidence you quote. Some rules need a tool: kubernetes-validate (block 1), terraform
(block 5), and the Prometheus client library to start the app (blocks 1 and 6; promtool is
used when it is installed). Without the tool, that rule says NOT CHECKED. The workflow
installs everything. After the deadline the lecturer runs his own copy of this file on a
GitHub machine; that run also looks for the log lines you quote in your real logs.

THE RULES ARE THE COURSE'S OWN. They come from the markers you ran for your milestones,
which sit next to this file, unchanged: mark_m4.py (Week 9), mark_m5.py (Week 10),
check_iac.py (Week 11) and mark_m6.py (Week 12). A few more are what a real cluster checks
and a milestone marker could not: the API server's own checks, whether the container's
command starts the app, its memory limit, its namespace. BLOCK_RULES lists every rule.

HOW IT SCORES: six blocks of 15 points. Your repository has one fault in each block.

  10 points  the fix: every rule of the block holds.
   5 points  the diagnosis, in your pull request description, under the block's heading
             (### 1 to ### 6). It counts only once the fix counts.
               Step      1  the Checks step that showed the fault, by its name
               Log line  2  ONE line copied from that step's log, from a run where the step
                            FAILED, in backticks. The official run checks that it is really
                            there. A step name, a file name, a command or the text of a rule
                            is not a log line.
               Changed   1  a file your pull request changed that this block's rules read
               Words     1  at least 10 words of your own: what was wrong, why the fix works
             The same text under two blocks counts once.
  10 points  live: you explain one block to the lecturer, on the day or at the final demo.
             That part is not in this file, so the marker's maximum is 90.

  Gate: a credential anywhere in the history (any branch, any commit) scores 0.
  The exit code is 0 only at 90 (with --block: 0 only if every rule of the block holds).
"""

import argparse
import copy
import difflib
import errno
import fnmatch
import hashlib
import importlib.util
import json
import os
import posixpath
import re
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import types
import urllib.error
import urllib.request
import uuid

try:
    import yaml  # noqa: F401  (the course markers need it; checked in course())
except ImportError:
    yaml = None

VERSION = "cp2-2026-12-08 (6 blocks)"
HERE = os.path.dirname(os.path.abspath(__file__))
FIX_POINTS, DIAG_POINTS, LIVE_POINTS = 10, 5, 10
DIAG_PARTS = {"step": 1, "log line": 2, "file": 1, "words": 1}      # adds up to DIAG_POINTS
MIN_WORDS = 10        # words of the student's own in a diagnosis, outside backticks
MIN_QUOTE = 8         # non-space characters in a quoted log line
MIN_QUOTE_WORDS = 3   # and words: a line, or a real part of one - not a single term
APP_START_SECONDS = 20
MIN_MEMORY, MIN_MEMORY_TEXT = 48 * 1024 ** 2, "48Mi"
APP_NEEDS = "about 23 MiB"    # what the notes service uses once it answers (Python 3.14)
SANDBOX_PORT = int(os.environ.get("CP2_SANDBOX_PORT", "8080"))   # the port inside the sandbox
SECRET_NAME = "app-secret"   # created on the cluster, never in Git (Week 9)

BLOCKS = {1: "deployment", 2: "services", 3: "config", 4: "gitops", 5: "terraform",
          6: "observability"}
BLOCK_NAMES = {1: "Deployment", 2: "Services and probes", 3: "Configuration and secrets",
               4: "GitOps", 5: "Terraform", 6: "Observability"}
# The steps of .github/workflows/checks.yml that run this file, one per block.
STEP_NAMES = {1: "Deployment checks", 2: "Service and probe checks", 3: "Configuration checks",
              4: "GitOps checks", 5: "Terraform checks", 6: "Observability checks"}
MAX_SCORE = len(BLOCKS) * (FIX_POINTS + DIAG_POINTS)

# What must be true. Every rule is checked whatever fault you were given.
BLOCK_RULES = {
    1: ["every file in k8s/ is valid Kubernetes 1.36 (kubernetes-validate --strict), and the "
        "API server accepts the Deployment: its selector matches the Pod labels and never "
        "changes, a rolling update can make progress, and no request is above its limit",
        "M4's gates: one Deployment of this repository's image, a Service, nothing unsafe",
        "M4 'it deploys': 2 or more replicas, runAsNonRoot: true, and the kubelet can verify "
        "that the user is not root (a numeric USER in the Dockerfile, or runAsUser)",
        "the container starts: its command (the Deployment's command and args, else the "
        "Dockerfile's CMD) runs in the image's WORKDIR, and the app answers GET /healthz",
        f"CPU and memory requests and limits, and a memory limit of at least {MIN_MEMORY_TEXT} "
        f"(the app uses {APP_NEEDS} once it runs)"],
    2: ["M4 'it serves': a Service selects the Deployment's Pods (the labels in its selector), "
        "and its targetPort reaches the port the app listens on (PORT in the ConfigMap)",
        "M4 'the probes are real': readiness and liveness probes, httpGet /healthz on that port"],
    3: ["M4's gate: no Secret and no secret value in k8s/ (app-secret is created on the "
        "cluster)",
        "M4 'it is configured': PORT and one more setting from the ConfigMap, under keys that "
        "exist and not overridden in the Deployment; a value from app-secret",
        "the Pods can read their ConfigMap: it is in the Deployment's namespace (no namespace "
        "means the Application's destination)"],
    4: ["M5's Application: argocd/ holds one Application for this repository, its spec has "
        "only real fields, and its path is a folder that exists",
        "Argo CD can render the path, and targetRevision is a branch of this repository",
        "M5 'it heals': automated sync (spec.syncPolicy.automated) with prune: true and "
        "selfHeal: true; replicas set in Git",
        "M5 'build is separated from deploy': a workflow builds and pushes the image; no "
        "workflow deploys or holds cluster credentials",
        "M5 'pinned': every image is pinned to a full commit SHA of this repository, never "
        "latest",
        "M5 'reversible': the README's Rollback section names git revert"],
    5: ["Week 11's gate: infra/ holds the Terraform (*.tf files)",
        "no Terraform state is committed, and .gitignore keeps state files out",
        "Week 11's static checks: the provider pinned with an upper bound, the lock file "
        "committed and inside that constraint, every variable described and with a default, "
        "only the Docker provider (with no host setting)",
        "terraform init, validate, fmt -check and plan succeed on the committed infra/",
        "the container can be reached: ports.internal is the port the app listens on (its "
        "PORT)"],
    6: ["M6: the prometheus.io annotations are on the Pod template, as strings, on the "
        "container's port",
        "the app starts, and GET /metrics answers 200 and parses (promtool check metrics)",
        "M6: a counter and a histogram of your own, and both count the checker's requests",
        "M6: the route label is the route, not the URL (20 random paths add fewer than 10 "
        "series)",
        "M6: the dashboard has 4 panels with Prometheus queries, every metric name exists in "
        "/metrics, rate() of your counter and histogram_quantile() of your histogram"],
}
RULE_TEXTS = [r for rules in BLOCK_RULES.values() for r in rules]

# The files each block's rules read: the "Changed:" part of a diagnosis names one of them.
BLOCK_FILES = {1: ("k8s/", "Dockerfile"), 2: ("k8s/",), 3: ("k8s/",),
               4: ("argocd/", ".github/workflows/", "k8s/", "README"),
               5: ("infra/", ".gitignore"), 6: ("src/", "k8s/", "dashboards/")}


class MarkerError(Exception):
    pass


# =================================================================== helpers

def run(cmd, cwd=None, env=None, timeout=120, input_bytes=None):
    """Run a command; never raises. Returns (rc, output) with stderr merged."""
    try:
        p = subprocess.run(cmd, cwd=cwd, env=env, input=input_bytes, timeout=timeout,
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        return p.returncode, p.stdout.decode("utf-8", "replace")
    except subprocess.TimeoutExpired as e:
        return 124, (e.stdout or b"").decode("utf-8", "replace") + f"\n[timed out after {timeout}s]"
    except OSError as e:
        return 127, str(e)


def git(repo, *args, timeout=120):
    rc, out = run(["git", "-C", repo, *args], timeout=timeout)
    if rc != 0:
        raise MarkerError(f"git {' '.join(args)} failed: {out.strip()[:300]}")
    return out


def read_tree(repo, rev):
    """{path: (mode, bytes)} for every file in a commit: the committed bytes and modes."""
    p = subprocess.run(["git", "-C", repo, "ls-tree", "-r", "-z", rev],
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if p.returncode != 0:
        raise MarkerError(f"cannot read commit {rev}: {p.stderr.decode(errors='replace')[:200]}")
    entries = []
    for rec in p.stdout.split(b"\0"):
        if not rec:
            continue
        meta, path = rec.split(b"\t", 1)
        mode, kind, sha = meta.decode().split()
        if kind == "blob":
            entries.append((path.decode("utf-8", "replace"), mode, sha))
    blobs = {}
    if entries:
        req = "".join(sha + "\n" for _, _, sha in entries).encode()
        p = subprocess.run(["git", "-C", repo, "cat-file", "--batch"], input=req,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        data, pos = p.stdout, 0
        while pos < len(data):
            nl = data.index(b"\n", pos)
            sha, _, size = data[pos:nl].decode().split()
            start = nl + 1
            blobs[sha] = data[start:start + int(size)]
            pos = start + int(size) + 1
    return {path: (mode, blobs[sha]) for path, mode, sha in entries}


def safe_parts(path):
    parts = path.split("/")
    if not path or path.startswith("/") or ".." in parts:
        return None
    return parts


def write_file(dest, path, mode, data):
    """One committed file on disk. Shell scripts get Linux line endings and the executable
    bit, so starting the app never depends on how the file was committed."""
    parts = safe_parts(path)
    if parts is None or mode == "120000":
        return                                        # no symlinks, nothing outside dest
    full = os.path.join(dest, *parts)
    try:
        os.makedirs(os.path.dirname(full), exist_ok=True)
        is_script = path.endswith(".sh")
        if is_script:
            data = data.replace(b"\r\n", b"\n")
        with open(full, "wb") as f:
            f.write(data)
        os.chmod(full, 0o755 if (mode == "100755" or is_script) else 0o644)
    except OSError:
        pass                                          # a file and a folder of the same name


def write_tree(tree, dest):
    for path, (mode, data) in tree.items():
        write_file(dest, path, mode, data)


def text(tree, path):
    item = tree.get(path)
    return None if item is None else item[1].decode("utf-8", "replace")


def rule(ok, detail=""):
    return {"ok": ok, "detail": detail}


def short(s, n=300):
    s = " ".join((s or "").split())
    return s if len(s) <= n else s[:n - 3] + "..."


def tail(output, n=6):
    lines = [ln for ln in (output or "").strip().splitlines() if ln.strip()]
    return " | ".join(lines[-n:])[:400]


def find_tool(env_name, name):
    p = os.environ.get(env_name)
    if p:
        return p if os.path.exists(p) else None
    return shutil.which(name)


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


_NO_PROXY = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def http_status(url, timeout=2):
    """The status code of GET url, straight to the address (never through a proxy)."""
    try:
        with _NO_PROXY.open(url, timeout=timeout) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code
    except Exception:
        return None


def has_prometheus_client():
    return importlib.util.find_spec("prometheus_client") is not None


# ======================================================= the course's markers

_COURSE = {}
COURSE_FILES = {"M4": "mark_m4.py", "M5": "mark_m5.py", "C": "check_iac.py", "M6": "mark_m6.py"}


def course(key):
    """The course's own marker, imported from the folder this file is in."""
    if key not in _COURSE:
        if yaml is None:
            raise MarkerError("PyYAML is not installed: python3 -m pip install pyyaml "
                              "(or: sudo apt install python3-yaml)")
        path = os.path.join(HERE, COURSE_FILES[key])
        if not os.path.isfile(path):
            raise MarkerError(f"{COURSE_FILES[key]} is missing next to this file - the rules "
                              f"of this checkpoint come from it")
        spec = importlib.util.spec_from_file_location(f"cp2_course_{key.lower()}", path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        _COURSE[key] = mod
    return _COURSE[key]


class Echo:
    """Prints the commands a course marker runs, and their output (the --block mode)."""

    def __init__(self, module, out, quiet=("show",)):
        self.module, self.out, self.quiet = module, out, quiet

    def __enter__(self):
        self.orig = self.module.run

        def echoed(cmd, *a, **kw):
            res = self.orig(cmd, *a, **kw)
            rc, outs = res[0], [x for x in res[1:] if isinstance(x, str)]
            if isinstance(kw.get("input"), str):          # promtool reads GET /metrics
                lines = kw["input"].splitlines()
                self.out.append(f"The GET /metrics that promtool reads ({len(lines)} lines):")
                self.out.extend(f"  {i:3d}  {ln}" for i, ln in enumerate(lines[:300], 1))
                self.out.append("")
            self.out.append(f"$ {os.path.basename(cmd[0])} {' '.join(cmd[1:])}")
            if len(cmd) > 1 and cmd[1] in self.quiet:
                self.out.append("  (its output is read by the checker, not shown)")
            else:
                body = "\n".join(o.rstrip("\n") for o in outs if o.strip())
                self.out.extend("  " + ln for ln in body.splitlines())
                self.out.append(f"  (exit code {rc})")
            self.out.append("")
            return res
        if self.out is not None:
            self.module.run = echoed
        return self

    def __exit__(self, *exc):
        self.module.run = self.orig


# ================================================================ the context

class Ctx:
    """Everything the blocks need, read once from the marked commit."""

    def __init__(self, repo, rev, slug, workdir, sandbox=None, app_deps=None, out=None):
        self.repo = os.path.abspath(repo)
        self.sha = git(self.repo, "rev-parse", "--verify", rev + "^{commit}").strip()
        self.tree = read_tree(self.repo, self.sha)
        self.workdir = workdir
        self.root = os.path.join(workdir, "tree")
        write_tree(self.tree, self.root)
        self.slug = slug
        self.base = base_of(self.repo, self.sha)
        self.base_tree = read_tree(self.repo, self.base) if self.base else {}
        self.sandbox, self.app_deps = sandbox, app_deps
        self.out = out                              # a list in --block mode, else None
        self.memory = None                          # MiB the app used in block 1's start
        self.tools = {"kubernetes-validate": find_tool("CP2_KUBERNETES_VALIDATE",
                                                       "kubernetes-validate"),
                      "terraform": find_tool("CP2_TERRAFORM", "terraform"),
                      "promtool": find_tool("CP2_PROMTOOL", "promtool")}

    def say(self, *lines):
        if self.out is not None:
            self.out.extend(lines)

    def m4(self):
        """M4's context for k8s/ (built once; the blocks never change it)."""
        if not hasattr(self, "_m4"):
            self._m4 = course("M4").build_ctx(self.root, self.repo, self.slug, self.sha, "", "")
        return self._m4


def not_checked_after(what):
    return rule(False, f"not checked: {what} first (see the rule above)")


def app_namespace(tree):
    """The Application's destination namespace, from argocd/ (None if there is none)."""
    for path in sorted(tree):
        if not (path.startswith("argocd/") and path.count("/") == 1
                and path.endswith((".yaml", ".yml"))):
            continue
        try:
            docs = list(yaml.safe_load_all(text(tree, path)))
        except yaml.YAMLError:
            continue
        for d in docs:
            if isinstance(d, dict) and d.get("kind") == "Application":
                ns = ((d.get("spec") or {}).get("destination") or {}).get("namespace") \
                    if isinstance(d.get("spec"), dict) else None
                if isinstance(ns, str) and ns.strip():
                    return ns.strip()
    return None


def namespace_of(doc, default):
    ns = (doc.get("metadata") or {}).get("namespace") if isinstance(doc.get("metadata"), dict) \
        else None
    return str(ns) if ns else default


# ====================================================== the image, as Docker builds it

def dockerfile_stage(raw):
    """[(INSTRUCTION, argument)] of the Dockerfile's last stage, continuation lines joined."""
    out, buf = [], ""
    for line in raw.replace("\r\n", "\n").split("\n"):
        s = line.strip()
        if s.startswith("#") or (not s and not buf):
            continue
        if s.endswith("\\"):
            buf += s[:-1] + " "
            continue
        s, buf = (buf + s).strip(), ""
        if not s:
            continue
        word = s.split(None, 1)
        ins, arg = word[0].upper(), (word[1] if len(word) > 1 else "")
        if ins == "FROM":
            out = []                              # a new stage
        out.append((ins, arg))
    if buf.strip():
        word = buf.strip().split(None, 1)
        out.append((word[0].upper(), word[1] if len(word) > 1 else ""))
    return out


def dockerfile_user(raw):
    """The USER of the final stage of a Dockerfile: a string, or None if there is no USER."""
    user = None
    for ins, arg in dockerfile_stage(raw):
        if ins == "USER" and arg.strip():
            user = arg.strip()
    return user


def exec_form(arg):
    """CMD and ENTRYPOINT: the exec form (a JSON array), or the shell form."""
    a = arg.strip()
    if a.startswith("["):
        try:
            v = json.loads(a)
            if isinstance(v, list) and all(isinstance(x, str) for x in v):
                return v
        except ValueError:
            pass
    return ["/bin/sh", "-c", a]


def dockerignore(tree):
    pats = []
    for line in (text(tree, ".dockerignore") or "").splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        neg = s.startswith("!")
        s = posixpath.normpath((s[1:] if neg else s).strip().lstrip("/")).rstrip("/")
        if s not in (".", ""):
            pats.append((neg, s))
    return pats


def ignored(path, pats):
    out, parts = False, path.split("/")
    for neg, pat in pats:
        for i in range(1, len(parts) + 1):
            sub = "/".join(parts[:i])
            if fnmatch.fnmatchcase(sub, pat) or \
                    (pat.startswith("**/") and fnmatch.fnmatchcase(sub, pat[3:])):
                out = not neg
                break
    return out


def image_layout(tree, raw):
    """What the image holds, read from the Dockerfile's last stage: {'files': {absolute path:
    (mode, bytes)}, 'workdir', 'cmd', 'entrypoint', 'env'}. None if this file cannot follow
    the Dockerfile (COPY --from another stage, ADD of a URL or an archive)."""
    pats = dockerignore(tree)
    context = {p: v for p, v in tree.items() if not ignored(p, pats)}
    img = {"files": {}, "workdir": "/", "cmd": None, "entrypoint": None, "env": {}}
    cmd_here = False
    for ins, arg in dockerfile_stage(raw):
        if ins == "WORKDIR":
            w = arg.strip().strip("\"'")
            img["workdir"] = posixpath.normpath(posixpath.join(img["workdir"], w or "."))
        elif ins in ("COPY", "ADD"):
            words, flags = arg.strip(), []
            while words.startswith("--"):
                flag, _, words = words.partition(" ")
                flags.append(flag)
                words = words.strip()
            if any(f.startswith("--from") for f in flags):
                return None
            parts = None
            if words.startswith("["):
                try:
                    parts = json.loads(words)
                except ValueError:
                    parts = None
            if not isinstance(parts, list):
                try:
                    parts = shlex.split(words)
                except ValueError:
                    parts = words.split()
            if len(parts) < 2:
                continue
            srcs, dest = [str(s) for s in parts[:-1]], str(parts[-1])
            if ins == "ADD" and any(re.match(r"^[a-z]+://", s) or
                                    re.search(r"\.(tar|tgz|zip|tar\.\w+)$", s) for s in srcs):
                return None
            dabs = posixpath.normpath(posixpath.join(img["workdir"], dest))
            into = (dest.endswith("/") or dest in (".", "./", "..") or len(srcs) > 1
                    or dabs == img["workdir"])
            for s in srcs:
                s = posixpath.normpath(s.lstrip("/"))
                s = "" if s == "." else s
                prefix = s + "/" if s else ""
                if s and s in context:
                    target = posixpath.join(dabs, posixpath.basename(s)) if into else dabs
                    img["files"][target] = context[s]
                    continue
                under = [p for p in context if p.startswith(prefix)]
                if under:                         # a folder: its CONTENTS go into dest
                    for p in under:
                        img["files"][posixpath.join(dabs, p[len(prefix):])] = context[p]
                    continue
                for p in context:
                    if fnmatch.fnmatchcase(p, s):
                        img["files"][posixpath.join(dabs, posixpath.basename(p))] = context[p]
        elif ins == "CMD":
            img["cmd"], cmd_here = exec_form(arg), True
        elif ins == "ENTRYPOINT":
            img["entrypoint"] = exec_form(arg)
            if not cmd_here:
                img["cmd"] = None
        elif ins == "ENV":
            try:
                words = shlex.split(arg)
            except ValueError:
                words = arg.split()
            if words and "=" in words[0]:
                for w in words:
                    k, _, v = w.partition("=")
                    img["env"][k] = v
            elif words:
                img["env"][words[0]] = " ".join(words[1:])
    return img


def container_argv(cont, img):
    """What the kubelet runs: command and args from the Deployment replace the image's
    ENTRYPOINT and CMD. -> (argv, where it comes from)."""
    def strings(v):
        return [str(x) for x in v] if isinstance(v, list) else None
    command, args = strings(cont.get("command")), strings(cont.get("args"))
    if command:
        return command + (args or []), "the Deployment's command" + (" and args" if args else "")
    entry = img["entrypoint"] or []
    if args is not None and args:
        return entry + args, ("the Dockerfile's ENTRYPOINT and " if entry else "") + \
            "the Deployment's args"
    cmd = img["cmd"] or []
    what = ("ENTRYPOINT and CMD" if entry and cmd else "ENTRYPOINT" if entry else "CMD")
    return entry + cmd, f"the Dockerfile's {what}"


def write_layout(img, dest):
    """The image's files under dest (dest stands for /). -> the WORKDIR on this machine."""
    for path, (mode, data) in img["files"].items():
        write_file(dest, path.lstrip("/"), mode, data)
    wd = os.path.join(dest, *img["workdir"].strip("/").split("/")) if img["workdir"] != "/" \
        else dest
    os.makedirs(wd, exist_ok=True)
    return wd


def rss_mib(pid):
    """Resident memory of a process, in MiB (None if it cannot be read)."""
    try:
        with open(f"/proc/{pid}/status") as f:
            for line in f:
                if line.startswith("VmRSS:"):
                    return int(line.split()[1]) / 1024
    except (OSError, ValueError, IndexError):
        pass
    rc, out = run(["ps", "-o", "rss=", "-p", str(pid)], timeout=10)
    try:
        return int(out.split()[0]) / 1024 if rc == 0 else None
    except (ValueError, IndexError):
        return None


class App:
    """A program from the marked commit, started for the checks and stopped after.
    Official run: in a throwaway container on a Docker network with no internet.

    argv runs in cwd (this machine) or, in the sandbox, with cwd mounted read-only at mount."""

    def __init__(self, c, argv, cwd, mount="/app"):
        self.c, self.argv, self.cwd, self.mount = c, argv, cwd, mount
        self.base = self.fatal = self.infra = None
        self.proc = self.name = self.net = None
        self.started = None
        self.log_path = os.path.join(c.workdir, f"app-{uuid.uuid4().hex[:6]}.log")

    def __enter__(self):
        if self.c.sandbox:
            self.start_container()
        elif not has_prometheus_client():
            self.infra = ("the Prometheus client library is not installed here, and the app "
                          "imports it (python3 -m pip install prometheus-client==0.26.0; the "
                          "Checks run has it)")
        else:
            self.start_process()
        return self

    def __exit__(self, *exc):
        self.stop()

    def start_process(self):
        port = free_port()
        env = {"PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
               "HOME": os.environ.get("HOME", "/tmp"), "LANG": "C.UTF-8", "PORT": str(port),
               "PYTHONDONTWRITEBYTECODE": "1", "PYTHONUNBUFFERED": "1"}
        for k in ("PYTHONPATH", "VIRTUAL_ENV"):
            if os.environ.get(k):
                env[k] = os.environ[k]
        argv = list(self.argv)
        if self.mount not in ("/", "") and self.cwd:       # /app/... means the WORKDIR here
            argv = [a.replace(self.mount + "/", self.cwd + "/") if a != self.mount else self.cwd
                    for a in argv]
        self.c.say(f"$ PORT={port} {' '.join(shlex.quote(a) for a in self.argv)}"
                   f"      (in {self.mount}, in the background)")
        self.started = time.time()
        with open(self.log_path, "wb") as log:
            try:
                for attempt in range(10):
                    try:
                        self.proc = subprocess.Popen(argv, cwd=self.cwd, env=env, stdout=log,
                                                     stderr=subprocess.STDOUT,
                                                     start_new_session=True)
                        break
                    except OSError as e:
                        # "Text file busy": another thread of this process forked while the
                        # script was still open for writing. Only when marking in threads.
                        if e.errno != errno.ETXTBSY or attempt == 9:
                            raise
                        time.sleep(0.2)
            except FileNotFoundError:
                self.fatal = (f"exec: {self.argv[0]!r}: executable file not found - the "
                              f"container cannot start")
                return
            except PermissionError:
                self.fatal = (f"exec: {self.argv[0]!r}: permission denied - the container "
                              f"cannot start")
                return
            except OSError as e:
                self.fatal = f"the command could not be started: {e}"
                return
        self.base = f"http://127.0.0.1:{port}"
        self.wait(lambda: self.proc.poll() is not None,
                  lambda: f"it exited with code {self.proc.returncode}")

    def docker(self, *args, timeout=120):
        return run(["docker", *args], timeout=timeout)

    def start_container(self):
        rc, out = self.docker("version", "--format", "{{.Server.Version}}", timeout=30)
        if rc != 0:
            self.infra = f"Docker is not available on the marker's machine: {short(out, 160)}"
            return
        if not self.c.app_deps or not os.path.isdir(self.c.app_deps):
            self.infra = "the marker needs --app-deps (prometheus-client installed with pip --target)"
            return
        tag = uuid.uuid4().hex[:10]
        self.net, name = f"cp2-net-{tag}", f"cp2-app-{tag}"
        rc, out = self.docker("network", "create", "--internal", self.net, timeout=60)
        if rc != 0:
            self.infra, self.net = f"could not create the isolated network: {short(out, 200)}", None
            return
        self.c.say(f"$ PORT={SANDBOX_PORT} {' '.join(shlex.quote(a) for a in self.argv)}"
                   f"      (in {self.mount}, in a container with no network)")
        cmd = ["run", "--detach", "--name", name, "--network", self.net, "--cap-drop", "ALL",
               "--security-opt", "no-new-privileges", "--pids-limit", "256", "--memory", "512m",
               "--cpus", "1", "--read-only", "--tmpfs", "/tmp:rw,size=64m",
               "--user", f"{os.getuid()}:{os.getgid()}", "--env", f"PORT={SANDBOX_PORT}",
               "--env", "HOME=/tmp", "--env", "LANG=C.UTF-8", "--env", "PYTHONPATH=/deps",
               "--env", "PYTHONDONTWRITEBYTECODE=1", "--env", "PYTHONUNBUFFERED=1",
               "--volume", f"{self.cwd}:{self.mount}:ro", "--volume", f"{self.c.app_deps}:/deps:ro",
               "--workdir", self.mount, "--entrypoint", "", self.c.sandbox, *self.argv]
        self.started = time.time()
        rc, out = self.docker(*cmd, timeout=300)
        if rc != 0:
            if re.search(r"(?i)executable file not found|no such file or directory|"
                         r"permission denied|exec format error", out):
                self.name = name if self.docker("inspect", name, timeout=30)[0] == 0 else None
                self.fatal = f"the container could not start: {short(out, 300)}"
            else:
                self.infra = f"docker run failed: {short(out, 240)}"
                self.docker("rm", "--force", name, timeout=60)
            return
        self.name = name
        rc, out = self.docker("inspect", "--format",
                              "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", name)
        ip = out.strip().split()[0] if rc == 0 and out.strip() else ""

        def exited():
            rc2, o = self.docker("inspect", "--format", "{{.State.Running}}", name, timeout=30)
            return rc2 == 0 and o.strip() == "false"
        if not ip:
            if exited():
                rc3, code = self.docker("inspect", "--format", "{{.State.ExitCode}}", name)
                self.fatal = (f"the app did not answer GET /healthz with 200 (it exited with "
                              f"code {code.strip()}). Its last log lines: "
                              f"{tail(self.logs(), 8) or '(none)'}")
            else:
                self.infra = f"could not read the container's address: {short(out, 160)}"
            return
        self.base = f"http://{ip}:{SANDBOX_PORT}"

        def code():
            return self.docker("inspect", "--format", "{{.State.ExitCode}}", name)[1].strip()
        self.wait(exited, lambda: f"it exited with code {code()}")

    def wait(self, exited, how):
        started = time.time()
        end = started + APP_START_SECONDS
        while time.time() < end:
            if http_status(self.base + "/healthz") == 200:
                self.c.say(f"  the app answered GET /healthz after {time.time() - started:.1f} s")
                return
            if exited():
                break
            time.sleep(0.2)
        why = how() if exited() else f"no answer within {APP_START_SECONDS} s"
        self.fatal = (f"the app did not answer GET /healthz with 200 ({why}). Its last log "
                      f"lines: {tail(self.logs(), 8) or '(none)'}")

    def logs(self):
        if self.name:
            return self.docker("logs", "--tail", "30", self.name, timeout=30)[1]
        try:
            with open(self.log_path, encoding="utf-8", errors="replace") as f:
                out = f.read()[-4000:]
        except OSError:
            return ""
        # The image's files sit in a folder here; the container sees them at the WORKDIR.
        return out.replace(self.cwd, self.mount) if self.cwd and self.mount not in ("", "/") \
            else out

    def memory(self):
        """MiB the app uses now (None if it cannot be read)."""
        if self.name:
            rc, out = self.docker("stats", "--no-stream", "--format", "{{.MemUsage}}", self.name,
                                  timeout=60)
            m = re.match(r"\s*([\d.]+)\s*(B|KiB|kB|MiB|MB|GiB|GB)", out) if rc == 0 else None
            if not m:
                return None
            scale = {"B": 1 / 1024 ** 2, "KiB": 1 / 1024, "kB": 1 / 1024, "MiB": 1, "MB": 1,
                     "GiB": 1024, "GB": 1024}[m.group(2)]
            return float(m.group(1)) * scale
        if self.proc is not None and self.proc.poll() is None:
            return rss_mib(self.proc.pid)
        return None

    def stop(self):
        if self.proc is not None and self.proc.poll() is None:
            for sig in (signal.SIGTERM, signal.SIGKILL):
                try:
                    os.killpg(self.proc.pid, sig)
                except OSError:
                    pass
                try:
                    self.proc.wait(timeout=3)
                    break
                except subprocess.TimeoutExpired:
                    continue
        if self.name:
            self.docker("rm", "--force", self.name, timeout=60)
        if self.net:
            self.docker("network", "rm", self.net, timeout=60)


# ===================================================== block 1: the Deployment

def deployments_in(tree):
    """{name: Deployment} from the files directly in k8s/ of a commit (for the base commit)."""
    out = {}
    for path in sorted(tree):
        if not (path.startswith("k8s/") and path.count("/") == 1
                and path.endswith((".yaml", ".yml"))):
            continue
        try:
            docs = list(yaml.safe_load_all(text(tree, path)))
        except yaml.YAMLError:
            continue
        for d in docs:
            if isinstance(d, dict) and d.get("kind") == "Deployment":
                out[str((d.get("metadata") or {}).get("name"))] = d
    return out


def flat(v):
    return json.dumps(v, separators=(",", ":"), sort_keys=True) if isinstance(v, dict) else repr(v)


def is_zero(v):
    return str(v).strip() in ("0", "0%")


def api_server_problems(c, M4, ctx):
    """What the API server checks that a schema cannot (apps/v1 validation)."""
    dep, probs = ctx["dep"], []
    who = f'{dep["_file"]}: The Deployment "{M4.name_of(dep)}" is invalid:'
    sel = M4.dig(dep, "spec", "selector", "matchLabels", default={}) or {}
    labels = M4.dig(dep, "spec", "template", "metadata", "labels", default={}) or {}
    if isinstance(sel, dict) and isinstance(labels, dict) and \
            any(str(labels.get(k)) != str(v) for k, v in sel.items()):
        probs.append(f"{who} spec.template.metadata.labels: Invalid value: {flat(labels)}: "
                     f"`selector` does not match template `labels` (the selector is {flat(sel)})")
    old = deployments_in(c.base_tree).get(M4.name_of(dep)) if c.base_tree else None
    if old is not None and M4.dig(old, "spec", "selector") != M4.dig(dep, "spec", "selector"):
        probs.append(f"{who} spec.selector: Invalid value: {flat(M4.dig(dep, 'spec', 'selector'))}"
                     f": field is immutable - the Deployment already runs on the cluster with "
                     f"selector {flat(M4.dig(old, 'spec', 'selector'))}")
    strategy = M4.dig(dep, "spec", "strategy", default={}) or {}
    if isinstance(strategy, dict):
        kind = strategy.get("type", "RollingUpdate")
        ru = strategy.get("rollingUpdate")
        if kind == "Recreate" and ru is not None:
            probs.append(f"{who} spec.strategy.rollingUpdate: Forbidden: may not be specified "
                         f"when strategy `type` is 'Recreate'")
        elif kind == "RollingUpdate":
            ru = ru if isinstance(ru, dict) else {}
            surge, unavail = ru.get("maxSurge", "25%"), ru.get("maxUnavailable", "25%")
            if is_zero(surge) and is_zero(unavail):
                probs.append(f"{who} spec.strategy.rollingUpdate.maxUnavailable: Invalid value: "
                             f"{unavail}: may not be 0 when `maxSurge` is 0")
    for i, cont in enumerate(M4.all_containers(M4.pod_spec(dep))):
        res = cont.get("resources") or {}
        for r in ("cpu", "memory"):
            req, lim = M4.dig(res, "requests", r), M4.dig(res, "limits", r)
            rq, lm = M4.parse_quantity(req, r), M4.parse_quantity(lim, r)
            if rq is not None and lm is not None and rq > lm:
                probs.append(f"{who} spec.template.spec.containers[{i}].resources.requests: "
                             f"Invalid value: \"{req}\": must be less than or equal to {r} limit "
                             f"of {lim}")
    return probs


def schema_rule(c, extra):
    files = sorted(p for p in c.tree if p.startswith("k8s/") and p.count("/") == 1
                   and p.endswith((".yaml", ".yml", ".json")))
    kv = c.tools["kubernetes-validate"]
    if not files:
        return rule(False, "there are no .yaml files directly in k8s/")
    if not kv:
        return rule(None, "NOT CHECKED: kubernetes-validate is not installed here "
                          "(python3 -m pip install kubernetes-validate; the Checks run has it)")
    cmd = [kv, "--strict", *files]
    rc, out = run(cmd, cwd=c.root, timeout=180)
    c.say(f"$ kubernetes-validate --strict {' '.join(files)}",
          *("  " + ln for ln in out.rstrip().splitlines()), f"  (exit code {rc})", "")
    errors = [] if rc == 0 else ([ln.strip() for ln in out.splitlines()
                                  if ln.startswith(("ERROR", "Couldn't parse"))] or [tail(out)])
    errors += extra
    return rule(not errors, "; ".join(errors)[:900] or
                f"{len(files)} file(s) valid against Kubernetes 1.36; the API server accepts the "
                f"Deployment")


def root_user_problems(c, M4, ctx):
    """What the kubelet checks before it starts a container with runAsNonRoot: true."""
    dep, cont = ctx["dep"], ctx["container"]
    psc = M4.pod_spec(dep).get("securityContext") or {}
    csc = cont.get("securityContext") or {}
    if csc.get("runAsNonRoot", psc.get("runAsNonRoot")) is not True:
        return []                             # M4's own rule reports it
    if csc.get("runAsUser", psc.get("runAsUser")) is not None:
        return []                             # a uid is set in the Pod: M4 rejects 0
    raw = text(c.tree, "Dockerfile")
    if raw is None:
        return ["there is no Dockerfile, so nothing says which user the image runs as"]
    user = dockerfile_user(raw)
    name = (user or "").split(":")[0].strip()
    if not name or name in ("root", "0"):
        what = "has no USER line" if not user else f"says USER {user}"
        return [f"CreateContainerConfigError: container has runAsNonRoot and image will run as "
                f"root (the Dockerfile {what}, and the Pod sets no runAsUser)"]
    if not name.isdigit():
        return [f"CreateContainerConfigError: container has runAsNonRoot and image has "
                f"non-numeric user ({name}), cannot verify user is non-root (the Dockerfile "
                f"says USER {user}, and the Pod sets no runAsUser)"]
    return []


def start_rule(c, ctx):
    """The container's command, run as the kubelet would run it, in the image's files."""
    raw = text(c.tree, "Dockerfile")
    if raw is None:
        return rule(False, "there is no Dockerfile - no image, nothing to start")
    img = image_layout(c.tree, raw)
    note = ""
    if img is None:                         # a multi-stage build: assume COPY . /app
        img = {"files": {"/app/" + p: v for p, v in c.tree.items()}, "workdir": "/app",
               "cmd": ["bash", "scripts/run.sh"], "entrypoint": None, "env": {}}
        note = " (the Dockerfile copies from another stage: block 1 used the whole repository)"
    argv, origin = container_argv(ctx["container"], img)
    if not argv:
        return rule(False, "nothing to run: the Deployment sets no command and the Dockerfile "
                           "has no CMD or ENTRYPOINT (the base image's default is a Python "
                           "prompt, which exits at once)")
    host = write_layout(img, tempfile.mkdtemp(dir=c.workdir, prefix="image-"))
    c.say(f"The container runs {origin}: {json.dumps(argv)}, in the image's WORKDIR "
          f"{img['workdir']}{note}.")
    with App(c, argv, host, mount=img["workdir"] if img["workdir"] != "/" else "/app") as app:
        if app.infra:
            r = rule(None, f"NOT CHECKED: {app.infra}")
        elif app.fatal:
            out = app.logs().rstrip().splitlines()
            if out:
                c.say("  Its output:", *("    " + ln for ln in out[-15:]), "")
            r = rule(False, f"{json.dumps(argv)} ({origin}): {app.fatal} - on a cluster the "
                            f"Pod goes into CrashLoopBackOff")
        else:
            c.memory = app.memory()
            used = f"; it uses {c.memory:.1f} MiB of memory" if c.memory else ""
            c.say(f"  memory used: {c.memory:.1f} MiB" if c.memory else "", "")
            r = rule(True, f"{json.dumps(argv)} ({origin}) starts the app, and it answers "
                           f"GET /healthz{used}")
    return r


RESOURCE_MSG = re.compile(r"^(?:no (?:requests|limits)\.(?:cpu|memory)$|"
                          r"(?:requests|limits)\.(?:cpu|memory) .* is not a quantity)")


def resources_rule(c, M4, ctx):
    probs, _ = M4.static_configured(ctx)
    probs = [p for p in probs if RESOURCE_MSG.match(p)]
    res = ctx["container"].get("resources") or {}
    raw = M4.dig(res, "limits", "memory")
    lim = M4.parse_quantity(raw, "memory")
    if lim is not None and lim < MIN_MEMORY:
        seen = f" (here it used {c.memory:.1f} MiB)" if c.memory else ""
        probs.append(f"memory limit {raw}: the app uses {APP_NEEDS} once it runs{seen}, so the "
                     f"kernel kills it as it starts - OOMKilled, exit code 137 - and the Pod "
                     f"goes into CrashLoopBackOff (the limit must be at least {MIN_MEMORY_TEXT})")
    return rule(not probs, "; ".join(probs) or
                f"requests {M4.dig(res, 'requests', 'cpu')} CPU / {M4.dig(res, 'requests', 'memory')}, "
                f"limits {M4.dig(res, 'limits', 'cpu')} CPU / {raw}")


def block1(c):
    M4 = course("M4")
    ctx = c.m4()
    extra = api_server_problems(c, M4, ctx) if ctx["dep"] is not None else []
    out = [schema_rule(c, extra)]
    problems = []
    for name, fn in M4.STATIC_GATES[:2]:          # manifests, safe to run
        ok, detail = fn(ctx)
        if not ok:
            problems.append(f"{name}: {detail}")
        if name == "manifests" and not ok:
            break
    out.append(rule(not problems, "; ".join(problems) or "one Deployment and a Service; this "
                    "repository's image; nothing unsafe"))
    if ctx["dep"] is None or ctx["container"] is None:
        return out + [not_checked_after("k8s/ needs one Deployment with a container")] * 3
    probs, _ = M4.static_deploys(ctx)
    # The image TAG is block 4's rule (pinned to a commit); block 1 checks who runs it.
    probs = [p for p in probs if not p.startswith(("image ", "you deploy the course's rescue"))]
    probs += root_user_problems(c, M4, ctx)
    out.append(rule(not probs, "; ".join(probs) or
                    f"{M4.dig(ctx['dep'], 'spec', 'replicas')} replicas, runAsNonRoot: true, "
                    f"and the container's user is not root"))
    out.append(start_rule(c, ctx))
    out.append(resources_rule(c, M4, ctx))
    return out


# ================================================== block 2: Services and probes

def stable_port(M4, ctx):
    """The port the app listens on, as block 2 sees it: PORT in the ConfigMap the Pods read
    (block 3 checks that they really get it), else the contract's 8080."""
    cms = {M4.name_of(d): d for d in M4.of_kind(ctx["docs"], "ConfigMap")}
    refs = sorted(M4.config_map_refs(ctx["container"], M4.pod_spec(ctx["dep"])))
    for name in [n for n in refs if n in cms] + [n for n in cms if n not in refs]:
        n = M4.as_int((cms[name].get("data") or {}).get("PORT"))
        if n and 1 <= n <= 65535:
            return n, f"PORT {n} in ConfigMap {name}"
    return 8080, "8080, the contract's default (no ConfigMap in k8s/ sets PORT)"


def service_view(M4, ctx):
    """The Deployment as block 2 checks it: its Pods carry the selector's labels and get the
    ConfigMap's PORT. Wrong labels and a wrong PORT are blocks 1 and 3."""
    port, how = stable_port(M4, ctx)
    dep = copy.deepcopy(ctx["dep"])
    sel = M4.dig(dep, "spec", "selector", "matchLabels")
    tmpl = M4.dig(dep, "spec", "template")
    if isinstance(sel, dict) and sel and isinstance(tmpl, dict):
        if not isinstance(tmpl.get("metadata"), dict):
            tmpl["metadata"] = {}
        tmpl["metadata"]["labels"] = dict(sel)
    cont = copy.deepcopy(ctx["container"])
    cont["env"] = [{"name": "PORT", "value": str(port)}]
    cont.pop("envFrom", None)
    view = M4.Ctx(ctx)
    view["dep"], view["container"], view["notes"] = dep, cont, []
    return view, port, how


def target_port_notes(M4, view, port):
    cont = view["container"]
    named = ", ".join(f"{p.get('name')}={p.get('containerPort')}" for p in cont.get("ports") or []
                      if isinstance(p, dict) and p.get("name")) or "none has a name"
    out = []
    for svc in M4.selecting_services(view["docs"], view["dep"]):
        for p in M4.dig(svc, "spec", "ports", default=[]) or []:
            if not isinstance(p, dict):
                continue
            tp = p.get("targetPort", p.get("port"))
            n = M4.resolve_port(tp, cont)
            if isinstance(tp, str) and M4.as_int(tp) is None and n is None:
                out.append(f"targetPort '{tp}' names no port of container '{cont.get('name')}' "
                           f"(its ports: {named}) - the Service has no endpoints")
            elif n is not None and n != port:
                shown = f"targetPort {tp!r}" + (f" is port {n}" if str(tp) != str(n) else "")
                out.append(f"{shown}: nothing listens there - the app listens on {port}, so a "
                           f"request through the Service gets 'connection refused'")
    return out


def block2(c):
    M4 = course("M4")
    ctx = c.m4()
    if ctx["dep"] is None or ctx["container"] is None:
        return [not_checked_after("k8s/ needs one Deployment with a container (block 1)")] * 2
    view, port, how = service_view(M4, ctx)
    c.say(f"Block 2 takes the port the app listens on from the ConfigMap: {how}.", "")
    dest = app_namespace(c.tree) or "default"
    dns = namespace_of(ctx["dep"], dest)
    probs, detail = M4.static_serves(view)
    if probs and "no targetPort reaches" in probs[0]:
        probs += target_port_notes(M4, view, port)
    for svc in M4.selecting_services(view["docs"], view["dep"]):
        sns = namespace_of(svc, dest)
        if sns != dns:
            probs.append(f"{svc['_file']}: Service '{M4.name_of(svc)}' is in namespace {sns}, the "
                         f"Pods in {dns} - a Service selects Pods in its own namespace only")
    out = [rule(not probs, "; ".join(probs) or detail)]
    probs, detail = M4.static_probes(view)
    out.append(rule(not probs, "; ".join(probs) or detail.replace("PORT", str(port))))
    return out


# ============================================== block 3: configuration and secrets

def cluster_view(p, ns):
    """The message a cluster shows for a configuration M4 rejects."""
    m = re.search(r"ConfigMap '([^']+)' has no key '([^']+)'", p)
    if m:
        return (p + f" - the Pods never start: CreateContainerConfigError: couldn't find key "
                    f"{m.group(2)} in ConfigMap {ns}/{m.group(1)}")
    m = re.search(r"reads Secret '([^']+)'", p)
    if m:
        return p + f" - the Pods never start: CreateContainerConfigError: secret \"{m.group(1)}\" not found"
    return p


def namespace_rule(c, M4, ctx):
    dest = app_namespace(c.tree)
    where = dest or "default"
    dep = ctx["dep"]
    dns = namespace_of(dep, where)
    cms = {M4.name_of(d): d for d in M4.of_kind(ctx["docs"], "ConfigMap")}
    probs = []
    for name in sorted(M4.config_map_refs(ctx["container"], M4.pod_spec(dep))):
        d = cms.get(name)
        if d is None:
            continue                                  # rule 2 reports a missing ConfigMap
        cns = namespace_of(d, where)
        if cns != dns:
            whose = " (the Application's destination)" if dest and dns == dest else ""
            probs.append(f"{d['_file']}: ConfigMap '{name}' is in namespace {cns}, but the Pods "
                         f"run in {dns}{whose} - a Pod reads ConfigMaps from its own namespace "
                         f"only: CreateContainerConfigError: configmap \"{name}\" not found")
    return rule(not probs, "; ".join(probs) or
                f"the Deployment and the ConfigMap(s) it reads are in namespace {dns}")


def block3(c):
    M4 = course("M4")
    ctx = c.m4()
    ok, detail = M4.gate_no_secrets(ctx)
    out = [rule(ok, detail)]
    if ctx["dep"] is None or ctx["container"] is None:
        return out + [not_checked_after("k8s/ needs one Deployment with a container (block 1)")] * 2
    ns = namespace_of(ctx["dep"], app_namespace(c.tree) or "default")
    probs, detail = M4.static_configured(ctx)
    probs = [cluster_view(p, ns) for p in probs if not RESOURCE_MSG.match(p)]
    src = M4.port_source(ctx["container"], ctx["docs"])
    out.append(rule(not probs, "; ".join(probs) or
                    f"PORT from {src.get('via') or 'the ConfigMap'}; more settings from the "
                    f"ConfigMap; a value from {SECRET_NAME}"))
    out.append(namespace_rule(c, M4, ctx))
    return out


# ========================================================= block 4: GitOps

APP_SPEC_FIELDS = {"project", "source", "sources", "destination", "syncPolicy",
                   "ignoreDifferences", "info", "revisionHistoryLimit", "sourceHydrator"}


def unknown_spec_fields(ctx):
    spec = (ctx["app"] or {}).get("spec")
    out = []
    for k in spec if isinstance(spec, dict) else []:
        if k not in APP_SPEC_FIELDS:
            out.append(f"{ctx['app_file']}: spec.{k} is not a field of an Application - kubectl "
                       f"apply refuses it: strict decoding error: unknown field \"spec.{k}\"")
    return out


def block4(c):
    M5 = course("M5")
    ctx = M5.build_ctx(c.root, c.repo, c.slug, c.sha, "", "")
    ok, detail = M5.gate_application(ctx)
    extra = unknown_spec_fields(ctx) if ctx["app"] is not None else []
    out = [rule(ok and not extra, "; ".join(([] if ok else [detail]) + extra) or detail)]
    if ctx["app"] is None:
        return out + [not_checked_after("argocd/ needs an Application")] * 5
    if not ok:
        # The other rules still read the manifests: the Application's path if it is a folder,
        # else k8s/, where your manifests are.
        src = (ctx["app"].get("spec") or {}).get("source")
        src = dict(src) if isinstance(src, dict) else {}
        path = M5.clean_path(src.get("path"))
        if not path or not os.path.isdir(os.path.join(c.root, path)):
            path = "k8s"
        ctx["source"], ctx["source_path"] = src, path
        if not os.path.isdir(os.path.join(c.root, path)):
            return out + [not_checked_after("the Application's path")] * 5
    M5.render(ctx)
    ok, detail = M5.gate_renders(ctx)
    if ok is None:
        out.append(rule(None, f"NOT CHECKED: {detail}"))
    elif not ok or ctx["dep"] is None:
        out.append(rule(False, detail if not ok else "the path has no single Deployment"))
    else:
        probs, _ = M5.static_syncs(ctx)
        # What the Pods read (a ConfigMap, a Secret) is block 3's.
        probs = [p for p in probs if not re.search(r"reads (?:ConfigMap|Secret) '", p)]
        out.append(rule(not probs, "; ".join(probs) or
                        f"{detail}; targetRevision {ctx['source'].get('targetRevision') or 'HEAD'}"))
    if ok is not True or ctx["dep"] is None:
        return out + [not_checked_after("Argo CD must be able to render the path")] * 4
    probs, detail = M5.static_heals(ctx)
    out.append(rule(not probs, "; ".join(probs) or detail))
    probs, detail = M5.static_separated(ctx)
    out.append(rule(not probs, "; ".join(probs) or detail))
    probs, _ = M5.static_pinned(ctx)
    # The image half of M5's rule; the README is the next rule, and the history of
    # image bumps is not part of the checkpoint.
    probs = [p for p in probs if p.startswith(("container '", "image "))]
    out.append(rule(not probs, "; ".join(probs) or "every image pinned to a full commit SHA "
                                                   "of this repository"))
    ok, why = M5.readme_rollback(c.root)
    out.append(rule(ok, why or "the README's Rollback section names git revert"))
    return out


# ======================================================== block 5: Terraform

_TOOL_MEMO = {}            # same committed infra/ and the same tool: the same result


def ignore_gaps(c):
    """Which Terraform files .gitignore would let `git add .` pick up (git's own matcher)."""
    probes = ["infra/terraform.tfstate", "infra/terraform.tfstate.backup",
              "infra/.terraform/providers/x"]
    d = tempfile.mkdtemp(dir=c.workdir, prefix="ignore-")
    run(["git", "init", "--quiet", d])
    for path, (_, data) in c.tree.items():
        if path == ".gitignore" or path.endswith("/.gitignore"):
            write_file(d, path, "100644", data)
    gaps = []
    for p in probes:
        rc, _ = run(["git", "-C", d, "check-ignore", "--no-index", "-q", p])
        if rc != 0:
            gaps.append(p.replace("/providers/x", "/"))
    return gaps


def state_rule(c, C, ictx):
    now = [f for f in ictx["files"] if C.is_state_path(f)]
    probs = []
    if now:
        probs.append(f"{', '.join(now[:3])} is committed - Terraform state holds the IDs of "
                     f"what Terraform created and can hold secrets in plain text; it belongs in "
                     f"a backend, never in Git")
    gaps = ignore_gaps(c)
    if gaps:
        probs.append(f".gitignore does not keep out {', '.join(gaps)} - the next `git add .` "
                     f"commits state again")
    return rule(not probs, "; ".join(probs) or "no state in the commit; .gitignore keeps "
                                               "*.tfstate, *.tfstate.* and .terraform/ out")


def provider_host_problems(ictx):
    """The marker runs plan on GitHub's machine: the Docker provider's address stays a fact
    about that machine (an ssh host and ssh_opts would run commands there)."""
    out = []
    for f, body in sorted(ictx["tf"].items()):
        for b in body.blocks_of("provider"):
            if b.labels and b.labels[0] == "docker":
                for key in ("host", "ssh_opts", "context"):
                    if key in b.body.attrs:
                        out.append(f'{f}:{b.line}: provider "docker" sets {key} - leave it '
                                   f'empty: where Docker is, is a fact about the machine')
    return out


def tool_key(c, ictx, tool):
    h = hashlib.sha256(tool.encode())
    for name in sorted(ictx["infra_files"]):
        h.update(name.encode() + b"\0" + hashlib.sha256(c.tree[name][1]).digest())
    return h.hexdigest()


def tf_value(C, v, defaults):
    """A literal, a var.X with a default, or a "...${var.X}..." template; None otherwise."""
    if isinstance(v, (C.Lit, C.Str)):
        return v.value
    if not isinstance(v, C.Expr):
        return None
    raw = v.raw.strip()
    m = re.fullmatch(r"var\s*\.\s*([\w-]+)", raw)
    if m:
        return defaults.get(m.group(1))
    m = re.fullmatch(r'"(.*)"', raw, re.S)
    if not m:
        return None
    unknown = []

    def sub(mm):
        val = defaults.get(mm.group(1))
        if val is None:
            unknown.append(mm.group(1))
            return ""
        return str(int(val)) if isinstance(val, float) and val.is_integer() else str(val)
    s = re.sub(r"\$\{\s*var\s*\.\s*([\w-]+)\s*\}", sub, m.group(1))
    return None if unknown or "${" in s else s


def as_port(v):
    try:
        f = float(v)
        return int(f) if f.is_integer() else None
    except (TypeError, ValueError):
        return None


def reach_rule(c, C, ictx):
    """Week 11: curl http://localhost:<host_port>/healthz. Docker forwards the host port to
    ports.internal in the container, so that must be the port the app listens on."""
    defaults = {}
    for f, b in C.all_blocks(ictx, "variable", root_only=True):
        d = b.body.attrs.get("default")
        if b.labels and d is not None and isinstance(d.value, (C.Lit, C.Str)):
            defaults[b.labels[0]] = d.value.value
    image_env = image_layout(c.tree, text(c.tree, "Dockerfile") or "") or {"env": {}}
    probs, seen = [], []
    for f, b in C.all_blocks(ictx, "resource", root_only=True):
        if not b.labels or b.labels[0] != "docker_container":
            continue
        where = f'{f}:{b.line}: docker_container "{b.labels[1] if len(b.labels) > 1 else "?"}"'
        listens, how = as_port(image_env["env"].get("PORT")) or 8080, "the image's PORT"
        env = b.body.attrs.get("env")
        for item in (env.value.items if env is not None and isinstance(env.value, C.Tuple) else []):
            s = tf_value(C, item, defaults)
            if isinstance(s, str) and s.startswith("PORT="):
                p = as_port(s[5:])
                if p:
                    listens, how = p, f"env {raw_of(C, item)} = {s}"
        ports = b.body.blocks_of("ports")
        if not ports:
            probs.append(f"{where} has no ports block - nothing on this machine reaches the app")
            continue
        for pb in ports:
            attr = pb.body.attrs.get("internal")
            internal = as_port(tf_value(C, attr.value, defaults)) if attr is not None else None
            if attr is None:
                probs.append(f"{where}: its ports block has no internal port")
            elif internal is not None and internal != listens:
                ext = pb.body.attrs.get("external")
                hp = as_port(tf_value(C, ext.value, defaults)) if ext is not None else None
                url = f"http://localhost:{hp}/healthz" if hp else "the published port"
                probs.append(f"{f}:{attr.line}: ports.internal is {internal}, but the app in the "
                             f"container listens on {listens} ({how}) - Docker forwards {url} to "
                             f"port {internal} of the container, where nothing listens: curl "
                             f"gets 'Connection reset by peer'")
            elif internal is not None:
                seen.append(f"{internal}")
    return rule(not probs, "; ".join(probs) or
                (f"ports.internal {', '.join(seen)} is the port the app listens on" if seen
                 else "no container port to compare"))


def raw_of(C, v):
    return v.raw if isinstance(v, C.Expr) else json.dumps(getattr(v, "value", ""))


def block5(c):
    C = course("C")
    ictx = C.build_ctx(c.repo, c.sha)
    ok, detail = C.gate_terraform(ictx)
    out = [rule(ok, detail)]
    if not ok:
        return out + [not_checked_after("infra/ needs .tf files")] * 4
    out.append(state_rule(c, C, ictx))
    probs = C.static_problems(ictx) + provider_host_problems(ictx)
    out.append(rule(not probs, "; ".join(probs) or "the provider pinned with an upper bound "
                    f"({ictx.get('docker_constraint_text', '?')}), the lock file committed and "
                    f"inside it, every variable described and defaulted"))
    tool = c.tools["terraform"]
    if probs:
        out.append(rule(False, "not run: terraform runs only when the static checks above "
                               "pass (the Week 11 rule)"))
    elif not tool:
        out.append(rule(None, "NOT CHECKED: terraform is not installed here (the Checks run "
                              "has Terraform 1.16.4)"))
    else:
        key = tool_key(c, ictx, tool)
        if key in _TOOL_MEMO and c.out is None:
            ok, tprobs, creates = _TOOL_MEMO[key]
        else:
            with Echo(C, c.out):
                ok, tprobs = C.tool_problems(ictx, tool)
            creates = ictx.get("plan_creates", "?")
            if ok is not None:
                _TOOL_MEMO[key] = (ok, tprobs, creates)
        if ok is None:
            out.append(rule(None, "NOT CHECKED: " + "; ".join(tprobs)))
        elif ok:
            out.append(rule(True, f"init, validate, fmt -check and plan pass (the plan creates "
                                  f"{creates} resource(s))"))
        else:
            out.append(rule(False, "; ".join(tprobs)))
    out.append(reach_rule(c, C, ictx))
    return out


# ===================================================== block 6: observability

def block6(c):
    M6, C = course("M6"), course("C")
    mctx = M6.build_ctx(C, c.repo, c.sha, c.slug)
    probs, target = M6.scrape_target(mctx)
    out = [rule(not probs, "; ".join(probs) or
                f"{target['how']}: port {target['port']}, path {target['path']}")]
    live = None
    with App(c, ["bash", "scripts/run.sh"], c.root, mount="/app") as app:
        if app.infra:
            r = rule(None, f"NOT CHECKED: {app.infra}")
        elif app.fatal:
            r = rule(False, app.fatal)
        else:
            if not c.tools["promtool"]:
                c.say("promtool is not installed here: the checker uses mark_m6.py's copy of "
                      "promtool's parser (the same messages)", "")
            live = M6.Live(mctx, None, None, None, c.tools["promtool"], url=app.base)
            with Echo(M6, c.out):
                live.start()
                if not live.fatal:
                    live.collect()
            r = metrics_rule(live)
    out.append(r)
    if live is not None:
        for w in ([f"promtool lint (not scored): {'; '.join(live.promtool_lint[:6])}"]
                  if live.promtool_lint else []) + live.notes:
            c.say(f"note: {w}")
    if r["ok"] is None:
        return out + [rule(None, "NOT CHECKED: the app could not be started on the marker's "
                                 "machine (see above)")] * 3
    if not r["ok"]:
        dprobs = mctx["dashboard_problems"] + M6.dashboard_static(mctx["dashboards"])[0]
        return out + [not_checked_after("/metrics must answer and parse")] * 2 + [
            rule(False, "; ".join(dprobs)) if dprobs else
            not_checked_after("the metric names are looked up in /metrics, which must answer")]
    view = types.SimpleNamespace(**vars(live))
    view.cardinality = []                     # the next rule, on its own
    ok, detail = M6.block_metrics(view)
    out.append(rule(ok, detail))
    if live.cardinality:
        out.append(rule(False, "; ".join(
            f"{fam} gained {new} new series from {M6.CARDINALITY_PATHS} requests to random "
            f"paths (e.g. {example}) - label by ROUTE, not by the raw URL, or one label can "
            f"create millions of series" for fam, new, example in live.cardinality)))
    else:
        out.append(rule(True, f"{M6.CARDINALITY_PATHS} requests to random paths added fewer "
                              f"than {M6.CARDINALITY_LIMIT} series to every metric"))
    dprobs, best = M6.dashboard_static(mctx["dashboards"])
    dprobs = mctx["dashboard_problems"] + dprobs
    if not dprobs and best is not None:
        fams = live.final or live.after or live.before
        exposed = M6.family_names(fams) | M6.declared_names(live.final_text or "")
        dprobs = M6.dashboard_live(mctx["dashboards"], best, fams, exposed)
    if not dprobs and best is None:
        dprobs = ["no dashboard in dashboards/ has a panel with a Prometheus query"]
    out.append(rule(not dprobs, "; ".join(dprobs) or
                    f"{best[0]}: every metric name exists; rate() of a counter and "
                    f"histogram_quantile() of a histogram"))
    return out


def metrics_rule(live):
    if live.infra:
        return rule(None, f"NOT CHECKED: {live.infra}")
    if live.fatal:
        return rule(False, live.fatal)
    if live.fatal_metrics:
        return rule(False, f"{live.fatal_metrics} - serve Prometheus metrics at /metrics")
    if live.parse_error:
        return rule(False, f"{live.metrics_path} does not parse as the Prometheus text format "
                           f"({live.parser or 'parser'}): {live.parse_error}")
    if live.stopped:
        return rule(False, f"your app's metrics broke during the checks: {live.stopped}")
    if live.before is None:
        return rule(False, f"{live.metrics_path or '/metrics'} could not be read")
    return rule(True, f"{live.metrics_path} answers 200 and parses ({live.parser})")


BLOCK_FUNCS = {1: block1, 2: block2, 3: block3, 4: block4, 5: block5, 6: block6}


# ================================================================ the gate

def gate_credentials(repo):
    """Every commit on every branch (the M1-M6 scanner, from check_iac.py)."""
    return course("C").gate_no_secrets({"path": repo})


# ============================================================== the diagnosis

HEADING = re.compile(r"^[ \t]{0,3}#{1,6}[ \t]*(?:block[ \t]*)?([1-6])\b.*$", re.I | re.M)
COMMENT = re.compile(r"<!--.*?-->", re.S)
FENCE = re.compile(r"```[^\n]*\n(.*?)(?:```|\Z)", re.S)
INLINE = re.compile(r"(`+)(.+?)\1")
LABEL = re.compile(r"(?im)^[\s>*+-]*\**\s*(step|log line|log|changed|fix|what i changed)"
                   r"\s*\**\s*:\s*\**")
STEP_LABEL = re.compile(r"(?im)^[\s>*+-]*\**\s*step\s*\**\s*:\s*\**(.*)$")
WORD = re.compile(r"[^\W_]+", re.U)
ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
QUOTES = str.maketrans({"‘": "'", "’": "'", "“": '"', "”": '"'})
GH_MARKERS = [("##[error]", "Error: "), ("##[warning]", "Warning: "), ("##[notice]", "Notice: "),
              ("##[group]", ""), ("##[endgroup]", ""), ("##[debug]", "")]
COLUMNS = re.compile(r"^([^\t]*)\t([^\t]*)\t(.*)$")      # gh run view --log: job, step, line
STAMP = re.compile(r"^\ufeff?\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z ?")
HEADER = re.compile(r"^Checkpoint 2 - block ([1-6]):")
FAILED = re.compile(r"^Block ([1-6]): \d+ of \d+ rule\(s\) do not hold\.$")
# Lines this file prints the same for everyone, and the runner's own lines: not evidence.
GENERIC = re.compile(r"^(?:\$ |Run |shell: |env:|Error: Process completed with exit code|"
                     r"\(exit code -?\d+\)$|\(its output is read by the checker|"
                     r"The rules of block |Checkpoint 2 - block |Block [1-6]: |NOT CHECKED|"
                     r"->\s*(?:not checked|NOT CHECKED|not run:)|Block 2 takes the port|"
                     r"The container runs |Its output:$)")
RULE_LINE = re.compile(r"^(?:ok|NO|--) (.+)$")
PATHLIKE = re.compile(r"^(?:[\w.@~+-]*(?:/[\w.@~+-]*)+/?|[\w@~+-][\w.@~+-]*\.[A-Za-z]\w{0,7})$")


def norm(s):
    s = ANSI.sub("", s).translate(QUOTES)
    for a, b in GH_MARKERS:
        s = s.replace(a, b)
    return " ".join(s.split())


def load_logs(logs_dir):
    """{block: [line, ...]}: the lines each block's step printed in the runs where that step
    FAILED, with gh's job, step and timestamp columns removed. None: no logs given."""
    if not logs_dir:
        return None
    by_step = {norm(v).lower(): k for k, v in STEP_NAMES.items()}
    out = {n: [] for n in BLOCKS}
    for base, _, files in os.walk(logs_dir):
        for name in sorted(files):
            with open(os.path.join(base, name), encoding="utf-8", errors="replace") as f:
                raw = f.read()
            groups, current = {}, None
            for line in raw.splitlines():
                step = None
                m = COLUMNS.match(line)
                if m:
                    step = by_step.get(norm(m.group(2)).lower())
                    line = m.group(3)
                content = norm(STAMP.sub("", line, count=1))
                h = HEADER.match(content)
                if h:
                    current = int(h.group(1))
                blk = step or current      # gh may say UNKNOWN STEP: then the header decides
                if blk and content:
                    groups.setdefault(blk, []).append(content)
            for blk, lines in groups.items():
                if any(FAILED.match(ln) for ln in lines):
                    out[blk].extend(lines)
    return out


def generic(line):
    if GENERIC.match(line):
        return True
    m = RULE_LINE.match(line)
    if m and m.group(1) in RULE_TEXTS:
        return True
    return line.startswith("(") and line.endswith(")")    # a rule that holds, and why


def sections(body):
    body = COMMENT.sub("", (body or "").replace("\r\n", "\n"))
    marks = list(HEADING.finditer(body))
    out = {}
    for i, m in enumerate(marks):
        end = marks[i + 1].start() if i + 1 < len(marks) else len(body)
        n = int(m.group(1))
        out[n] = out.get(n, "") + body[m.end():end] + "\n"
    return out


LOG_LABEL = re.compile(r"(?im)^[\s>*+-]*\**\s*log(?: line)?\s*\**\s*:\s*\**(.+)$")


def quotes_in(section):
    found = []
    for fenced in FENCE.findall(section):
        found.extend(ln.strip() for ln in fenced.splitlines())
    rest = FENCE.sub(" ", section)
    found.extend(m.group(2).strip() for m in INLINE.finditer(rest))
    for m in LOG_LABEL.finditer(rest):  # forgot the backticks: the "Log line:" text itself
        if "`" not in m.group(1):
            found.append(m.group(1).strip())
    return [q for q in found if q.strip()]


def prose_of(section):
    s = FENCE.sub(" ", section)
    s = INLINE.sub(" ", s)
    return LABEL.sub(" ", s)


def mentions_file(section, path):
    for name in {path, path.rsplit("/", 1)[-1]}:          # k8s/service.yaml, or service.yaml
        if re.search(r"(?<![\w-])" + re.escape(name) + r"(?![\w-])", section, re.I):
            return True
    return False


def outside_quotes(section):
    """The section without its quoted log lines: the file a student names must be in their
    own words (`k8s/service.yaml` in backticks is fine), not inside the line they copied."""
    s = FENCE.sub(" ", section)
    s = LOG_LABEL.sub(" ", s)
    return INLINE.sub(lambda m: m.group(0) if not re.search(r"\s", m.group(2).strip()) else " ", s)


def block_file(path, n):
    return any(path == p or path.startswith(p) for p in BLOCK_FILES[n])


def quote_problem(q, names, commands):
    """Why a quote cannot be a log line (None if it can be)."""
    nq = norm(q)
    if len(nq.replace(" ", "")) < MIN_QUOTE or len(WORD.findall(nq)) < MIN_QUOTE_WORDS:
        return f"too short to be a log line (at least {MIN_QUOTE_WORDS} words)"
    if nq.lower() in {x.lower() for x in names}:
        return "only a step name"
    bare = re.sub(r"^(?:\$\s*|Run\s+)", "", nq)
    if bare in commands:
        return "a command from the workflow, not what it printed"
    if nq.startswith("$ "):
        return "a command the checker ran, not what it printed"
    if PATHLIKE.match(nq):
        return "only a file name or a path"
    if any(nq in r for r in RULE_TEXTS):
        return "the text of a rule, the same for everyone"
    return None


def log_match(q, lines):
    nq = norm(q)
    for ln in lines:
        if generic(ln):
            continue
        if nq in ln:
            return True
        if len(ln.replace(" ", "")) >= MIN_QUOTE and ln in nq:   # the line, plus words
            return True
    return False


def step_named(section, steps):
    low = norm(section).lower()
    if any(s.lower() in low for s in steps):
        return True
    for m in STEP_LABEL.finditer(section):
        val = norm(m.group(1)).strip("`*_ .").lower()
        if any(difflib.SequenceMatcher(None, val, s.lower()).ratio() >= 0.85 for s in steps):
            return True
    return False


def diagnose(section, n, steps, names, commands, changed, logs):
    """Points for block n's diagnosis, and why."""
    if not section or not section.strip():
        return {"points": 0, "parts": {}, "words": 0, "hash": None,
                "detail": "no text under this block's heading"}
    words = len(WORD.findall(prose_of(section)))
    parts, why = {}, []
    parts["step"] = step_named(section, steps)
    if not parts["step"]:
        why.append(f"step: names no step of block {n}")
    quotes = quotes_in(section)
    good, bad = [], []
    for q in quotes:
        p = quote_problem(q, names, commands)
        (bad if p else good).append(f"`{short(q, 50)}` is {p}" if p else q)
    if not quotes:
        log_ok, lwhy = False, "no log line in backticks"
    elif not good:
        log_ok, lwhy = False, bad[0]
    elif logs is None:
        log_ok, lwhy = None, "log line not verified here (the official run checks your logs)"
    elif any(log_match(q, logs.get(n, [])) for q in good):
        log_ok, lwhy = True, ""
    elif any(log_match(q, logs.get(m, [])) for q in good for m in BLOCKS if m != n):
        log_ok, lwhy = False, "the quoted line is from another block's step"
    else:
        log_ok, lwhy = False, (f"the quoted line is not in a failed run of '{STEP_NAMES[n]}' "
                               f"in your Checks logs")
    parts["log line"] = log_ok is not False
    if lwhy:
        why.append(f"log line: {lwhy}")
    mine = [f for f in changed if block_file(f, n)]
    parts["file"] = any(mentions_file(outside_quotes(section), f) for f in mine)
    if not parts["file"]:
        why.append("changed: names no file your pull request changed for this block")
    parts["words"] = words >= MIN_WORDS
    if not parts["words"]:
        why.append(f"{words} words of your own (at least {MIN_WORDS})")
    points = sum(DIAG_PARTS[k] for k, v in parts.items() if v)
    # The words of the student's own, without the step's name: the same explanation under
    # two blocks is the same text, whatever step each names.
    prose = " ".join(WORD.findall(prose_of(STEP_LABEL.sub(" ", section)).lower()))
    return {"points": points, "parts": parts, "words": words,
            "detail": "complete" if not why else "; ".join(why),
            "hash": hashlib.sha1(prose.encode()).hexdigest()[:12] if words >= MIN_WORDS else None}


def workflows(tree):
    out = []
    for path in sorted(tree):
        if path.startswith(".github/workflows/") and path.endswith((".yml", ".yaml")):
            try:
                wf = yaml.safe_load(text(tree, path))
            except yaml.YAMLError:
                continue
            jobs = wf.get("jobs") if isinstance(wf, dict) else None
            for job in (jobs or {}).values() if isinstance(jobs, dict) else []:
                for step in (job.get("steps") or []) if isinstance(job, dict) else []:
                    if isinstance(step, dict):
                        out.append(step)
    return out


def step_names(tree):
    """The names of the steps in the repository's workflows (and 'Run ...' for unnamed ones)."""
    names = set()
    for step in workflows(tree):
        if step.get("name"):
            names.add(str(step["name"]))
        elif isinstance(step.get("run"), str) and step["run"].strip():
            names.add("Run " + step["run"].strip().splitlines()[0])
    return {n.strip() for n in names if len(n.strip()) >= 4} | set(STEP_NAMES.values())


def commands_of(tree):
    return {norm(ln) for step in workflows(tree) if isinstance(step.get("run"), str)
            for ln in step["run"].splitlines() if norm(ln)}


def block_steps(tree, n):
    """The ways to name block n's step: its name in checks.yml, and its command."""
    cmd = f"python3 checkpoint/mark_cp2.py --block {BLOCKS[n]}"
    out = {STEP_NAMES[n], cmd}
    for step in workflows(tree):
        run_ = step.get("run")
        if isinstance(run_, str) and re.search(rf"--block\s+{BLOCKS[n]}\b", run_):
            if step.get("name"):
                out.add(str(step["name"]).strip())
            out.add(norm(run_.strip().splitlines()[0]))
    return out


def base_of(repo, rev):
    """The checkpoint's own commit (trailer CP2-Base), else the first commit."""
    rc, out = run(["git", "-C", repo, "log", "-n1", "--format=%H", "--grep=^CP2-Base:", rev])
    if rc == 0 and out.strip():
        return out.strip()
    rc, out = run(["git", "-C", repo, "rev-list", "--max-parents=0", rev])
    return out.split()[0] if rc == 0 and out.split() else None


def changed_files(repo, base, rev):
    if not base:
        return []
    rc, out = run(["git", "-C", repo, "diff", "--name-only", "--no-renames", base, rev])
    return [ln.strip() for ln in out.splitlines() if ln.strip()] if rc == 0 else []


# ================================================================== marking

def settings_of(repo, rev):
    rc, out = run(["git", "-C", repo, "show", f"{rev}:checkpoint/settings.json"])
    try:
        return json.loads(out) if rc == 0 else {}
    except ValueError:
        return {}


def default_slug(repo, rev):
    s = settings_of(repo, rev).get("repository")
    if s:
        return s
    rc, out = run(["git", "-C", repo, "remote", "get-url", "origin"])
    m = re.search(r"github\.com[:/]+([^/\s]+)/([^/\s]+?)(?:\.git)?/?$", out.strip()) if rc == 0 else None
    return f"{m.group(1)}/{m.group(2)}" if m else os.environ.get("GITHUB_REPOSITORY")


def evaluate(repo, rev, slug, blocks=tuple(BLOCKS), sandbox=None, app_deps=None, out=None):
    """{block: [rule results]} for the marked commit."""
    workdir = tempfile.mkdtemp(prefix="cp2-mark-")
    try:
        c = Ctx(repo, rev, slug or default_slug(repo, rev), workdir, sandbox, app_deps, out)
        res = {}
        for n in blocks:
            try:
                res[n] = BLOCK_FUNCS[n](c)
            except MarkerError:
                raise
            except Exception as e:            # a crash is NOT CHECKED, never a silent zero
                res[n] = [rule(None, f"NOT CHECKED: the checker crashed ({type(e).__name__}: "
                                     f"{short(str(e), 200)}) - tell the lecturer")]
        return c, res
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


def mark(repo=".", rev="HEAD", pr_body=None, logs_dir=None, slug=None, sandbox=None,
         app_deps=None, unchecked_ok=False):
    """The whole rubric. Returns a dict (see --json-out). unchecked_ok (tests only): a rule
    that could not be checked here does not stop a fix from counting."""
    repo = os.path.abspath(repo)
    sha = git(repo, "rev-parse", "--verify", rev + "^{commit}").strip()
    c, rules = evaluate(repo, sha, slug, sandbox=sandbox, app_deps=app_deps)
    gate_ok, gate_detail = gate_credentials(repo)
    base = base_of(repo, sha)
    changed = changed_files(repo, base, sha)
    trees = [c.tree]
    if base:
        try:
            trees.append(read_tree(repo, base))
        except MarkerError:
            pass
    names, commands = set(), set()
    for t in trees:
        names |= step_names(t)
        commands |= commands_of(t)
    logs = load_logs(logs_dir)
    secs = sections(pr_body) if pr_body is not None else {}
    skipped = []
    if pr_body is not None and logs is None:
        skipped.append({"name": "log lines", "detail": "no Checks logs given: the quoted lines "
                                                       "were not verified"})
    seen, blocks = {}, []
    for n in BLOCKS:
        checks = [dict(rule=BLOCK_RULES[n][i] if i < len(BLOCK_RULES[n]) else "?", **r)
                  for i, r in enumerate(rules[n])]
        for ch in checks:
            if ch["ok"] is None:
                skipped.append({"name": f"block {n}", "detail": ch["detail"]})
        good = (lambda ok: ok is not False) if unchecked_ok else (lambda ok: ok is True)
        fix = FIX_POINTS if checks and all(good(ch["ok"]) for ch in checks) else 0
        if pr_body is None:
            d = {"points": 0, "detail": "not checked: no pull request description given",
                 "hash": None}
        elif fix == 0:
            d = {"points": 0, "detail": "counts once the fix counts", "hash": None}
        else:
            steps = set().union(*(block_steps(t, n) for t in trees))
            d = diagnose(secs.get(n, ""), n, steps, names, commands, changed, logs)
            if d["hash"] and d["hash"] in seen:
                d = dict(d, points=0, detail=f"the same text as block {seen[d['hash']]}")
            elif d["hash"]:
                seen[d["hash"]] = n
        failed = [ch["detail"] for ch in checks if ch["ok"] is not True]
        detail = "; ".join(failed) if failed and not fix else ""
        if fix and d["points"] < DIAG_POINTS:
            detail = f"diagnosis {d['points']}/{DIAG_POINTS}: {d['detail']}"
        blocks.append({"n": n, "name": f"{n} {BLOCK_NAMES[n]}", "fix": fix,
                       "diagnosis": d["points"], "points": fix + d["points"],
                       "max": FIX_POINTS + DIAG_POINTS, "checks": checks, "diag": d,
                       "detail": detail})
    notes = []
    edited = [p for p in changed if p == ".github/workflows/checks.yml"
              or p.startswith("checkpoint/")]
    if edited:
        notes.append("the pull request changes the checks themselves (" + ", ".join(edited[:4]) +
                     "): this run used the lecturer's copy, but the quoted log lines may come "
                     "from edited checks - look at them")
    score = sum(b["points"] for b in blocks) if gate_ok else 0
    result = {"marker": VERSION, "repo": c.slug, "rev": sha, "score": score, "max": MAX_SCORE,
              "live_max": LIVE_POINTS,
              "gates": [{"name": "no credentials", "ok": gate_ok, "detail": gate_detail}],
              "blocks": blocks, "skipped": skipped, "changed": changed, "notes": notes,
              "pr_body_checked": pr_body is not None, "logs_checked": logs is not None,
              "tools": {k: bool(v) for k, v in c.tools.items()},
              "sandbox": sandbox or "none"}
    result["report"] = report(result)
    return result


MARKS = {True: "ok ", False: "NO ", None: "-- "}


def rule_lines(checks, details=False):
    out = []
    for ch in checks:
        out.append(f"   {MARKS[ch['ok']]} {ch['rule']}")
        if ch["ok"] is not True:
            out.append(f"       -> {ch['detail']}")
        elif details and ch["detail"]:
            out.append(f"       ({ch['detail']})")
    return out


def report(r):
    out = [f"INF 345 Checkpoint 2 - marker {r['marker']}",
           f"{r['repo']}  commit {r['rev'][:12]}   pull request description: "
           f"{'checked' if r['pr_body_checked'] else 'not given (use --pr-body FILE)'}", ""]
    g = r["gates"][0]
    out += [f"Gate  {'OK ' if g['ok'] else 'FAILED'}  {g['detail']}", ""]
    for b in r["blocks"]:
        out.append(f"Block {b['name']:<28} {b['points']:>2}/{b['max']}   (fix {b['fix']}/"
                   f"{FIX_POINTS}, diagnosis {b['diagnosis']}/{DIAG_POINTS})")
        out += rule_lines(b["checks"])
        if r["pr_body_checked"] and b["fix"]:
            out.append(f"   diagnosis: {b['diag']['detail']}")
        out.append("")
    for s in r["skipped"]:
        out.append(f"NOT CHECKED  {s['name']}: {s['detail']}")
    for n in r["notes"]:
        out.append(f"NOTE  {n}")
    if r["skipped"] or r["notes"]:
        out.append("")
    if not g["ok"]:
        out.append(f"SCORE: 0/{r['max']} - the gate failed. Change the credential first, then "
                   f"ask the lecturer.")
    elif not r["pr_body_checked"]:
        fixes = sum(b["fix"] for b in r["blocks"])
        out.append(f"SCORE: {fixes}/{r['max']} so far - the fixes. The other "
                   f"{len(BLOCKS) * DIAG_POINTS} points are the diagnoses in your pull request "
                   f"description (--pr-body FILE).")
    else:
        out.append(f"SCORE: {r['score']}/{r['max']} from the marker. Explaining one block live "
                   f"adds up to {LIVE_POINTS}.")
    return "\n".join(out)


def run_block(repo, rev, slug, name, sandbox=None, app_deps=None):
    """--block: one block, printed for the Checks log. Returns the exit code."""
    n = next(k for k, v in BLOCKS.items() if v == name)
    out = []
    c, res = evaluate(repo, rev, slug, blocks=(n,), sandbox=sandbox, app_deps=app_deps, out=out)
    print(f"Checkpoint 2 - block {n}: {BLOCK_NAMES[n]} - {c.slug} at {c.sha[:7]}")
    print()
    for ln in out:
        print(ln)
    checks = [dict(rule=BLOCK_RULES[n][i], **r) for i, r in enumerate(res[n])]
    print(f"The rules of block {n} ({BLOCK_NAMES[n]}):")
    for ln in rule_lines(checks, details=True):
        print(ln)
    bad = [ch for ch in checks if ch["ok"] is not True]
    print()
    print(f"Block {n}: every rule holds." if not bad else
          f"Block {n}: {len(bad)} of {len(checks)} rule(s) do not hold.")
    return 0 if not bad else 1


def main(argv=None):
    ap = argparse.ArgumentParser(description="INF 345 Checkpoint 2 marker (the rubric)")
    ap.add_argument("--repo", default=".", help="the repository (default: here)")
    ap.add_argument("--rev", default="HEAD", help="the commit to mark (default: HEAD)")
    ap.add_argument("--block", choices=list(BLOCKS.values()),
                    help="check one block, as the Checks workflow does")
    ap.add_argument("--slug", help="owner/name of the repository (default: "
                                   "checkpoint/settings.json)")
    ap.add_argument("--pr-body", help="a file holding your pull request description")
    ap.add_argument("--logs", help="a folder of your Checks logs (the official run)")
    ap.add_argument("--sandbox", metavar="IMAGE",
                    help="start the app inside this image, with no internet (official run)")
    ap.add_argument("--app-deps", help="with --sandbox: a folder with prometheus-client "
                                       "(pip install --target)")
    ap.add_argument("--json-out", metavar="FILE", help="also write the result as JSON")
    a = ap.parse_args(argv)
    try:
        if a.block:
            return run_block(a.repo, a.rev, a.slug, a.block, a.sandbox, a.app_deps)
        body = None
        if a.pr_body:
            with open(a.pr_body, encoding="utf-8", errors="replace") as f:
                body = f.read()
        r = mark(a.repo, a.rev, body, a.logs, a.slug, a.sandbox, a.app_deps)
    except MarkerError as e:
        print(f"marker: {e}", file=sys.stderr)
        return 2
    print(r["report"])
    rc, st = run(["git", "-C", a.repo, "status", "--porcelain", "--untracked-files=no"])
    if rc == 0 and st.strip() and a.rev == "HEAD":
        print("\nNote: you have uncommitted changes. The marker (and your Checks) see only "
              "what is committed.")
    if a.json_out:
        with open(a.json_out, "w", encoding="utf-8") as f:
            json.dump(r, f, indent=1)
    return 0 if r["score"] == MAX_SCORE else 1


if __name__ == "__main__":
    sys.exit(main())
