#!/usr/bin/env python3
"""
INF 345 Milestone 6 - observability, and the infrastructure as code.

Due Sunday 6 December 2026, 23:59 Almaty time (UTC+5) = 18:59 UTC. Deadlines are judged
by commit time: the marker reads the last commit on your default branch made before then.

    python3 mark_m6.py --path .                                # static checks, your last commit
    python3 mark_m6.py --path . --url http://localhost:8080    # + your running app
    python3 mark_m6.py --path . --live                         # + the official live checks
    python3 mark_m6.py --path . --tool terraform                # + terraform init/validate/fmt/plan
    python3 mark_m6.py --repo https://github.com/<you>/<project> --at-deadline --live --tool terraform

It needs Python 3.9+, git and PyYAML (you have it from M3-M5), and check_iac.py from the
Week 11 lab next to this file (or in ~/inf345-week11-lab/). --live needs Linux with Docker
and a `prometheus` binary (the official run happens on a GitHub runner); --url works anywhere.

WHAT M6 ASKS FOR - the contract
  GET /metrics              your service serves Prometheus metrics (from M6 the contract's
                            fourth line). Spring Boot: /actuator/prometheus is accepted too
  k8s/ (from M4)            the Pod template of your Deployment carries the three annotations
                            prometheus.io/scrape: "true", prometheus.io/port: "<your port>",
                            prometheus.io/path: "/metrics" - or k8s/ has a ServiceMonitor
  dashboards/*.json         a Grafana dashboard, exported as JSON (Classic or V2 Resource)
  infra/                    the Week 11 Terraform - checked by check_iac.py, unchanged

HOW THE LIVE CHECKS WORK. The marker pulls your image as ghcr.io/<you>/<project>:<the commit
SHA> (if that commit has no image, the newest earlier commit that has one), and starts it in
a Docker network with NO internet, no token and no host ports, with the settings of your k8s/
Deployment (PORT and the other ConfigMap values; app-secret keys get random values, as in M4).
Then it calls your app itself, and starts a pinned Prometheus that scrapes it exactly where your
annotations point. Nothing of yours runs outside that container.

Gates. Any gate failure scores the milestone 0.
  Terraform in infra/   at least one committed infra/*.tf file        (check_iac.py, Week 11)
  no state in Git       no *.tfstate, *.tfstate.* or .terraform/ in any commit   (check_iac.py)
  no credentials        no credential anywhere in the git history (the M1-M5 rule; check_iac.py)
  safe to run           k8s/ asks for nothing that reaches the machine: no hostPath, privileged,
                        host namespaces, added capabilities, hostPort... (the M4/M5 rule)

Then 100 points in four blocks of 25. A block scores 25 only if every check in it passes.
  the app emits     LIVE: /metrics (or /actuator/prometheus) answers 200; the text parses (promtool
  metrics           check metrics; lint findings are warnings, never points); at least one counter
                    and one histogram of YOUR OWN (process_*, go_*, python_*, nodejs_*, jvm_* and
                    promhttp_* come with the library and do not count; a summary is not a
                    histogram); both count real traffic: after the marker's 60 requests the counter
                    and the histogram's _count have each grown by at least 20; 20 requests to
                    random paths do not create 10 new series in any metric (label by ROUTE, not by
                    raw URL); no credential-looking value in the output
  Prometheus can    the three prometheus.io annotations on the POD TEMPLATE (annotations on the
  scrape it         Deployment's own metadata are a named failure), values in quotes, the port is
                    your container's port - or a ServiceMonitor/PodMonitor that reaches it;
                    LIVE: Prometheus 3.13.3, configured as your annotations say, records up == 1
                    with samples within 60 s
  the dashboard     dashboards/*.json parse (Classic, share-export, API or V2 Resource shape); one
  is real           dashboard has at least 4 panels with a Prometheus query (panels in rows and
                    tabs count), with 4 different queries; LIVE: every metric name in every query
                    exists in your /metrics (up and scrape_* are Prometheus's own); one panel takes
                    rate()/irate()/increase() of one of your counters, and one takes
                    histogram_quantile() of one of your histograms' _bucket series
  the               exactly the Week 11 checks (check_iac.py): static checks, then terraform init,
  infrastructure    validate, fmt -check and plan on a copy of the committed infra/
  is code

A block the marker could not check (the registry or Docker did not answer, a tool is missing on
the marker's side) says NOT CHECKED. That is not a zero: it means "run it again".

Exit code: 0 only if nothing failed and nothing was left unchecked. Nothing in this file is
hidden from students: it is the rubric.
"""

import argparse
import datetime
import importlib.util
import json
import os
import re
import secrets as pysecrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

try:
    import yaml                       # for k8s/; not needed by --combine
except ImportError:
    yaml = None


DEADLINE = "2026-12-06T23:59:59+05:00"          # Sunday 6 Dec, 23:59 Almaty (UTC+5)
DEADLINE_UTC = (datetime.datetime.fromisoformat(DEADLINE)
                .astimezone(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
PROMETHEUS_VERSION = "3.13.3"                    # the LTS line; the workflow pins its checksum
REGISTRY = "ghcr.io"
SECRET_NAME = "app-secret"
DEFAULT_SECRET_KEY = "API_KEY"
DEFAULT_PORT = 8080
METRICS_PATHS = ("/metrics", "/actuator/prometheus")
HEALTH_SECONDS = 120          # the app must answer /healthz within this (Java needs time)
SCRAPE_SECONDS = 60           # Prometheus must record up == 1 within this
SCRAPE_INTERVAL = "5s"
TRAFFIC = (("/healthz", 30), ("/", 30))
MIN_GROWTH = 20               # the counter and the histogram count must each grow by this much
CARDINALITY_PATHS = 20        # requests to /m6-cardinality-check/<random>
CARDINALITY_LIMIT = 10        # this many new series in one family = labelled by the raw URL
IMAGE_LOOKBACK = 20           # how many earlier first-parent commits may lend their image
MAX_BODY = 10 * 1024 * 1024
MIN_PANELS = 4
POLL_SECONDS = 2
RUNTIME_PREFIXES = ("process_", "go_", "python_", "nodejs_", "jvm_", "promhttp_")
ALWAYS_PRESENT = ("up",)      # ... and every name starting scrape_ (Prometheus adds them itself)
ACCEPT_TEXT = "text/plain;version=0.0.4;q=1.0, */*;q=0.1"
SAFE_VOLUME_TYPES = {"configMap", "secret", "emptyDir", "projected", "downwardAPI"}
PROBES = ("livenessProbe", "readinessProbe", "startupProbe")
BLOCK_NAMES = ["the app emits metrics", "Prometheus can scrape it", "the dashboard is real",
               "the infrastructure is code"]
METRICS, SCRAPE, DASHBOARD, IAC = BLOCK_NAMES


# ================================================================ helpers (= M4/M5)

def run(cmd, cwd=None, timeout=120, env=None, input=None):
    """Run a command, never raise. Returns (rc, stdout, stderr)."""
    e = dict(os.environ)
    if env:
        e.update(env)
    try:
        p = subprocess.run(cmd, cwd=cwd, env=e, timeout=timeout, capture_output=True,
                           encoding="utf-8", errors="replace", input=input)
        return p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired:
        return 124, "", f"timed out after {timeout}s"
    except OSError as exc:
        return 127, "", str(exc)


def repo_slug(url):
    m = re.search(r"github\.com[:/]+([^/\s]+)/([^/\s]+?)(?:\.git)?/?$", url or "")
    return f"{m.group(1)}/{m.group(2)}" if m else None


def dig(d, *keys, default=None):
    for k in keys:
        if not isinstance(d, dict):
            return default
        d = d.get(k)
        if d is None:
            return default
    return d


def as_int(v, default=None):
    if isinstance(v, bool):
        return default
    if isinstance(v, int):
        return v
    if isinstance(v, str) and re.fullmatch(r"\s*\d+\s*", v):
        return int(v)
    return default


def short(text, n=240):
    text = re.sub(r"\s+", " ", (text or "").strip())
    return text if len(text) <= n else text[:n - 3] + "..."


class Clock:
    """Time, replaceable in the tests."""
    def now(self):
        return time.monotonic()

    def sleep(self, s):
        time.sleep(s)


# ================================================================ check_iac.py (Week 11)

def load_check_iac(explicit=None):
    """Import check_iac.py: the Week 11 rubric for the infrastructure block, unchanged."""
    here = os.path.dirname(os.path.abspath(__file__))
    candidates = [explicit, os.environ.get("INF345_CHECK_IAC"),
                  os.path.join(here, "check_iac.py"),
                  os.path.expanduser("~/inf345-week11-lab/check_iac.py")]
    for path in candidates:
        if path and os.path.isfile(path):
            spec = importlib.util.spec_from_file_location("check_iac", path)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            return mod, path
    return None, None


# ================================================================ k8s/ (= M4, read from a commit)

def load_k8s(C, repo, sha, files):
    """The files directly in k8s/ at the marked commit, as `kubectl apply -f k8s/` reads them.
    -> (docs, problems). Each doc gets '_file'."""
    names = sorted(f for f in files if f.startswith("k8s/") and f.count("/") == 1
                   and f.endswith((".yaml", ".yml", ".json")))
    docs, problems = [], []
    for rel in names:
        text = C.read_at(repo, sha, rel) or ""
        try:
            loaded = list(yaml.safe_load_all(text))
        except yaml.YAMLError as exc:
            mark = getattr(exc, "problem_mark", None)
            where = f" (line {mark.line + 1})" if mark else ""
            problems.append(f"{rel}{where} is not valid YAML: "
                            f"{short(str(getattr(exc, 'problem', exc)), 90)}")
            continue
        for doc in loaded:
            if doc is None:
                continue
            if isinstance(doc, dict) and doc.get("kind") == "List":
                items = doc.get("items") or []
            else:
                items = [doc]
            for item in items:
                if isinstance(item, dict) and item.get("kind"):
                    item["_file"] = rel
                    docs.append(item)
    return docs, problems


def of_kind(docs, kind):
    return [d for d in docs if d.get("kind") == kind]


def name_of(doc):
    return dig(doc, "metadata", "name", default="") or ""


def pod_spec(dep):
    return dig(dep, "spec", "template", "spec", default={}) or {}


def all_containers(spec):
    out = []
    for field in ("initContainers", "containers", "ephemeralContainers"):
        out += [c for c in (spec.get(field) or []) if isinstance(c, dict)]
    return out


def split_image(ref):
    """'ghcr.io/o/r:tag@sha256:d' -> (repo, tag or None, digest or None)."""
    ref = (ref or "").strip()
    digest = None
    if "@" in ref:
        ref, digest = ref.split("@", 1)
    last = ref.rsplit("/", 1)[-1]
    tag = None
    if ":" in last:
        ref, tag = ref.rsplit(":", 1)
    return ref, tag, digest


def app_container(dep, expected_repo):
    cs = [c for c in (pod_spec(dep).get("containers") or []) if isinstance(c, dict)]
    if not cs:
        return None
    for c in cs:
        if split_image(c.get("image"))[0].lower() == (expected_repo or "").lower():
            return c
    return cs[0]


def config_maps(docs):
    return {name_of(d): (d.get("data") or {}) for d in of_kind(docs, "ConfigMap")}


def port_source(container, docs):
    """Where the container's PORT comes from.

    -> {'how': 'configmap'|'literal'|'secret'|'field'|'missing', 'cm':..., 'key':...,
        'value': str or None, 'optional': bool, 'via': text}"""
    cms = config_maps(docs)
    found = None
    for e in container.get("env") or []:
        if not isinstance(e, dict) or e.get("name") != "PORT":
            continue
        if "value" in e:
            found = {"how": "literal", "value": str(e.get("value")), "via": "env value"}
        elif dig(e, "valueFrom", "configMapKeyRef"):
            ref = e["valueFrom"]["configMapKeyRef"]
            cm, key = ref.get("name"), ref.get("key")
            found = {"how": "configmap", "cm": cm, "key": key,
                     "value": None if cm not in cms else
                     (None if cms[cm].get(key) is None else str(cms[cm].get(key))),
                     "optional": bool(ref.get("optional")),
                     "via": f"configMapKeyRef {cm}/{key}"}
        elif dig(e, "valueFrom", "secretKeyRef"):
            found = {"how": "secret", "value": None, "via": "a Secret"}
        else:
            found = {"how": "field", "value": None, "via": "valueFrom"}
    if found:
        return found
    for ef in container.get("envFrom") or []:
        if not isinstance(ef, dict):
            continue
        prefix = ef.get("prefix") or ""
        if ef.get("configMapRef"):
            cm = ef["configMapRef"].get("name")
            for key, val in (cms.get(cm) or {}).items():
                if prefix + str(key) == "PORT":
                    found = {"how": "configmap", "cm": cm, "key": key,
                             "value": None if val is None else str(val),
                             "optional": bool(ef["configMapRef"].get("optional")),
                             "via": f"envFrom configMapRef {cm}"}
        if ef.get("secretRef"):
            pass            # a Secret cannot be searched statically; handled below
    return found or {"how": "missing", "value": None, "via": ""}


def container_port_named(container, name):
    for p in container.get("ports") or []:
        if isinstance(p, dict) and p.get("name") == name:
            return as_int(p.get("containerPort"))
    return None


def resolve_port(value, container):
    """A probe port or a Service targetPort -> the container port number, or None."""
    n = as_int(value)
    if n is not None:
        return n
    if isinstance(value, str):
        return container_port_named(container, value)
    return None


def gate_safe(ctx):
    """Refuse anything that could reach the machine the marker runs on."""
    problems = []
    for d in ctx["docs"] or []:
        where = f"{d['_file']} ({d.get('kind')} {name_of(d)})"
        if d.get("kind") == "Service":
            if dig(d, "spec", "externalIPs"):
                problems.append(f"{where}: spec.externalIPs is not allowed")
            continue
        if d.get("kind") != "Deployment":
            continue
        spec = pod_spec(d)
        for f in ("hostNetwork", "hostPID", "hostIPC"):
            if spec.get(f) is True:
                problems.append(f"{where}: {f}: true shares the machine's "
                                f"{f[4:].lower()} namespace - not allowed")
        if dig(spec, "securityContext", "sysctls"):
            problems.append(f"{where}: securityContext.sysctls is not allowed")
        for sc in (spec.get("securityContext") or {},):
            if dig(sc, "seccompProfile", "type") == "Unconfined":
                problems.append(f"{where}: seccompProfile Unconfined is not allowed")
            if sc.get("seLinuxOptions"):
                problems.append(f"{where}: seLinuxOptions are not allowed")
            if dig(sc, "appArmorProfile", "type") == "Unconfined":
                problems.append(f"{where}: appArmorProfile Unconfined is not allowed")
            if dig(sc, "windowsOptions", "hostProcess"):
                problems.append(f"{where}: hostProcess is not allowed")
        if spec.get("ephemeralContainers"):
            problems.append(f"{where}: ephemeralContainers cannot be declared in a template")
        for v in spec.get("volumes") or []:
            if not isinstance(v, dict):
                continue
            types = [k for k in v if k != "name"]
            bad = [t for t in types if t not in SAFE_VOLUME_TYPES]
            if bad:
                problems.append(f"{where}: volume '{v.get('name')}' is {bad[0]} - only "
                                f"configMap, secret, emptyDir, projected and downwardAPI "
                                f"volumes are allowed")
        for c in all_containers(spec):
            cn = f"{where} container '{c.get('name')}'"
            sc = c.get("securityContext") or {}
            if sc.get("privileged") is True:
                problems.append(f"{cn}: privileged: true is not allowed")
            if dig(sc, "capabilities", "add"):
                problems.append(f"{cn}: capabilities.add {dig(sc, 'capabilities', 'add')} is not "
                                f"allowed - drop capabilities, never add them")
            if sc.get("procMount") not in (None, "Default"):
                problems.append(f"{cn}: procMount {sc.get('procMount')} is not allowed")
            if dig(sc, "seccompProfile", "type") == "Unconfined":
                problems.append(f"{cn}: seccompProfile Unconfined is not allowed")
            if dig(sc, "appArmorProfile", "type") == "Unconfined":
                problems.append(f"{cn}: appArmorProfile Unconfined is not allowed")
            if sc.get("seLinuxOptions"):
                problems.append(f"{cn}: seLinuxOptions are not allowed")
            for p in c.get("ports") or []:
                if isinstance(p, dict) and p.get("hostPort"):
                    problems.append(f"{cn}: hostPort {p.get('hostPort')} is not allowed")
            for pr in PROBES:
                probe = c.get(pr) or {}
                if dig(probe, "httpGet", "host") or dig(probe, "tcpSocket", "host"):
                    problems.append(f"{cn}: {pr} sets a host - a probe checks your own Pod only")
            for hook in ("postStart", "preStop"):
                h = dig(c, "lifecycle", hook, default={}) or {}
                if dig(h, "httpGet", "host") or dig(h, "tcpSocket", "host"):
                    problems.append(f"{cn}: lifecycle.{hook} sets a host")
    if problems:
        seen, out = set(), []
        for p in problems:
            if p not in seen:
                seen.add(p)
                out.append(p)
        return False, "; ".join(out)
    return True, "no host access, no privileged containers, no added capabilities"


def the_deployment(ctx):
    deps = of_kind(ctx["docs"] or [], "Deployment")
    return deps[0] if len(deps) == 1 else None


def app_port(ctx):
    """(port number, how we know it) for the app container of the k8s/ Deployment."""
    dep, c = the_deployment(ctx), ctx.get("container")
    if not dep or not c:
        return DEFAULT_PORT, f"no Deployment in k8s/ - PORT={DEFAULT_PORT}, the contract's default"
    src = port_source(c, ctx["docs"])
    n = as_int(src.get("value"))
    if n:
        return n, f"PORT={n} from {src['via']}"
    if src["how"] == "missing":
        return DEFAULT_PORT, f"your Deployment does not set PORT - {DEFAULT_PORT}, the default"
    return DEFAULT_PORT, (f"PORT comes from {src['via']} and cannot be read from k8s/ - "
                          f"using {DEFAULT_PORT}")


# ================================================================ block 2, static: scrape config

def str_value(v):
    return v if isinstance(v, str) else None


def labels_match(selector, labels):
    if not isinstance(selector, dict) or not selector:
        return False
    if not isinstance(labels, dict):
        return False
    return all(str(labels.get(k)) == str(v) for k, v in selector.items())


def scrape_target(ctx):
    """How a cluster Prometheus would find this app, from k8s/ alone.

    -> (problems, target). target = {'port': int, 'path': str, 'how': text} or None."""
    docs = ctx["docs"] or []
    dep, c = the_deployment(ctx), ctx.get("container")
    if ctx.get("k8s_problems"):
        return list(ctx["k8s_problems"]), None
    if not docs:
        return ["there is no k8s/ folder with your M4 manifests - the annotations live on the Pod "
                "template of your Deployment there"], None
    if dep is None:
        n = len(of_kind(docs, "Deployment"))
        return [f"k8s/ must contain exactly one Deployment (M4) and it has {n}"], None
    port = ctx["port"]
    tmpl = dig(dep, "spec", "template", "metadata", "annotations", default={}) or {}
    own = dig(dep, "metadata", "annotations", default={}) or {}
    keys = ("prometheus.io/scrape", "prometheus.io/port", "prometheus.io/path")
    monitors = [d for d in docs if d.get("kind") in ("ServiceMonitor", "PodMonitor")]
    if not isinstance(tmpl, dict):
        tmpl = {}
    if any(k in tmpl for k in keys):
        problems = []
        scrape, p, path = tmpl.get("prometheus.io/scrape"), tmpl.get("prometheus.io/port"), \
            tmpl.get("prometheus.io/path")
        for k in keys:
            v = tmpl.get(k)
            if k not in tmpl:
                problems.append(f"{dep['_file']}: the Pod template has no {k} - M6 asks for all "
                                f"three annotations")
            elif not isinstance(v, str):
                problems.append(f"{dep['_file']}: {k}: {v!r} is not text - annotation values must "
                                f"be strings, in quotes ({k}: \"{v if not isinstance(v, bool) else str(v).lower()}\"), "
                                f"or kubectl refuses the Deployment")
        if isinstance(scrape, str) and scrape != "true":
            problems.append(f"{dep['_file']}: prometheus.io/scrape is \"{scrape}\" - it must be \"true\"")
        if isinstance(p, str):
            if not re.fullmatch(r"\d+", p.strip()):
                problems.append(f"{dep['_file']}: prometheus.io/port is \"{p}\" - it must be the "
                                f"port NUMBER, e.g. \"{port}\" (a port name does not work here)")
            elif c is not None:
                numbers = {as_int(x.get("containerPort")) for x in (c.get("ports") or [])
                           if isinstance(x, dict)} - {None}
                pn = int(p.strip())
                if pn != port and pn not in numbers:
                    problems.append(f"{dep['_file']}: prometheus.io/port is \"{pn}\" but your "
                                    f"container listens on {port} - Prometheus would knock on the "
                                    f"wrong port")
        if isinstance(path, str) and not path.startswith("/"):
            problems.append(f"{dep['_file']}: prometheus.io/path \"{path}\" must start with /")
        if problems:
            return problems, None
        return [], {"port": int(p.strip()), "path": path,
                    "how": f"prometheus.io annotations on the Pod template ({dep['_file']})"}
    if isinstance(own, dict) and any(k in own for k in keys) and not monitors:
        return [f"{dep['_file']}: the prometheus.io annotations are on the Deployment's own "
                f"metadata, not on spec.template.metadata - Prometheus discovers Pods, and a Pod "
                f"only carries what the template gives it. Move them under "
                f"spec.template.metadata.annotations"], None
    if monitors:
        return monitor_target(ctx, monitors)
    on_service = [d for d in of_kind(docs, "Service")
                  if any(k in (dig(d, "metadata", "annotations", default={}) or {}) for k in keys)]
    if on_service:
        return [f"{on_service[0]['_file']}: the prometheus.io annotations are on the Service - "
                f"some charts have a second job that reads those, but M6 asks for them on the "
                f"Pod template (spec.template.metadata.annotations of your Deployment), where "
                f"the usual kubernetes-pods job finds them"], None
    return ["no scrape configuration: put prometheus.io/scrape, prometheus.io/port and "
            "prometheus.io/path on your Deployment's Pod template (spec.template.metadata."
            "annotations), or add a ServiceMonitor to k8s/"], None


def monitor_target(ctx, monitors):
    docs, dep, c = ctx["docs"], the_deployment(ctx), ctx.get("container")
    pod_labels = dig(dep, "spec", "template", "metadata", "labels", default={}) or {}
    problems = []
    for mon in monitors:
        where = f"{mon['_file']} ({mon.get('kind')} {name_of(mon)})"
        if not str(mon.get("apiVersion", "")).startswith("monitoring.coreos.com/"):
            problems.append(f"{where}: apiVersion must be monitoring.coreos.com/v1")
            continue
        sel = dig(mon, "spec", "selector", "matchLabels", default={}) or {}
        if mon.get("kind") == "PodMonitor":
            if not labels_match(sel, pod_labels):
                problems.append(f"{where}: spec.selector.matchLabels {sel} does not match your Pod "
                                f"template's labels {pod_labels}")
                continue
            for ep in dig(mon, "spec", "podMetricsEndpoints", default=[]) or []:
                if not isinstance(ep, dict):
                    continue
                n = as_int(ep.get("portNumber")) if ep.get("portNumber") is not None else \
                    resolve_port(ep.get("port"), c or {})
                if n == ctx["port"]:
                    return [], {"port": n, "path": ep.get("path") or "/metrics", "how": where}
            problems.append(f"{where}: no podMetricsEndpoints entry names a container port that "
                            f"reaches your PORT {ctx['port']}")
            continue
        services = [s for s in of_kind(docs, "Service")
                    if labels_match(sel, dig(s, "metadata", "labels", default={}) or {})]
        if not services:
            problems.append(f"{where}: spec.selector.matchLabels {sel} matches no Service in k8s/ "
                            f"by its metadata.labels - a ServiceMonitor selects Services by their "
                            f"OWN labels, not by the Pod labels in spec.selector")
            continue
        for svc in services:
            ports = dig(svc, "spec", "ports", default=[]) or []
            for ep in dig(mon, "spec", "endpoints", default=[]) or []:
                if not isinstance(ep, dict):
                    continue
                for sp in ports:
                    if not isinstance(sp, dict):
                        continue
                    hit = (ep.get("port") is not None and sp.get("name") == ep.get("port")) or \
                          (ep.get("targetPort") is not None and
                           resolve_port(ep.get("targetPort"), c or {}) ==
                           resolve_port(sp.get("targetPort", sp.get("port")), c or {}))
                    if not hit:
                        continue
                    n = resolve_port(sp.get("targetPort", sp.get("port")), c or {})
                    if n == ctx["port"]:
                        return [], {"port": n, "path": ep.get("path") or "/metrics",
                                    "how": f"{where} -> Service {name_of(svc)}"}
        problems.append(f"{where}: no endpoint names a port of the selected Service that reaches "
                        f"your PORT {ctx['port']} (endpoints[].port is the Service port's NAME)")
    return problems, None


# ================================================================ the exposition format
#
# A port of the Prometheus text-format parser (prometheus/common expfmt, text_parse.go,
# v0.69.0 - the version inside Prometheus 3.13.3). It accepts and refuses exactly what
# `promtool check metrics` parses, with the same messages. It is used when promtool is not
# installed; the official run uses promtool itself. The tests compare the two.

class ParseError(Exception):
    def __init__(self, line, msg):
        super().__init__(f"text format parsing error in line {line}: {msg}")
        self.line, self.msg = line, msg


class Family:
    def __init__(self, name):
        self.name, self.type, self.help, self.samples = name, None, None, []


_EOF = object()
LEGACY_NAME = re.compile(r"^[a-zA-Z_:][a-zA-Z0-9_:]*$")
LEGACY_LABEL = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_]*$")
GO_FLOAT = re.compile(r"^[+-]?(?:(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?|inf|infinity)$|^nan$",
                      re.IGNORECASE)
TYPES = {"COUNTER": "counter", "GAUGE": "gauge", "SUMMARY": "summary", "UNTYPED": "untyped",
         "HISTOGRAM": "histogram", "GAUGE_HISTOGRAM": "gaugehistogram",
         "GAUGEHISTOGRAM": "gaugehistogram"}


def go_quote(s):
    """Go's %q for a string."""
    out = ['"']
    for ch in s:
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif ord(ch) < 0x20 or ord(ch) == 0x7f:
            out.append(f"\\x{ord(ch):02x}")
        else:
            out.append(ch)
    return "".join(out) + '"'


def go_quote_byte(b):
    """Go's %q for a byte."""
    ch = chr(b)
    special = {"\n": "\\n", "\r": "\\r", "\t": "\\t", "'": "\\'", "\\": "\\\\"}
    if ch in special:
        return "'" + special[ch] + "'"
    if b < 0x20 or b == 0x7f:
        return f"'\\x{b:02x}'"
    if b >= 0x80:
        return "'\\ufffd'"
    return f"'{ch}'"


def parse_go_float(s):
    if any(ch in s for ch in "pP_") or not GO_FLOAT.match(s):
        raise ValueError(s)
    v = float(s)
    if v in (float("inf"), float("-inf")) and "inf" not in s.lower():
        raise ValueError(s)                          # Go: ErrRange
    return v


class TextParser:
    """expfmt.TextParser, state for state. parse() -> {name: Family} or raises ParseError."""

    def __init__(self, data):
        self.data = data if isinstance(data, bytes) else data.encode("utf-8")
        self.pos = 0
        self.byte = None
        self.err = None              # None, _EOF or a ParseError
        self.line = 0
        self.token = bytearray()
        self.fams = {}
        self.mf = None
        self.metric = None
        self.label_pairs = []
        self.in_braces = self.in_braces_present = False
        self.is_count = self.is_sum = False
        self.le = self.quantile = None

    # -- byte reading
    def read(self):
        if self.pos >= len(self.data):
            self.err = _EOF
            return False
        self.byte = self.data[self.pos]
        self.pos += 1
        return True

    def fail(self, msg):
        self.err = ParseError(self.line, msg)

    def skip_blank_tab(self):
        while True:
            if not self.read():
                return
            if self.byte not in (0x20, 0x09):
                return

    def skip_if_blank(self):
        if self.byte in (0x20, 0x09):
            self.skip_blank_tab()

    def until_whitespace(self):
        self.token = bytearray()
        while self.err is None and self.byte not in (0x20, 0x09, 0x0A):
            self.token.append(self.byte)
            self.read()

    def until_newline(self, escapes):
        self.token = bytearray()
        escaped = False
        while self.err is None:
            if escapes and escaped:
                if self.byte == 0x5C:
                    self.token.append(0x5C)
                elif self.byte == 0x6E:
                    self.token.append(0x0A)
                elif self.byte == 0x22:
                    self.token.append(0x22)
                else:
                    self.fail(f"invalid escape sequence '\\{chr(self.byte)}'")
                    return
                escaped = False
            else:
                if self.byte == 0x0A:
                    return
                if self.byte == 0x5C:
                    escaped = True
                else:
                    self.token.append(self.byte)
            self.read()

    @staticmethod
    def name_start(b, metric):
        return (0x61 <= b <= 0x7A) or (0x41 <= b <= 0x5A) or b == 0x5F or b == 0x22 or \
            (metric and b == 0x3A)

    def name_cont(self, b, quoted, metric):
        if b is None:
            return False
        return self.name_start(b, metric) or (0x30 <= b <= 0x39) or (quoted and b < 0x80)

    def read_name(self, metric):
        """readTokenAsMetricName / readTokenAsLabelName."""
        self.token = bytearray()
        quoted = escaped = False
        if not self.name_start(self.byte, metric):
            return
        what = "metric name" if metric else "label name"
        while self.err is None:
            if escaped:
                if self.byte == 0x5C:
                    self.token.append(0x5C)
                elif self.byte == 0x6E:
                    self.token.append(0x0A)
                elif self.byte == 0x22:
                    self.token.append(0x22)
                else:
                    self.fail(f"invalid escape sequence '\\{chr(self.byte)}'")
                    return
                escaped = False
            else:
                if self.byte == 0x22:
                    quoted = not quoted
                    if not quoted:
                        self.read()
                        return
                elif self.byte == 0x0A:
                    self.fail(f"{what} {go_quote(self.token.decode('utf-8', 'replace'))} "
                              f"contains unescaped new-line")
                    return
                elif self.byte == 0x5C:
                    escaped = True
                else:
                    self.token.append(self.byte)
            self.read()
            if self.err is not None:
                return
            stop = 0x20 if metric else 0x3D
            if not self.name_cont(self.byte, quoted, metric) or (not quoted and self.byte == stop):
                return

    def read_label_value(self):
        self.token = bytearray()
        escaped = False
        while True:
            if not self.read():
                return
            if escaped:
                if self.byte in (0x22, 0x5C):
                    self.token.append(self.byte)
                elif self.byte == 0x6E:
                    self.token.append(0x0A)
                else:
                    self.fail(f"invalid escape sequence '\\{chr(self.byte)}'")
                    self.label_pairs = []
                    return
                escaped = False
                continue
            if self.byte == 0x22:
                return
            if self.byte == 0x0A:
                self.fail(f"label value {go_quote(self.token.decode('utf-8', 'replace'))} "
                          f"contains unescaped new-line")
                return
            if self.byte == 0x5C:
                escaped = True
            else:
                self.token.append(self.byte)

    def tok(self):
        return self.token.decode("utf-8", "replace")

    def mftype(self):
        return self.mf.type if self.mf is not None else "counter"   # Go: GetType() of nil

    def mfname(self):
        return self.mf.name if self.mf is not None else ""

    def set_current_family(self):
        self.is_count = self.is_sum = False
        name = self.tok()
        if not LEGACY_NAME.match(name):
            self.fail(f"invalid metric name {go_quote(name)}")
            return
        if name in self.fams:
            self.mf = self.fams[name]
            return
        base = name[:-6] if len(name) > 6 and name.endswith("_count") else \
            name[:-4] if len(name) > 4 and name.endswith("_sum") else name
        if base in self.fams and self.fams[base].type == "summary":
            self.mf = self.fams[base]
            self.is_count, self.is_sum = name.endswith("_count"), name.endswith("_sum")
            return
        hbase = base if base != name else (name[:-7] if len(name) > 7 and name.endswith("_bucket")
                                           else name)
        if hbase in self.fams and self.fams[hbase].type in ("histogram", "gaugehistogram"):
            self.mf = self.fams[hbase]
            self.is_count, self.is_sum = name.endswith("_count"), name.endswith("_sum")
            return
        self.mf = Family(name)
        self.fams[name] = self.mf

    def new_metric(self):
        self.metric = {"name": self.tok(), "labels": {}, "value": None, "role": "value"}

    # -- states
    def start_of_line(self):
        self.line += 1
        self.in_braces = self.in_braces_present = False
        self.skip_blank_tab()
        if self.err is not None:
            if self.err is _EOF:
                self.err = None
            return None
        if self.byte == 0x23:
            return self.start_comment
        if self.byte == 0x0A:
            return self.start_of_line
        if self.byte == 0x7B:
            self.in_braces = True
            return self.reading_labels
        return self.reading_metric_name

    def start_comment(self):
        self.skip_blank_tab()
        if self.err is not None:
            return None
        if self.byte == 0x0A:
            return self.start_of_line
        self.until_whitespace()
        if self.err is not None:
            return None
        if self.byte == 0x0A:
            return self.start_of_line
        keyword = self.tok()
        if keyword not in ("HELP", "TYPE"):
            while self.byte != 0x0A:
                if not self.read():
                    return None
            return self.start_of_line
        self.skip_blank_tab()
        if self.err is not None:
            return None
        self.read_name(True)
        if self.err is not None:
            return None
        if self.byte == 0x0A:
            return self.start_of_line
        if self.byte not in (0x20, 0x09):
            self.fail("invalid metric name in comment")
            return None
        self.set_current_family()
        if self.err is not None:
            return None
        self.skip_blank_tab()
        if self.err is not None:
            return None
        if self.byte == 0x0A:
            return self.start_of_line
        return self.reading_help if keyword == "HELP" else self.reading_type

    def reading_metric_name(self):
        self.read_name(True)
        if self.err is not None:
            return None
        if not self.token:
            self.fail("invalid metric name")
            return None
        self.set_current_family()
        if self.err is not None:
            return None
        if self.mf.type is None:
            self.mf.type = "untyped"
        self.new_metric()
        self.skip_if_blank()
        if self.err is not None:
            return None
        return self.reading_labels

    def reading_labels(self):
        self.le = self.quantile = None
        if self.byte != 0x7B:
            return self.reading_value
        return self.start_label_name

    def start_label_name(self):
        self.skip_blank_tab()
        if self.err is not None:
            return None
        if self.byte == 0x7D:
            if self.mf is None:
                self.fail("invalid metric name")
                self.label_pairs = []
                return None
            self.metric["labels"].update(self.label_pairs)
            self.label_pairs = []
            self.skip_blank_tab()
            if self.err is not None:
                return None
            return self.reading_value
        self.read_name(False)
        if self.err is not None:
            return None
        if not self.token:
            self.fail(f"invalid label name for metric {go_quote(self.mfname())}")
            return None
        self.skip_if_blank()
        if self.err is not None:
            return None
        if self.byte != 0x3D:
            if self.in_braces:
                if self.in_braces_present:
                    self.fail(f"multiple metric names for metric {go_quote(self.mfname())}")
                    return None
                if self.byte in (0x2C, 0x7D):
                    self.set_current_family()
                    if self.err is not None:
                        self.label_pairs = []
                        return None
                    if self.mf.type is None:
                        self.mf.type = "untyped"
                    self.new_metric()
                    self.in_braces_present = True
                    if self.byte == 0x2C:
                        return self.start_label_name
                    self.metric["labels"].update(self.label_pairs)
                    self.label_pairs = []
                    self.skip_blank_tab()
                    if self.err is not None:
                        return None
                    return self.reading_value
                self.fail(f"unexpected end of metric name {go_quote_byte(self.byte)}")
                return None
            self.fail(f"expected '=' after label name, found {go_quote_byte(self.byte)}")
            self.label_pairs = []
            return None
        name = self.tok()
        if name == "__name__":
            self.fail('label name "__name__" is reserved')
            self.label_pairs = []
            return None
        if not LEGACY_LABEL.match(name):
            self.fail(f"invalid label name {go_quote(name)}")
            self.label_pairs = []
            return None
        self.pair_name = name
        special = (self.mftype() == "summary" and name == "quantile") or \
            (self.mftype() in ("histogram", "gaugehistogram") and name == "le")
        if not special:
            if name in [n for n, _ in self.label_pairs]:
                self.fail(f"duplicate label names for metric {go_quote(self.mfname())}")
                self.label_pairs = []
                return None
            self.label_pairs.append((name, None))
        return self.start_label_value

    def start_label_value(self):
        self.skip_blank_tab()
        if self.err is not None:
            return None
        if self.byte != 0x22:
            self.fail(f"expected '\"' at start of label value, found {go_quote_byte(self.byte)}")
            return None
        self.read_label_value()
        if self.err is not None:
            return None
        try:
            value = bytes(self.token).decode("utf-8")
        except UnicodeDecodeError:
            self.fail(f"invalid label value {go_quote(self.tok())}")
            return None
        name = self.pair_name
        if self.label_pairs and self.label_pairs[-1][0] == name and self.label_pairs[-1][1] is None:
            self.label_pairs[-1] = (name, value)
        if self.mftype() == "summary" and name == "quantile":
            try:
                self.quantile = parse_go_float(value)
            except ValueError:
                self.fail(f"expected float as value for 'quantile' label, got {go_quote(value)}")
                self.label_pairs = []
                return None
            if self.metric is not None:
                self.metric["labels"]["quantile"] = value
        if self.mftype() in ("histogram", "gaugehistogram") and name == "le":
            try:
                self.le = parse_go_float(value)
            except ValueError:
                self.fail(f"expected float as value for 'le' label, got {go_quote(value)}")
                return None
            if self.metric is not None:
                self.metric["labels"]["le"] = value
        self.skip_blank_tab()
        if self.err is not None:
            return None
        if self.byte == 0x2C:
            return self.start_label_name
        if self.byte == 0x7D:
            if self.mf is None:
                self.fail("invalid metric name")
                return None
            self.metric["labels"].update(self.label_pairs)
            self.label_pairs = []
            self.skip_blank_tab()
            if self.err is not None:
                return None
            return self.reading_value
        self.fail(f"unexpected end of label value {go_quote(value)}")
        self.label_pairs = []
        return None

    def reading_value(self):
        self.until_whitespace()
        if self.err is not None:
            return None
        text = self.tok()
        try:
            value = parse_go_float(text)
        except ValueError:
            self.fail(f"expected float as value, got {go_quote(text)}")
            return None
        m = self.metric
        m["value"] = value
        t = self.mf.type
        if t in ("histogram", "gaugehistogram"):
            if self.is_count:
                m["role"] = "count"
            elif self.is_sum:
                m["role"] = "sum"
            elif self.le is not None:
                m["role"] = "bucket"
            if m["role"] in ("count", "bucket") and value < 0:
                what = "count" if m["role"] == "count" else "bucket population"
                self.fail(f"negative {what} for histogram {go_quote(self.mf.name)}")
                return None
        elif t == "summary":
            m["role"] = "count" if self.is_count else "sum" if self.is_sum else \
                "quantile" if self.quantile is not None else "value"
        self.mf.samples.append(m)
        if self.byte == 0x0A:
            return self.start_of_line
        return self.start_timestamp

    def start_timestamp(self):
        self.skip_blank_tab()
        if self.err is not None:
            return None
        self.until_whitespace()
        if self.err is not None:
            return None
        text = self.tok()
        if not re.fullmatch(r"[+-]?\d+", text) or not (-2 ** 63 <= int(text) < 2 ** 63):
            self.fail(f"expected integer as timestamp, got {go_quote(text)}")
            return None
        self.until_newline(False)
        if self.err is not None:
            return None
        if self.token:
            self.fail(f"spurious string after timestamp: {go_quote(self.tok())}")
            return None
        return self.start_of_line

    def reading_help(self):
        if self.mf.help is not None:
            self.fail(f"second HELP line for metric name {go_quote(self.mf.name)}")
            return None
        self.until_newline(True)
        if self.err is not None:
            return None
        self.mf.help = self.tok()
        return self.start_of_line

    def reading_type(self):
        if self.mf.type is not None:
            self.fail(f"second TYPE line for metric name {go_quote(self.mf.name)}, or TYPE "
                      f"reported after samples")
            return None
        self.until_newline(False)
        if self.err is not None:
            return None
        typ = self.tok().upper()
        if typ not in TYPES:
            self.fail(f"unknown metric type {go_quote(self.tok())}")
            return None
        self.mf.type = TYPES[typ]
        return self.start_of_line

    def parse(self):
        state = self.start_of_line
        while state is not None:
            state = state()
        if self.err is _EOF:
            self.err = ParseError(self.line, "unexpected end of input stream")
        if isinstance(self.err, ParseError):
            raise self.err
        return {k: f for k, f in self.fams.items() if f.samples}


def parse_exposition(data):
    return TextParser(data).parse()


def family_names(fams):
    """Every series name a PromQL query may use for these families. A classic histogram has
    no series under its bare name: only _bucket, _count and _sum."""
    names = set()
    for f in fams.values():
        for s in f.samples:
            names.add(s["name"])
        if f.type in ("histogram", "gaugehistogram"):
            names.update({f.name + "_bucket", f.name + "_count", f.name + "_sum"})
        elif f.type == "summary":
            names.update({f.name, f.name + "_count", f.name + "_sum"})
        else:
            names.add(f.name)
    return names


def declared_names(text):
    """Families declared with # TYPE but with no sample yet (a labelled counter nobody
    incremented). PromQL can query them as soon as the first sample appears."""
    names = set()
    for m in re.finditer(r"(?m)^[ \t]*#[ \t]*TYPE[ \t]+([a-zA-Z_:][a-zA-Z0-9_:]*)[ \t]+(\w+)", text):
        name, typ = m.group(1), m.group(2).lower()
        if typ == "histogram":
            names.update({name + "_bucket", name + "_count", name + "_sum"})
            continue
        names.add(name)
        if typ == "summary":
            names.update({name + "_count", name + "_sum"})
        elif typ == "counter" and not name.endswith("_total"):
            names.add(name + "_total")
    return names


def own(name):
    return not name.startswith(RUNTIME_PREFIXES)


def counters_of(fams):
    return {n: f for n, f in fams.items() if f.type == "counter" and own(n)}


def histograms_of(fams):
    return {n: f for n, f in fams.items() if f.type == "histogram" and own(n)}


def counter_total(f):
    return sum(s["value"] for s in f.samples if s["value"] == s["value"])   # NaN-safe


def histogram_count(f):
    return sum(s["value"] for s in f.samples if s["role"] == "count" and s["value"] == s["value"])


def series_sets(f):
    """Distinct label sets of a family (without le/quantile): the series a user creates."""
    return {tuple(sorted((k, v) for k, v in s["labels"].items() if k not in ("le", "quantile")))
            for s in f.samples}


def promtool_check(promtool, body):
    """-> (ok, parse error or '', [lint findings]). ok None if promtool could not run."""
    rc, out, err = run([promtool, "check", "metrics"], input=body, timeout=60)
    lines = [l.strip() for l in (err + "\n" + out).splitlines() if l.strip()]
    if rc == 0:
        return True, "", []
    if rc == 3:
        return True, "", lines
    if rc == 1:
        msg = next((l for l in lines if "parsing error" in l or "error" in l), "; ".join(lines[:2]))
        return False, msg.replace("error while linting: ", ""), []
    return None, f"promtool exited with {rc}: {short(' '.join(lines), 200)}", []


def check_content_type(ctype):
    """What Prometheus 3 does with this Content-Type (model/textparse/interface.go)."""
    if not ctype:
        return ("non-compliant scrape target sending blank Content-Type and no "
                "fallback_scrape_protocol specified for target")
    media = ctype.split(";")[0].strip().lower()
    if media in ("text/plain", "application/openmetrics-text", "application/vnd.google.protobuf"):
        return ""
    return (f"received unsupported Content-Type {go_quote(ctype)} and no fallback_scrape_protocol "
            f"specified for target")


# ================================================================ PromQL: the names a query uses

PROMQL_KEYWORDS = {"by", "without", "on", "ignoring", "group_left", "group_right", "offset",
                   "bool", "and", "or", "unless", "atan2"}
AGGREGATORS = {"sum", "min", "max", "avg", "group", "stddev", "stdvar", "count", "count_values",
               "bottomk", "topk", "quantile", "limitk", "limit_ratio"}
LABEL_LIST_KEYWORDS = {"by", "without", "on", "ignoring", "group_left", "group_right"}
RATE_FUNCTIONS = {"rate", "irate", "increase"}
GRAFANA_VARIABLE = re.compile(r"\$__\w+|\$\{[^}]*\}|\$\w+|\[\[[^\]]*\]\]")
PROMQL_TOKEN = re.compile(r"""
    (?P<ws>\s+)
  | (?P<comment>\#[^\n]*)
  | (?P<str>"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|`[^`]*`)
  | (?P<dur>\d+(?:\.\d+)?(?:ms|s|m|h|d|w|y)(?:\d+(?:ms|s|m|h|d|w|y))*(?![\w:]))
  | (?P<num>0[xX][0-9a-fA-F]+|(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?)
  | (?P<ident>[a-zA-Z_:][a-zA-Z0-9_:]*)
  | (?P<op>=~|!~|!=|==|<=|>=|[-+*/%^<>=(){}\[\],@:])
  | (?P<other>.)
""", re.VERBOSE | re.DOTALL)


def promql_tokens(expr):
    toks = []
    for m in PROMQL_TOKEN.finditer(expr):
        kind = m.lastgroup
        if kind in ("ws", "comment"):
            continue
        toks.append((kind, m.group(0)))
    return toks


def promql_analysis(expr):
    """-> (metric names, {function: set of names used inside its call}).

    Removed: Grafana variables, string literals, numbers and durations, range and subquery
    selectors [..], label matchers {..} (except an exact __name__="x"), label lists after
    by/without/on/ignoring/group_left/group_right, keywords, and anything followed by '('
    (a function or an aggregator)."""
    expr = GRAFANA_VARIABLE.sub(" ", expr or "")
    toks = promql_tokens(expr)
    names, inside = set(), {}
    stack = []                          # (closing char, function name or None)
    i, n = 0, len(toks)
    while i < n:
        kind, text = toks[i]
        nxt = toks[i + 1] if i + 1 < n else (None, None)
        if kind == "op" and text == "{":
            # label matchers: skip to the matching }, keep __name__="x" and quoted names
            j, depth = i + 1, 1
            while j < n and depth:
                k2, t2 = toks[j]
                if k2 == "op" and t2 == "{":
                    depth += 1
                elif k2 == "op" and t2 == "}":
                    depth -= 1
                    if depth == 0:
                        break
                elif k2 == "ident" and t2 == "__name__" and j + 2 < n and toks[j + 1] == ("op", "=") \
                        and toks[j + 2][0] == "str":
                    names.add(toks[j + 2][1][1:-1])
                    for fn in [f for _, f in stack if f]:
                        inside.setdefault(fn, set()).add(toks[j + 2][1][1:-1])
                elif k2 == "str" and (j == i + 1 or toks[j - 1] == ("op", ",")) and \
                        j + 1 < n and toks[j + 1][1] in (",", "}"):
                    names.add(t2[1:-1])           # Prometheus 3: {"quoted.name"}
                j += 1
            i = j + 1
            continue
        if kind == "op" and text == "[":
            j, depth = i + 1, 1
            while j < n and depth:
                if toks[j] == ("op", "["):
                    depth += 1
                elif toks[j] == ("op", "]"):
                    depth -= 1
                j += 1
            i = j
            continue
        if kind == "ident" and text in LABEL_LIST_KEYWORDS and nxt == ("op", "("):
            j, depth = i + 2, 1
            while j < n and depth:
                if toks[j] == ("op", "("):
                    depth += 1
                elif toks[j] == ("op", ")"):
                    depth -= 1
                j += 1
            i = j
            continue
        if kind == "op" and text == "(":
            stack.append((")", None))
            i += 1
            continue
        if kind == "op" and text == ")":
            if stack:
                stack.pop()
            i += 1
            continue
        if kind == "ident":
            low = text.lower()
            if text in PROMQL_KEYWORDS or low in ("inf", "nan"):
                i += 1
                continue
            if nxt == ("op", "("):
                stack.append((")", text))
                i += 2
                continue
            if text in AGGREGATORS and nxt[0] == "ident" and nxt[1] in ("by", "without"):
                # sum by (x) (...): the call opens after the label list
                j, depth = i + 3, 1
                while j < n and depth:
                    if toks[j] == ("op", "("):
                        depth += 1
                    elif toks[j] == ("op", ")"):
                        depth -= 1
                    j += 1
                if j < n and toks[j] == ("op", "("):
                    stack.append((")", text))
                    i = j + 1
                    continue
                i = j
                continue
            names.add(text)
            for fn in [f for _, f in stack if f]:
                inside.setdefault(fn, set()).add(text)
            i += 1
            continue
        i += 1
    return names, inside


def metric_names_in(expr):
    return promql_analysis(expr)[0]


def name_present(name, exposed):
    return name in exposed or name in ALWAYS_PRESENT or name.startswith("scrape_")


def did_you_mean(name, exposed):
    for cand in (name + "_total", name + "_bucket", re.sub(r"_total$", "", name),
                 re.sub(r"_(bucket|count|sum)$", "", name) + "_bucket"):
        if cand != name and cand in exposed:
            return cand
    return None


# ================================================================ Grafana dashboards

def ds_type(ds):
    """'prometheus', 'loki', ... from a datasource reference; None if unknown (= default)."""
    if isinstance(ds, dict):
        t = ds.get("type")
        if isinstance(t, str) and t:
            return t.lower()
        uid = str(ds.get("uid") or "")
        if uid in ("-- Mixed --", "-- Dashboard --", "-- Grafana --", "grafana"):
            return "meta"
        return None
    if isinstance(ds, str):
        low = ds.lower()
        if "loki" in low:
            return "loki"
        if low in ("-- grafana --", "-- mixed --", "-- dashboard --"):
            return "meta"
        return None
    return None


def is_prom(t):
    return t in (None, "prometheus")


def unwrap_dashboard(doc):
    """-> ('classic', dashboard) | ('v2', spec) | (None, reason)."""
    if not isinstance(doc, dict):
        return None, "is not a JSON object (a Grafana dashboard is one object)"
    api = str(doc.get("apiVersion") or "")
    if api.startswith("dashboard.grafana.app/"):
        spec = doc.get("spec")
        if not isinstance(spec, dict):
            return None, "has apiVersion dashboard.grafana.app but no spec"
        if api.split("/", 1)[1].startswith("v2") or "elements" in spec:
            return "v2", spec
        return "classic", spec
    if isinstance(doc.get("dashboard"), dict):
        return "classic", doc["dashboard"]            # the API shape {"meta":..., "dashboard":...}
    if isinstance(doc.get("elements"), dict) and "layout" in doc:
        return "v2", doc
    if "panels" in doc or "rows" in doc or "title" in doc:
        return "classic", doc
    return None, "is not a Grafana dashboard (no panels, no spec, no dashboard key)"


def classic_panels(dash):
    """Every panel that is not a row, including panels inside collapsed rows."""
    out = []
    library = (dash.get("__elements") or {}) if isinstance(dash.get("__elements"), dict) else {}

    def take(p):
        if not isinstance(p, dict):
            return
        if p.get("type") == "row":
            for q in p.get("panels") or []:
                take(q)
            return
        lp = p.get("libraryPanel")
        if isinstance(lp, dict) and not p.get("targets"):
            model = dig(library, lp.get("uid") or "", "model", default=None)
            if isinstance(model, dict):
                merged = dict(model)
                merged.setdefault("title", p.get("title"))
                out.append(merged)
                return
        out.append(p)

    for p in dash.get("panels") or []:
        take(p)
    for r in dash.get("rows") or []:                 # the pre-5.0 schema
        if isinstance(r, dict):
            for p in r.get("panels") or []:
                take(p)
    return out


def classic_queries(panel):
    """-> [(expr, hidden)] for the panel's Prometheus queries."""
    out = []
    pds = ds_type(panel.get("datasource"))
    for t in panel.get("targets") or []:
        if not isinstance(t, dict):
            continue
        tds = ds_type(t.get("datasource")) if t.get("datasource") is not None else pds
        if tds == "meta" and pds not in (None, "meta"):
            tds = pds
        expr = t.get("expr")
        if isinstance(expr, str) and expr.strip() and is_prom(tds):
            out.append((expr, bool(t.get("hide"))))
    return out


def v2_panels(spec):
    """Panels the layout shows (rows, tabs and grids, nested), resolved from spec.elements."""
    elements = spec.get("elements") if isinstance(spec.get("elements"), dict) else {}
    names = []

    def walk(layout):
        if not isinstance(layout, dict):
            return
        kind, s = layout.get("kind"), layout.get("spec") or {}
        if kind in ("GridLayout", "AutoGridLayout"):
            for item in s.get("items") or []:
                ref = dig(item, "spec", "element", "name")
                if ref:
                    names.append(ref)
        elif kind == "RowsLayout":
            for row in s.get("rows") or []:
                walk(dig(row, "spec", "layout"))
        elif kind == "TabsLayout":
            for tab in s.get("tabs") or []:
                walk(dig(tab, "spec", "layout"))

    layout = spec.get("layout")
    walk(layout)
    if not isinstance(layout, dict):
        names = list(elements)
    out = []
    for name in dict.fromkeys(names):
        el = elements.get(name)
        if isinstance(el, dict) and el.get("kind") == "Panel":
            out.append((name, el.get("spec") or {}))
    return out


def v2_queries(pspec):
    out = []
    for q in dig(pspec, "data", "spec", "queries", default=[]) or []:
        qs = (q or {}).get("spec") or {}
        query = qs.get("query") or {}
        if query.get("kind") == "DataQuery":
            t = (query.get("group") or "").lower() or None
        else:                                         # v2alpha1: the kind is the datasource type
            t = (query.get("kind") or "").lower() or None
            t = ds_type(qs.get("datasource")) or t
        expr = dig(query, "spec", "expr")
        if isinstance(expr, str) and expr.strip() and is_prom(t):
            out.append((expr, bool(qs.get("hidden"))))
    return out


def read_dashboard(text):
    """-> dict(kind, title, panels=[{title, queries=[(expr, hidden)]}]) or raises ValueError."""
    try:
        doc = json.loads(text)
    except ValueError as exc:
        raise ValueError(f"is not valid JSON: {short(str(exc), 120)}")
    kind, dash = unwrap_dashboard(doc)
    if kind is None:
        raise ValueError(dash)
    panels = []
    if kind == "classic":
        for p in classic_panels(dash):
            panels.append({"title": str(p.get("title") or "(no title)"), "queries": classic_queries(p)})
        title = dash.get("title")
    else:
        for name, ps in v2_panels(dash):
            panels.append({"title": str(ps.get("title") or name), "queries": v2_queries(ps)})
        title = dash.get("title")
    return {"kind": kind, "title": title or "(untitled)", "panels": panels}


def load_dashboards(C, repo, sha, files):
    """-> (dashboards [(file, dashboard)], problems)."""
    names = sorted(f for f in files if f.startswith("dashboards/") and f.count("/") == 1
                   and f.lower().endswith(".json"))
    if not names:
        others = [f for f in files if f.startswith("dashboards/")]
        hint = f" ({others[0]} is there, but only dashboards/*.json is read)" if others else ""
        return [], [f"no dashboards/*.json is committed{hint} - export your dashboard as JSON "
                    f"into dashboards/ and commit it"]
    out, problems = [], []
    for rel in names:
        text = C.read_at(repo, sha, rel) or ""
        if len(text) > 5 * 1024 * 1024:
            problems.append(f"{rel} is larger than 5 MB - that is not a hand-made dashboard")
            continue
        try:
            out.append((rel, read_dashboard(text)))
        except ValueError as exc:
            problems.append(f"{rel} {exc}")
    return out, problems


def query_panels(d):
    """Panels with at least one visible Prometheus query."""
    return [p for p in d["panels"] if any(not hidden for _, hidden in p["queries"])]


def dashboard_static(dashboards):
    """-> (problems, best dashboard or None)."""
    best, problems = None, []
    for rel, d in dashboards:
        qp = query_panels(d)
        exprs = {re.sub(r"\s+", "", e) for p in qp for e, h in p["queries"] if not h}
        score = (min(len(qp), len(exprs)), len(qp))
        if best is None or score > best[0]:
            best = (score, rel, d, qp, exprs)
    if best is None:
        return problems, None
    _, rel, d, qp, exprs = best
    if len(qp) < MIN_PANELS:
        empty = len(d["panels"]) - len(qp)
        problems.append(f"{rel} (\"{d['title']}\") has {len(qp)} panel(s) with a Prometheus query - "
                        f"{MIN_PANELS} are required" +
                        (f" ({empty} panel(s) have no query, or only another data source's)"
                         if empty else ""))
    elif len(exprs) < MIN_PANELS:
        problems.append(f"{rel}: the {len(qp)} panels use only {len(exprs)} different queries - "
                        f"four panels must ask four different questions")
    return problems, (rel, d)


def dashboard_live(dashboards, best, fams, exposed):
    """The checks that need your live /metrics."""
    problems = []
    for rel, d in dashboards:
        missing = {}
        for p in d["panels"]:
            for e, _ in p["queries"]:
                for name in metric_names_in(e):
                    if not name_present(name, exposed):
                        missing.setdefault(name, p["title"])
        for name, title in sorted(missing.items()):
            hint = did_you_mean(name, exposed)
            problems.append(f"{rel}: panel \"{title}\" queries {name}, which your app does not "
                            f"expose" + (f" - did you mean {hint}?" if hint else
                                         " (a dashboard from the internet shows nothing for your app)"))
    if best is None:
        return problems
    rel, d = best
    counters = {s["name"] for f in counters_of(fams).values() for s in f.samples} | \
        {n for n in counters_of(fams)}
    buckets = {f.name + "_bucket" for f in histograms_of(fams).values()}
    has_rate = has_quantile = False
    for p in query_panels(d):
        for e, hidden in p["queries"]:
            if hidden:
                continue
            _, inside = promql_analysis(e)
            if any(inside.get(fn, set()) & counters for fn in RATE_FUNCTIONS):
                has_rate = True
            if inside.get("histogram_quantile", set()) & buckets:
                has_quantile = True
    if not has_rate:
        problems.append(f"{rel}: no panel takes rate(), irate() or increase() of one of your "
                        f"counters ({', '.join(sorted(counters_of(fams))) or 'none found'}) - "
                        f"a request-rate panel is the R of RED")
    if not has_quantile:
        problems.append(f"{rel}: no panel takes histogram_quantile() of one of your histograms' "
                        f"_bucket series ({', '.join(sorted(buckets)) or 'none found'}) - a latency "
                        f"percentile is the D of RED")
    return problems


# ================================================================ the registry (anonymous, = M3)

MANIFEST_ACCEPT = ", ".join([
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.docker.distribution.manifest.v2+json",
])


NO_PROXY = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def http_get(url, headers=None, timeout=20, method="GET", limit=MAX_BODY, local=False):
    """-> (status or None, headers dict, body bytes). Never raises. local=True: no proxy
    (the app's container address and Prometheus are on this machine)."""
    req = urllib.request.Request(url, headers=headers or {}, method=method)
    try:
        opener = NO_PROXY.open if local else urllib.request.urlopen
        with opener(req, timeout=timeout) as r:
            return r.status, {k.lower(): v for k, v in r.headers.items()}, r.read(limit)
    except urllib.error.HTTPError as e:
        try:
            body = e.read(limit)
        except Exception:
            body = b""
        return e.code, {k.lower(): v for k, v in (e.headers or {}).items()}, body
    except Exception as e:                            # noqa: BLE001 - any network failure
        return None, {}, str(e).encode()


class Registry:
    """ghcr.io, read the way an anonymous `docker pull` reads it."""

    def __init__(self, get=http_get, host=REGISTRY):
        self.get, self.host = get, host

    def tag_state(self, name, tag):
        """-> 'ok' | 'missing' | 'denied' | 'unreachable: ...'"""
        q = urllib.parse.urlencode({"scope": f"repository:{name}:pull", "service": self.host})
        st, _, body = self.get(f"https://{self.host}/token?{q}")
        if st is None:
            return f"unreachable: {body.decode(errors='replace')[:120]}"
        if st != 200:
            return "denied"
        try:
            token = json.loads(body).get("token", "")
        except ValueError:
            token = ""
        auth = {"Authorization": f"Bearer {token}"} if token else {}
        st, _, _ = self.get(f"https://{self.host}/v2/{name}/manifests/{tag}",
                            dict(auth, Accept=MANIFEST_ACCEPT), method="HEAD")
        if st is None:
            return "unreachable: no answer for the manifest"
        if st == 200:
            return "ok"
        if st in (401, 403):
            return "denied"
        if st >= 500:
            return f"unreachable: HTTP {st}"
        return "missing"

    def find(self, name, shas):
        """The first commit (newest first) whose image exists. -> (sha, tag, notes) or (None,
        None, notes); notes[0] starts with 'unreachable' if the registry did not answer."""
        notes = []
        for i, sha in enumerate(shas):
            for tag in (sha, f"sha-{sha}", f"sha-{sha[:7]}", sha[:7]):
                st = self.tag_state(name, tag)
                if st == "ok":
                    return sha, tag, notes
                if st == "denied":
                    return None, None, [f"denied: {self.host} refused {name} to an anonymous "
                                        f"caller - is the package public (M3)?"]
                if st.startswith("unreachable"):
                    return None, None, [st]
        return None, None, [f"missing: no image tagged with the SHA of the last "
                            f"{len(shas)} commit(s) before the deadline"]


# ================================================================ Docker and Prometheus

class Docker:
    def __init__(self, exe="docker"):
        self.exe = exe

    def __call__(self, *args, timeout=120):
        return run([self.exe, *args], timeout=timeout)

    def available(self):
        rc, out, err = self("version", "--format", "{{.Server.Version}}", timeout=30)
        return rc == 0 and out.strip() != "", short(err or out, 160)


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class Prometheus:
    """A real Prometheus process, scraping one target, queried over its HTTP API."""

    def __init__(self, exe, clock):
        self.exe, self.clock = exe, clock
        self.proc = self.dir = self.port = None
        self.log = ""

    def start(self, address, path):
        self.dir = tempfile.mkdtemp(prefix="m6-prom-")
        self.port = free_port()
        config = {"global": {"scrape_interval": SCRAPE_INTERVAL, "scrape_timeout": "4s"},
                  "scrape_configs": [{
                      "job_name": "app", "metrics_path": path, "scheme": "http",
                      "body_size_limit": "10MB", "sample_limit": 50000,
                      "static_configs": [{"targets": [address]}]}]}
        cfg = os.path.join(self.dir, "prometheus.yml")
        with open(cfg, "w", encoding="utf-8") as fh:
            json.dump(config, fh, indent=2)          # JSON is YAML
        logf = open(os.path.join(self.dir, "prometheus.log"), "w")
        try:
            self.proc = subprocess.Popen(
                [self.exe, f"--config.file={cfg}", f"--storage.tsdb.path={self.dir}/data",
                 f"--web.listen-address=127.0.0.1:{self.port}", "--log.level=warn"],
                stdout=logf, stderr=subprocess.STDOUT)
        except OSError as exc:
            return False, f"could not start prometheus: {exc}"
        finally:
            logf.close()
        end = self.clock.now() + 30
        while self.clock.now() < end:
            st, _, _ = http_get(f"http://127.0.0.1:{self.port}/-/ready", timeout=3, local=True)
            if st == 200:
                return True, ""
            if self.proc.poll() is not None:
                break
            self.clock.sleep(0.5)
        return False, "prometheus did not become ready: " + short(self.read_log(), 300)

    def read_log(self):
        try:
            with open(os.path.join(self.dir, "prometheus.log"), encoding="utf-8",
                      errors="replace") as fh:
                return fh.read()[-2000:]
        except OSError:
            return ""

    def query(self, q):
        url = f"http://127.0.0.1:{self.port}/api/v1/query?" + urllib.parse.urlencode({"query": q})
        st, _, body = http_get(url, timeout=5, local=True)
        if st != 200:
            return None
        try:
            return json.loads(body)["data"]["result"]
        except (ValueError, KeyError, TypeError):
            return None

    def target(self):
        st, _, body = http_get(f"http://127.0.0.1:{self.port}/api/v1/targets", timeout=5, local=True)
        try:
            active = json.loads(body)["data"]["activeTargets"]
            return active[0] if active else {}
        except (ValueError, KeyError, TypeError, IndexError):
            return {}

    def stop(self):
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        if self.dir:
            shutil.rmtree(self.dir, ignore_errors=True)


def scalar(result):
    try:
        return float(result[0]["value"][1])
    except (TypeError, IndexError, KeyError, ValueError):
        return None


# ================================================================ the live checks

def container_settings(ctx, rng):
    """docker run options that give the container what its Pod would get (env, user, files)."""
    c, dep = ctx.get("container"), the_deployment(ctx)
    env, notes, opts = {}, [], []
    if c is None:
        env["PORT"] = str(ctx["port"])
        return env, opts, [], notes
    cms = config_maps(ctx["docs"])
    spec = pod_spec(dep)
    for ef in c.get("envFrom") or []:
        if isinstance(ef, dict) and ef.get("configMapRef"):
            prefix = ef.get("prefix") or ""
            for k, v in (cms.get(ef["configMapRef"].get("name")) or {}).items():
                env[prefix + str(k)] = "" if v is None else str(v)
        elif isinstance(ef, dict) and ef.get("secretRef"):
            notes.append("envFrom secretRef cannot be filled in: name each key with secretKeyRef")
    for e in c.get("env") or []:
        if not isinstance(e, dict) or not e.get("name"):
            continue
        name = str(e["name"])
        if "value" in e:
            env[name] = "" if e["value"] is None else str(e["value"])
        elif dig(e, "valueFrom", "configMapKeyRef"):
            ref = e["valueFrom"]["configMapKeyRef"]
            val = (cms.get(ref.get("name")) or {}).get(ref.get("key"))
            if val is not None:
                env[name] = str(val)
            else:
                notes.append(f"env {name}: {ref.get('name')}/{ref.get('key')} is not in k8s/")
        elif dig(e, "valueFrom", "secretKeyRef"):
            env[name] = pysecrets.token_hex(16) if rng is None else \
                "".join(rng.choice("0123456789abcdef") for _ in range(32))
        elif dig(e, "valueFrom", "fieldRef", "fieldPath"):
            fp = e["valueFrom"]["fieldRef"]["fieldPath"]
            env[name] = {"metadata.name": "m6-app", "metadata.namespace": "m6",
                         "spec.nodeName": "m6-node"}.get(fp, "")
    env["PORT"] = str(ctx["port"])
    sc = dict(dig(spec, "securityContext", default={}) or {})
    sc.update(c.get("securityContext") or {})
    user, group = as_int(sc.get("runAsUser")), as_int(sc.get("runAsGroup"))
    if user is not None:
        opts += ["--user", f"{user}:{group}" if group is not None else str(user)]
    if sc.get("readOnlyRootFilesystem") is True:
        opts.append("--read-only")
    tmpfs = {"/tmp"}
    vols = {v.get("name"): v for v in spec.get("volumes") or [] if isinstance(v, dict)}
    for m in c.get("volumeMounts") or []:
        if isinstance(m, dict) and "emptyDir" in (vols.get(m.get("name")) or {}) and m.get("mountPath"):
            tmpfs.add(m["mountPath"])
    for t in sorted(tmpfs):
        opts += ["--tmpfs", f"{t}:rw,size=64m"]
    command = [str(x) for x in (c.get("command") or [])]
    args = [str(x) for x in (c.get("args") or [])]
    entry = []
    if command:
        entry = ["--entrypoint", command[0]]
        args = command[1:] + args
    return env, opts + entry, args, notes


class Live:
    """Runs the image and Prometheus, and collects the evidence for blocks 1-3."""

    def __init__(self, ctx, docker, registry, prom_exe, promtool, clock=None, rng=None, url=None):
        self.ctx, self.docker, self.registry = ctx, docker, registry
        self.prom_exe, self.promtool = prom_exe, promtool
        self.clock, self.rng, self.url = clock or Clock(), rng, url
        self.base = None                    # http://<app>:<port>
        self.name = self.net = None
        self.infra = None                   # NOT CHECKED reason (marker side)
        self.fatal = None                   # the app could not be checked at all (student side)
        self.notes, self.warnings = [], []
        self.metrics_path = None
        self.before = self.after = self.final = None
        self.final_text = ""
        self.content_type = ""
        self.promtool_lint = []
        self.parse_error = None
        self.parser = None
        self.growth = None
        self.cardinality = None
        self.scrape = None                  # (ok, detail) or None if not run
        self.scrape_skip = ""
        self.fatal_metrics = None
        self.stopped = None                 # the app stopped answering during the checks
        self.scan = ctx.get("scan_line")

    # -- the app
    def start(self):
        if self.url:
            self.base = self.url.rstrip("/")
            return self.wait_healthy()
        ok, why = self.docker.available()
        if not ok:
            self.infra = f"Docker is not available on the marker's machine: {why}"
            return False
        image = self.ctx.get("image")
        if not image:
            self.pick_image()
            if self.infra or self.fatal:
                return False
            image = self.ctx["image"]
        local = False
        if self.ctx.get("image_given"):           # --image: perhaps a build on this machine
            rc, _, _ = self.docker("image", "inspect", "--format", "{{.Id}}", image, timeout=30)
            local = rc == 0
        rc, _, err = (0, "", "") if local else self.docker("pull", "--quiet", image, timeout=600)
        if rc != 0:
            if re.search(r"manifest unknown|not found|denied|unauthorized|no such image", err, re.I):
                self.fatal = f"docker pull {image} failed: {short(err, 200)}"
            else:
                self.infra = f"docker pull {image} failed: {short(err, 200)}"
            return False
        tag = pysecrets.token_hex(4) if self.rng is None else \
            "".join(self.rng.choice("0123456789abcdef") for _ in range(8))
        self.net, self.name = f"m6-net-{tag}", f"m6-app-{tag}"
        rc, _, err = self.docker("network", "create", "--internal", self.net, timeout=60)
        if rc != 0:
            self.infra = f"could not create the isolated network: {short(err, 200)}"
            self.net = None
            return False
        env, opts, args, notes = container_settings(self.ctx, self.rng)
        self.notes += notes
        cmd = ["run", "--detach", "--name", self.name, "--network", self.net,
               "--hostname", "app", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
               "--pids-limit", "512", "--memory", "1g", "--cpus", "1", "--label", "inf345=m6"]
        for k in sorted(env):
            cmd += ["--env", f"{k}={env[k]}"]
        cmd += opts + [image] + args
        rc, _, err = self.docker(*cmd, timeout=120)
        if rc != 0:
            self.fatal = f"docker run failed: {short(err, 240)}"
            return False
        rc, out, err = self.docker("inspect", "--format",
                                   "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}",
                                   self.name, timeout=30)
        ip = out.strip().split()[0] if rc == 0 and out.strip() else ""
        if not ip:
            self.infra = f"could not read the container's address: {short(err or out, 160)}"
            return False
        self.base = f"http://{ip}:{self.ctx['port']}"
        return self.wait_healthy()

    def pick_image(self):
        ctx = self.ctx
        if not ctx.get("slug"):
            self.fatal = "cannot work out your repository's name - use --repo or a clone of GitHub"
            return
        name = ctx["slug"].lower()
        sha, tag, notes = self.registry.find(name, ctx["candidates"])
        if sha is None:
            why = notes[0] if notes else "no image"
            if why.startswith("unreachable"):
                self.infra = f"{REGISTRY} did not answer: {why}"
            else:
                self.fatal = (f"no image to run: {why.split(': ', 1)[-1]} "
                              f"(ghcr.io/{name}) - your CI must publish every commit on main (M3)")
            return
        ctx["image"] = f"{REGISTRY}/{name}:{tag}"
        if sha != ctx["sha"]:
            self.notes.append(f"the marked commit {ctx['sha'][:7]} has no image in {REGISTRY}; "
                              f"running the image of {sha[:7]}, the newest earlier commit that has one")

    def wait_healthy(self):
        end = self.clock.now() + HEALTH_SECONDS
        last = ""
        while self.clock.now() < end:
            st, _, body = http_get(self.base + "/healthz", timeout=3, local=True)
            if st == 200:
                return True
            last = f"HTTP {st}" if st else body.decode(errors="replace")[:120]
            if self.name and self.exited():
                break
            self.clock.sleep(POLL_SECONDS)
        logs = self.logs(20)
        self.fatal = (f"your app never answered GET /healthz with 200 within {HEALTH_SECONDS} s "
                      f"(last: {short(last, 120)})" + (f". Its last log lines: {short(logs, 400)}"
                                                       if logs else ""))
        return False

    def exited(self):
        rc, out, _ = self.docker("inspect", "--format", "{{.State.Running}}", self.name, timeout=30)
        return rc == 0 and out.strip() == "false"

    def logs(self, n):
        if not self.name:
            return ""
        rc, out, err = self.docker("logs", "--tail", str(n), self.name, timeout=30)
        return (out + err).strip() if rc == 0 else ""

    def stop(self):
        if self.name:
            self.docker("rm", "--force", self.name, timeout=60)
        if self.net:
            self.docker("network", "rm", self.net, timeout=60)

    # -- metrics
    def fetch_metrics(self):
        paths = (self.metrics_path,) if self.metrics_path else METRICS_PATHS
        seen = []
        for path in paths:
            st, hdrs, body = http_get(self.base + path, {"Accept": ACCEPT_TEXT}, timeout=10, local=True)
            if st == 200 and body.strip():
                self.metrics_path = path
                self.content_type = hdrs.get("content-type", "")
                return body
            seen.append(f"{path}: {('HTTP ' + str(st)) if st else body.decode(errors='replace')[:80]}")
        self.fatal_metrics = "no metrics: " + "; ".join(seen)
        return None

    def parse(self, body):
        try:
            return parse_exposition(body)
        except ParseError as exc:
            self.parse_error = str(exc)
            return None

    def traffic(self, paths):
        failures = 0
        for path, count in paths:
            for _ in range(count):
                st, _, _ = http_get(self.base + path, timeout=5, local=True)
                if st is None:
                    failures += 1
        if failures:
            self.notes.append(f"{failures} of the marker's requests got no answer")

    def collect(self):
        """Read /metrics, send traffic, read again; random paths; read a last time."""
        self.fatal_metrics = None
        body = self.fetch_metrics()
        if body is None:
            return
        text = body.decode("utf-8", "replace")
        if self.promtool:
            ok, err, lint = promtool_check(self.promtool, text)
            if ok is None:
                self.notes.append(f"promtool could not run ({err}) - used the built-in parser")
            else:
                self.parser = "promtool"
                self.promtool_lint = lint
                if not ok:
                    self.parse_error = err
                    return
        self.before = self.parse(body)
        if self.before is None and self.parser == "promtool":
            self.infra = (f"promtool accepted {self.metrics_path} but the marker's own parser did "
                          f"not ({self.parse_error}) - a marker bug: tell the lecturer")
            self.parse_error = None
            return
        self.parser = self.parser or "built-in parser (= promtool's)"
        if self.before is None:
            return
        self.traffic(TRAFFIC)
        mid = self.fetch_metrics()
        self.after = self.parse(mid) if mid is not None else None
        if self.after is None:
            self.stopped = (f"after the marker's {sum(c for _, c in TRAFFIC)} requests, "
                            f"{self.metrics_path} no longer answered or parsed"
                            + (f" ({self.parse_error})" if self.parse_error else ""))
            self.parse_error = None
            return
        self.growth = growth(self.before, self.after)
        token = (lambda: pysecrets.token_hex(4)) if self.rng is None else \
            (lambda: "".join(self.rng.choice("0123456789abcdef") for _ in range(8)))
        self.traffic([(f"/m6-cardinality-check/{token()}", 1) for _ in range(CARDINALITY_PATHS)])
        last = self.fetch_metrics()
        self.final = self.parse(last) if last is not None else None
        if self.final is not None:
            self.final_text = last.decode("utf-8", "replace")
            self.cardinality = cardinality(self.after, self.final)
        else:
            self.stopped = (f"after {CARDINALITY_PATHS} requests to random paths, "
                            f"{self.metrics_path} no longer answered or parsed"
                            + (f" ({self.parse_error})" if self.parse_error else ""))
            self.parse_error = None

    def json_logs(self):
        logs = self.logs(50)
        lines = [l for l in logs.splitlines() if l.strip()]
        if not lines:
            return
        good = 0
        for l in lines:
            try:
                good += isinstance(json.loads(l), dict)
            except ValueError:
                pass
        if good * 2 < len(lines):
            self.warnings.append(f"{len(lines) - good} of your app's last {len(lines)} log lines are "
                                 f"not JSON objects - structured logs (Week 12) are not scored, but "
                                 f"they are what `kubectl logs | jq` and Loki read")

    # -- Prometheus
    def run_scrape(self, target):
        if not self.prom_exe:
            self.scrape = None
            self.scrape_skip = "no prometheus binary on this machine (the official run has 3.13.3)"
            return
        host = urllib.parse.urlparse(self.base)
        port = target["port"] if not self.url else (host.port or 80)
        address = f"{host.hostname}:{port}"
        prom = Prometheus(self.prom_exe, self.clock)
        try:
            ok, why = prom.start(address, target["path"])
            if not ok:
                self.scrape = None
                self.scrape_skip = why
                return
            end = self.clock.now() + SCRAPE_SECONDS
            up = samples = None
            while self.clock.now() < end:
                up = scalar(prom.query('up{job="app"}'))
                samples = scalar(prom.query('scrape_samples_scraped{job="app"}'))
                if up == 1 and samples:
                    self.scrape = (True, f"Prometheus {PROMETHEUS_VERSION} scraped "
                                         f"{address}{target['path']}: up == 1, "
                                         f"{int(samples)} samples")
                    return
                if up == 0:
                    t = prom.target()
                    if t.get("lastError"):
                        self.scrape = (False, f"Prometheus scraped {address}{target['path']} (as "
                                              f"{target['how']} say) and got: up == 0, "
                                              f"\"{short(t['lastError'], 200)}\"")
                        return
                self.clock.sleep(POLL_SECONDS)
            t = prom.target()
            self.scrape = (False, f"Prometheus never recorded up == 1 for {address}"
                                  f"{target['path']} within {SCRAPE_SECONDS} s"
                                  + (f": \"{short(t.get('lastError'), 200)}\"" if t.get("lastError")
                                     else ""))
        finally:
            prom.stop()


def growth(before, after):
    """How much each of your counters and histogram counts grew."""
    out = {"counters": {}, "histograms": {}}
    for n, f in counters_of(after).items():
        b = before.get(n)
        out["counters"][n] = counter_total(f) - (counter_total(b) if b else 0)
    for n, f in histograms_of(after).items():
        b = before.get(n)
        out["histograms"][n] = histogram_count(f) - (histogram_count(b) if b else 0)
    return out


def cardinality(after, final):
    """-> [(family, new series, an example label set)] for families that grew a lot."""
    out = []
    for n, f in sorted(final.items()):
        if n.endswith("_created"):
            continue                                  # the twin of a counter or histogram
        new = series_sets(f) - (series_sets(after[n]) if n in after else set())
        if len(new) >= CARDINALITY_LIMIT:
            example = dict(sorted(new)[0])
            out.append((n, len(new), example))
    return out[:2]


# ================================================================ marking

class Ctx(dict):
    """Everything the gates and blocks read."""


def build_ctx(C, repo, rev, slug, date="", subject="", candidates=None):
    ictx = C.build_ctx(repo, rev)                      # the Week 11 context: files, infra/
    files = ictx["files"]
    docs, k8s_problems = load_k8s(C, repo, ictx["sha"], files)
    expected = f"{REGISTRY}/{slug}".lower() if slug else None
    ctx = Ctx(repo=repo, sha=ictx["sha"], slug=slug, date=date, subject=subject, iac=ictx,
              files=files, docs=docs, k8s_problems=k8s_problems, notes=list(ictx["notes"]),
              warnings=[], candidates=candidates or [ictx["sha"]], image=None,
              expected_repo=expected, scan_line=C.scan_line)
    dep = the_deployment(ctx)
    ctx["container"] = app_container(dep, expected) if dep else None
    ctx["port"], ctx["port_how"] = app_port(ctx)
    ctx["dashboards"], ctx["dashboard_problems"] = load_dashboards(C, repo, ictx["sha"], files)
    return ctx


def gates(C, ctx):
    out = []
    for name, fn in C.GATES:
        ok, detail = fn(ctx["iac"])
        out.append({"name": name, "ok": ok, "detail": detail})
    if ctx["docs"]:
        ok, detail = gate_safe(ctx)
        out.append({"name": "safe to run", "ok": ok, "detail": detail})
    else:
        out.append({"name": "safe to run", "ok": True, "detail": "no k8s/ manifests to start"})
    return out


def block_metrics(live):
    """Block 1 from the live evidence. -> (ok, detail)."""
    if live.fatal:
        return False, live.fatal
    if getattr(live, "fatal_metrics", None) and live.before is None and not live.parse_error:
        return False, (f"{live.fatal_metrics} - serve Prometheus metrics at /metrics "
                       f"(Spring Boot: /actuator/prometheus)")
    if live.parse_error:
        return False, (f"{live.metrics_path} does not parse as the Prometheus text format "
                       f"({live.parser or 'parser'}): {live.parse_error}")
    if live.stopped:
        return False, f"your app's metrics broke during the checks: {live.stopped}"
    problems, facts = [], []
    fams = live.final or live.after or live.before or {}
    cs, hs = counters_of(fams), histograms_of(fams)
    summaries = [n for n, f in fams.items() if f.type == "summary" and own(n)]
    if not cs:
        problems.append("no counter of your own (# TYPE ... counter) - count your requests")
    if not hs:
        problems.append("no histogram of your own (# TYPE ... histogram)" +
                        (f" - {', '.join(sorted(summaries))} is a summary, and a summary cannot "
                         f"be added up across Pods: use a histogram" if summaries else
                         " - time your requests with one"))
    g = live.growth or {"counters": {}, "histograms": {}}
    if cs and live.growth is not None and not any(v >= MIN_GROWTH for v in g["counters"].values()):
        problems.append(f"no counter of yours grew by {MIN_GROWTH} while the marker sent "
                        f"{sum(c for _, c in TRAFFIC)} requests (/healthz and /): "
                        + ", ".join(f"{n} +{v:g}" for n, v in sorted(g["counters"].items()))
                        + " - a counter must count real requests")
    if hs and live.growth is not None and not any(v >= MIN_GROWTH for v in g["histograms"].values()):
        problems.append(f"no histogram of yours counted {MIN_GROWTH} of the marker's "
                        f"{sum(c for _, c in TRAFFIC)} requests: "
                        + ", ".join(f"{n}_count +{v:g}" for n, v in sorted(g["histograms"].items()))
                        + " - observe every request's duration")
    for fam, new, example in live.cardinality or []:
        problems.append(f"{fam} gained {new} new series from {CARDINALITY_PATHS} requests to "
                        f"random paths (e.g. {example}) - label by ROUTE, not by the raw URL, or "
                        f"one label can create millions of series")
    for line in live.final_text.splitlines():
        hit = live.scan(line) if live.scan else None
        if hit:
            problems.append(f"a credential-looking value is in your /metrics output ({hit}) - "
                            f"never put secrets or personal data in labels")
            break
    if problems:
        return False, "; ".join(problems)
    facts.append(f"{live.metrics_path} parses ({live.parser})")
    facts.append(f"counter(s) {', '.join(sorted(cs))}; histogram(s) {', '.join(sorted(hs))}")
    best_c = max(g["counters"].items(), key=lambda kv: kv[1])
    best_h = max(g["histograms"].items(), key=lambda kv: kv[1])
    facts.append(f"after the marker's requests {best_c[0]} +{best_c[1]:g}, {best_h[0]}_count "
                 f"+{best_h[1]:g}")
    return True, "; ".join(facts)


def mark(C, ctx, live=None, tool=None, iac_only=False):
    """-> the report dict (the shape summarise.py reads)."""
    rep = {"milestone": "M6", "repo": ctx["slug"],
           "commit": {"sha": ctx["sha"], "date": ctx["date"], "subject": ctx["subject"]},
           "image": None, "mode": "static", "gates": [], "blocks": [], "skipped": [], "score": 0,
           "capped": False, "notes": ctx["notes"], "warnings": ctx["warnings"]}
    if not iac_only:
        rep["gates"] = gates(C, ctx)
        rep["capped"] = any(not g["ok"] for g in rep["gates"])
        if rep["capped"]:
            return rep

    def add(name, ok, detail):
        if ok is None:
            rep["skipped"].append({"name": name, "detail": detail})
        else:
            rep["blocks"].append({"name": name, "points": 25 if ok else 0, "detail": detail})
            rep["score"] += 25 if ok else 0

    if not iac_only:
        scrape_problems, target = scrape_target(ctx)
        dashboards = ctx["dashboards"]
        dstatic, best = dashboard_static(dashboards)
        dstatic = ctx["dashboard_problems"] + dstatic
        if live is not None:
            rep["mode"] = "live" if not live.url else "url"
            try:
                started = live.start()
                rep["image"] = ctx.get("image")
                if started:
                    live.collect()
                    if not live.url:
                        live.json_logs()
                    if target and not scrape_problems:
                        live.run_scrape(target)
            finally:
                if not live.url:
                    live.stop()
            rep["notes"] += live.notes
            rep["warnings"] += live.warnings
            if live.promtool_lint:
                rep["warnings"].append("promtool lint (not scored): " +
                                       "; ".join(live.promtool_lint[:6]))
            ct = check_content_type(live.content_type) if live.metrics_path else ""
            if ct and live.metrics_path:
                rep["warnings"].append(f"your {live.metrics_path} answers with Content-Type "
                                       f"\"{live.content_type}\": Prometheus 3 says \"{ct}\"")
        # --- block 1
        if live is None:
            add(METRICS, None, "live checks not run: start your app and add --url, or --live")
        elif live.infra:
            add(METRICS, None, f"NOT CHECKED: {live.infra}")
        else:
            add(METRICS, *block_metrics(live))
        # --- block 2
        if scrape_problems:
            add(SCRAPE, False, "; ".join(scrape_problems))
        elif live is None:
            add(SCRAPE, None, f"static checks pass ({target['how']}: port {target['port']}, path "
                              f"{target['path']}); the live scrape is not run")
        elif live.infra:
            add(SCRAPE, None, f"NOT CHECKED: {live.infra}")
        elif live.fatal:
            add(SCRAPE, False, f"your app could not be scraped: {live.fatal}")
        elif live.scrape is None:
            add(SCRAPE, None, f"static checks pass ({target['how']}); live scrape NOT CHECKED: "
                              f"{getattr(live, 'scrape_skip', 'not run')}")
        else:
            add(SCRAPE, live.scrape[0], live.scrape[1])
        # --- block 3
        if dstatic:
            add(DASHBOARD, False, "; ".join(dstatic))
        elif live is None:
            rel, d = best
            add(DASHBOARD, None, f"static checks pass ({rel}: {len(query_panels(d))} panels with "
                                 f"queries); the metric names are checked against your live /metrics")
        elif live.infra:
            add(DASHBOARD, None, f"NOT CHECKED: {live.infra}")
        elif live.fatal or not (live.final or live.after or live.before):
            add(DASHBOARD, False, "the metric names in your dashboard cannot be checked: your app's "
                                  "/metrics could not be read (see the first block)")
        else:
            fams = live.final or live.after or live.before
            exposed = family_names(fams) | declared_names(live.final_text or "")
            problems = dashboard_live(dashboards, best, fams, exposed)
            rel, d = best
            if problems:
                add(DASHBOARD, False, "; ".join(problems))
            else:
                add(DASHBOARD, True, f"{rel}: {len(query_panels(d))} panels with Prometheus "
                                     f"queries; every metric name exists in your /metrics; rate() "
                                     f"over a counter and histogram_quantile() over a histogram")
    # --- block 4: exactly the Week 11 checks
    probs = C.static_problems(ctx["iac"])
    if probs:
        add(IAC, False, "; ".join(probs))
    elif not tool:
        add(IAC, None, "static checks pass; terraform init, validate, fmt -check and plan were not "
                       "run here (add --tool terraform; the official run always does)")
    else:
        ok, tprobs = C.tool_problems(ctx["iac"], tool)
        base = os.path.basename(tool)
        init_failed = ok is False and tprobs and tprobs[0].startswith(f"`{base} init` failed")
        if ok is None:
            add(IAC, None, f"NOT CHECKED: {'; '.join(tprobs)}")
        elif init_failed and (NETWORK_WORDS.search(tprobs[0]) or not registry_reachable(base)[0]):
            add(IAC, None, f"NOT CHECKED: the provider registry did not answer during init "
                           f"({registry_reachable(base)[1] or 'network error'}): {tprobs[0]}")
        elif ok:
            add(IAC, True, f"static checks pass; {os.path.basename(tool)} init, validate, fmt -check "
                           f"and plan pass (plan creates {ctx['iac'].get('plan_creates', '?')} "
                           f"resource(s))")
        else:
            add(IAC, False, "; ".join(tprobs))
    if not iac_only:
        warns = C.ignore_warnings(ctx["iac"]) if hasattr(C, "ignore_warnings") else []
        rep["warnings"] += warns
    return rep


NETWORK_WORDS = re.compile(r"could not connect|timed out|no such host|dial tcp|connection refused|"
                           r"TLS handshake|i/o timeout|network is unreachable|"
                           r"failed to request discovery document", re.I)


def registry_reachable(tool):
    """Is the provider registry up? Asked only after `init` failed, to tell an outage (NOT
    CHECKED) from a broken configuration (0)."""
    host = "registry.opentofu.org" if "tofu" in tool else "registry.terraform.io"
    st, _, body = http_get(f"https://{host}/.well-known/terraform.json", timeout=15)
    if st is None or st >= 500:
        return False, f"{host}: {('HTTP ' + str(st)) if st else body.decode(errors='replace')[:80]}"
    return True, ""


def combine(live_path, iac_path):
    """The official result: blocks 1-3 and the gates from the live step's file (written BEFORE
    terraform ran), block 4 from the terraform step's file."""
    try:
        with open(live_path, encoding="utf-8") as fh:
            rep = json.load(fh)
    except (OSError, ValueError):
        return None
    if rep.get("capped"):
        return rep
    iac = None
    try:
        with open(iac_path, encoding="utf-8") as fh:
            iac = json.load(fh)
    except (OSError, ValueError):
        iac = None
    mine = [b for b in rep.get("blocks", []) if b["name"] == IAC]
    if mine:                                           # static checks already failed: stays 0
        return rep
    rep["skipped"] = [s for s in rep.get("skipped", []) if s["name"] != IAC]
    new = None
    if iac and iac.get("repo") == rep.get("repo") and \
            (iac.get("commit") or {}).get("sha") == (rep.get("commit") or {}).get("sha"):
        new = next((b for b in iac.get("blocks", []) if b.get("name") == IAC), None)
        if new is None:
            new = next((s for s in iac.get("skipped", []) if s.get("name") == IAC), None)
    if new is None:
        rep["skipped"].append({"name": IAC, "detail": "NOT CHECKED: no result from the terraform "
                                                      "step - read that step's log, re-run"})
    elif "points" in new and new["points"] in (0, 25):
        rep["blocks"].append({"name": IAC, "points": new["points"], "detail": new.get("detail", "")})
        rep["score"] = sum(b["points"] for b in rep["blocks"])
    else:
        rep["skipped"].append({"name": IAC, "detail": new.get("detail", "NOT CHECKED")})
    rep["mode"] = "live+tool"
    return rep


def print_report(rep):
    print(f"\n  M6 for {rep['repo'] or '?'}  ({rep['mode']} checks)")
    c = rep.get("commit") or {}
    if c.get("sha"):
        print(f"  commit {c['sha'][:7]}  {c.get('date', '')}  {(c.get('subject') or '')[:50]}")
    if rep.get("image"):
        print(f"  image  {rep['image']}")
    print()
    for g in rep["gates"]:
        print(f"  [gate {'ok ' if g['ok'] else 'FAIL'}] {g['name']}: {g['detail']}")
    if rep["capped"]:
        print("\n  A gate failed, so this milestone scores 0.\n\nSCORE: 0/100")
        return
    print()
    results = {b["name"]: b for b in rep["blocks"] + rep["skipped"]}
    for name in BLOCK_NAMES:
        b = results.get(name)
        if not b:
            continue
        pts = f"{b['points']:>2}" if "points" in b else "--"
        print(f"  [ {pts}/25 ] {name}")
        print(f"            {b['detail']}")
    for w in rep.get("warnings") or []:
        print(f"  warning: {w}")
    for n in rep.get("notes") or []:
        print(f"  note: {n}")
    checked = 25 * len(rep["blocks"])
    if rep["skipped"]:
        print(f"\nSCORE: {rep['score']}/{checked} checked ({len(rep['skipped'])} block(s) not "
              f"checked here - see above)")
    else:
        print(f"\nSCORE: {rep['score']}/100")


def exit_code(rep):
    """1 if a gate or a block failed; 0 otherwise (blocks not checked here are listed)."""
    if rep["capped"]:
        return 1
    return 1 if any(b["points"] < 25 for b in rep["blocks"]) else 0


# ================================================================ main

def commit_info(repo_root, rev="HEAD"):
    rc, out, _ = run(["git", "log", "-1", "--format=%H%x09%cI%x09%s", rev], cwd=repo_root)
    if rc != 0 or not out.strip():
        return "", "", ""
    return tuple((out.strip().split("\t") + ["", "", ""])[:3])


def deadline_commit(repo_root):
    rc, out, _ = run(["git", "rev-list", "-1", "--first-parent", f"--before={DEADLINE}", "HEAD"],
                     cwd=repo_root)
    return out.strip() if rc == 0 and out.strip() else None


def first_parents(repo_root, sha, n):
    rc, out, _ = run(["git", "rev-list", f"--max-count={n}", "--first-parent", sha], cwd=repo_root)
    return [l.strip() for l in out.splitlines() if l.strip()] if rc == 0 else [sha]


def find_tool(explicit, name):
    if explicit:
        return explicit if os.path.isfile(explicit) else None
    return shutil.which(name)


def main(argv=None, clock=None, rng=None, registry=None, docker=None):
    ap = argparse.ArgumentParser(description="Mark INF 345 milestone 6.")
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--repo", help="https://github.com/<user>/<project> - cloned fresh")
    src.add_argument("--path", help="a local clone (its last COMMIT is marked)")
    src.add_argument("--combine", nargs=2, metavar=("LIVE_JSON", "IAC_JSON"),
                     help="merge the two result files of the official run into one")
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--live", action="store_true",
                      help="run your image and Prometheus (Linux with Docker; the official run)")
    mode.add_argument("--url", help="your app, already running, e.g. http://localhost:8080")
    ap.add_argument("--image", help="run this image instead of ghcr.io/<you>/<project>:<sha>")
    ap.add_argument("--tool", help="terraform or tofu: also run init, validate, fmt -check, plan")
    ap.add_argument("--iac-only", action="store_true",
                    help="only the infrastructure block (the official run's terraform step)")
    ap.add_argument("--at-deadline", action="store_true",
                    help=f"mark the last commit on or before {DEADLINE}")
    ap.add_argument("--check-iac", help="path to check_iac.py (Week 11 lab)")
    ap.add_argument("--promtool", help="path to promtool (default: promtool on PATH)")
    ap.add_argument("--prometheus", help="path to prometheus (default: prometheus on PATH)")
    ap.add_argument("--json", action="store_true", help="print the result as JSON only")
    ap.add_argument("--json-out", metavar="FILE", help="also write the result as JSON to FILE")
    a = ap.parse_args(argv)

    if a.combine:
        rep = combine(*a.combine)
        if rep is None:
            text = "no result - read this student's job log"
            if a.json_out:
                with open(a.json_out, "w", encoding="utf-8") as fh:
                    fh.write(text + "\n")
            print(text)
            return 1
        if a.json_out:
            with open(a.json_out, "w", encoding="utf-8") as fh:
                json.dump(rep, fh, indent=2)
        print(json.dumps(rep, indent=2) if a.json else "", end="")
        if not a.json:
            print_report(rep)
        return exit_code(rep)

    if yaml is None:
        print("::error::PyYAML is required: sudo apt install python3-yaml  (or pip install pyyaml)")
        return 2
    C, where = load_check_iac(a.check_iac)
    if C is None:
        print("::error::check_iac.py (Week 11) was not found. Put it next to mark_m6.py:\n"
              "  curl -fsSLO https://raw.githubusercontent.com/inf345/inf345-week11-lab/main/check_iac.py")
        return 2
    if C.DEADLINE != DEADLINE:
        print(f"::warning::check_iac.py has DEADLINE {C.DEADLINE}, mark_m6.py {DEADLINE}")
    if a.live:
        dk = docker or Docker()
        if not shutil.which(dk.exe) and docker is None:
            print("::error::--live needs docker on PATH (Linux with Docker Engine; or use --url)")
            return 2
    temps = []
    try:
        notes = []
        if a.repo:
            slug = repo_slug(a.repo)
            tmp = tempfile.mkdtemp(prefix="m6-")
            temps.append(tmp)
            rc, _, err = run(["git", "clone", "--quiet", a.repo, tmp], timeout=600)
            if rc != 0:
                print(f"::error::could not clone {a.repo}: {short(err, 200)}")
                return 1
            repo_root = tmp
        else:
            repo_root = os.path.abspath(a.path)
            rc, out, _ = run(["git", "remote", "get-url", "origin"], cwd=repo_root)
            slug = repo_slug(out.strip()) if rc == 0 else None
        rev = "HEAD"
        if a.at_deadline:
            dc = deadline_commit(repo_root)
            if dc:
                rev = dc
                notes.append(f"marking the last commit on or before {DEADLINE}")
            else:
                notes.append(f"no commit on or before {DEADLINE} - marking the newest commit")
        sha, date, subject = commit_info(repo_root, rev)
        if not sha:
            print("::error::no commits to mark (is this a git repository with a commit?)")
            return 1
        candidates = first_parents(repo_root, sha, IMAGE_LOOKBACK) if a.repo or a.at_deadline \
            else [sha]
        ctx = build_ctx(C, repo_root, rev if rev == "HEAD" else sha, slug, date, subject,
                        candidates)
        ctx["slug"] = slug
        ctx["iac"]["slug"] = slug
        ctx["notes"] = notes + ctx["notes"]
        if a.image:
            ctx["image"], ctx["image_given"] = a.image, True
        live = None
        if a.live or a.url:
            promtool = find_tool(a.promtool, "promtool")
            prom = find_tool(a.prometheus, "prometheus")
            live = Live(ctx, docker or Docker(), registry or Registry(), prom, promtool,
                        clock=clock, rng=rng, url=a.url)
            if not promtool:
                ctx["notes"].append("promtool not found - the built-in parser (a port of "
                                    "promtool's) checked the format; the official run uses "
                                    f"promtool {PROMETHEUS_VERSION}")
        rep = mark(C, ctx, live=live, tool=a.tool, iac_only=a.iac_only)
        rep["check_iac"] = os.path.basename(where)
        if a.json_out:
            with open(a.json_out, "w", encoding="utf-8") as fh:
                json.dump(rep, fh, indent=2)
        if a.json:
            print(json.dumps(rep, indent=2))
        else:
            print_report(rep)
        return exit_code(rep)
    finally:
        for t in temps:
            shutil.rmtree(t, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
