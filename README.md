# Checkpoint 2 - practice

The same format as Checkpoint 2 on Tuesday 8 December, with **six practice faults, one
in each block**. None of them is one of the real checkpoint's faults, and the real ones
are harder, but you find them the same way: from the Checks log.

## How to use it (about 30 minutes)

1. Make your own copy **with its history** (one rule checks that the image tag is a commit
   of this repository, so "Use this template" will not work). On GitHub, create a new
   **public**, empty repository called `cp2-practice` in your account: no README, no
   licence. Then:

   ```bash
   git clone https://github.com/inf345/cp2-practice.git
   cd cp2-practice
   git remote set-url origin https://github.com/<you>/cp2-practice.git
   git push -u origin main
   ```

   Public repositories get free Actions minutes. The checks still treat the copy as
   `inf345/cp2-practice` (see `checkpoint/settings.json`), so you change no names.
2. Open **Actions** in your copy. The push started a **Checks** run. Read every red step.
3. Make a branch, open a pull request into your own `main`. Fix one thing, push, read the
   new run. Repeat.
4. After each fix, fill in that block of the pull request description.
5. Optional, with PyYAML: copy your pull request description into a file `pr.md`, then
   `python3 checkpoint/mark_cp2.py --pr-body pr.md`. Rules that need a tool you do not have
   say NOT CHECKED; the Checks run has every tool.

The walkthrough of the first fault is on the Checkpoint 2 preparation page. Try on your
own before you read it.

## The six blocks - 15 points each

| Block | What must be true | Checks step |
|---|---|---|
| **1. Deployment** | The cluster accepts and starts the Deployment: valid objects the API server takes; a rolling update that can make progress; never root, in a way the kubelet can check; the container's command starts the app; requests and limits it can live with | Deployment checks |
| **2. Services and probes** | Traffic and health checks reach the app: the Service selects the Pods and targets the port the app listens on; readiness and liveness probe `/healthz` on that port | Service and probe checks |
| **3. Configuration and secrets** | The Pods get their settings: `PORT` and one more setting from the ConfigMap, under keys that exist and not overridden; a value from `app-secret` (created on the cluster, never in Git); the ConfigMap in the Pods' namespace | Configuration checks |
| **4. GitOps** | Argo CD can deploy it from Git: the Application is valid, points at this repository, a branch and a folder that exist; automated sync with `prune` and `selfHeal`; CI builds and pushes, and never deploys; every image pinned to a full commit SHA; rollback is `git revert` | GitOps checks |
| **5. Terraform** | `infra/` keeps the Week 11 contract: `init`, `validate`, `fmt` and `plan` succeed; the provider version upper-bounded and matching the lock file; every variable described and defaulted; no state in Git; the published port reaches the app | Terraform checks |
| **6. Observability** | Prometheus and Grafana can use it: the annotations on the Pod template; `/metrics` parses; a counter and a histogram that count real requests, labelled by route; the dashboard asks for metrics that exist | Observability checks |

Each block is worth 10 points for the fix and 5 for its diagnosis; explaining one block
live adds the last 10. The exact rules are in `checkpoint/mark_cp2.py`.

## Rollback

If a deploy goes wrong, revert the commit on a branch and merge the revert into `main`.
Argo CD then syncs the restored configuration from Git.

    git revert <bad-commit-sha>
