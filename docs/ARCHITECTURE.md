# Architecture

The analyzer is a small service around five single-purpose agents. A worker calls the agents over MCP
(streamable HTTP), correlates what they return into exploit chains, and stores everything in PostgreSQL.
Each agent can be run and tested alone, and every statement in a report points back to the output that
produced it.

```mermaid
flowchart LR
  UI["Dashboard (browser)"] -->|"upload, poll"| API["Flask API"]
  API -->|"enqueue job"| REDIS[("Redis (RQ broker)")]
  API --> PG[("PostgreSQL")]
  REDIS --> WORKER["worker-fast"]
  WORKER --> PG
  WORKER -->|"MCP over HTTP"| EXT["extraction agent"]
  WORKER -->|"MCP over HTTP"| FSA["filesystem agent"]
  WORKER -->|"MCP over HTTP"| SVC["services agent"]
  WORKER -->|"MCP over HTTP"| HRD["hardening agent"]
  WORKER -->|"MCP over HTTP"| CVE["cve agent"]
  CVE -->|"HTTPS"| NVD["NVD API"]
  API -.->|"writes"| FWV[("firmware volume")]
  FWV -.->|"read-only"| EXT
  EXT -.->|"writes"| WKV[("work volume")]
  WKV -.->|"read-only"| FSA
  WKV -.->|"read-only"| SVC
  WKV -.->|"read-only"| HRD
  WKV -.->|"read-only"| CVE
  JAN["janitor"] --> PG
  JAN -.->|"deletes expired"| FWV
  JAN -.->|"deletes expired"| WKV
  WORKER -.->|"optional"| REDIS
  REDIS -.->|"deep queue"| WDEEP["worker-deep (optional)"]
  WDEEP -->|"MCP over HTTP"| GHI["ghidra agent (optional)"]
  WKV -.->|"read-only"| GHI
```

## Components

| Piece | Job | Port |
|---|---|---|
| API | Accepts uploads, serves the dashboard, status, results and the SBOM; optional API key | 8000 |
| worker-fast | RQ task: runs the stages, checks the CVE cache, builds exploit chains with evidence | n/a |
| extraction agent | Copies the image to `/work/<job>/` and runs binwalk (sasquatch for old SquashFS) | 8101 |
| filesystem agent | Secrets in text files, weak accounts, debug-service files; compiled-binary strings are listed separately | 8102 |
| cve agent | Detects components by version string, looks them up in NVD (CPE first, keyword fallback), shared rate limiter | 8103 |
| hardening agent | NX, PIE, RELRO and stack canaries for every ELF executable, by static parsing | 8104 |
| services agent | Network services present, evidence that they start at boot, files that mention them | 8105 |
| ghidra agent (optional) | Deep static analysis: references to risky imported functions in a few network-facing binaries | 8201 |
| worker-deep (optional) | Runs the deep stage from the `deep` queue; appends its finding and chains | n/a |
| janitor | Expires uploads, extracted trees and old job records | n/a |

## What happens to one upload

1. The dashboard posts the image to `POST /jobs`. The API stores it on the firmware volume, hashes it,
   inserts a job row and enqueues it.
2. The worker asks the extraction agent to unpack it, then the filesystem agent to scan the tree.
3. The services, hardening and CVE stages then run concurrently. Each saves its finding as soon as it finishes,
   so the dashboard fills in progressively.
4. The worker builds the exploit chains from the findings (`shared/chain.py`), stores each with its severity and
   an evidence list, and marks the job `fast_done`.
5. With the deep tier enabled, the job is marked `deep_queued` instead. A second worker asks the Ghidra agent to
   analyze a few network-facing binaries (start, then poll), stores the finding in the `deep` tier, adds any
   review-lead chains, and marks the job `done`. If the deep stage fails, the error is recorded and the job still
   completes with its fast results.

## Failure behavior

Extraction, filesystem scan and CVE matching are required: if one fails, the job is marked `failed` with the error.
Services and hardening are optional: a failure is recorded as a finding with an `error` field and the job still
completes. Chains are only as strong as the evidence available, and say so in their own text.

## Storage and permissions

- PostgreSQL is the only system of record. Redis holds nothing durable.
- The `firmware` volume is written by the API and mounted read-only in the extraction agent.
- The `work` volume is written by the extraction agent only; every other agent mounts it read-only.
- Agents run as a non-root user, only read paths under their volume, and never follow symlinks out of the tree.
- Nothing from a firmware image is ever executed. Extraction parses untrusted data (binwalk, sasquatch); that
  is the riskiest component and the first candidate for further isolation.

## Security notes

- The API binds to localhost. `API_KEY` adds a bearer-token check on every `/jobs` route; it is a shared secret
  over plain HTTP, so use TLS before exposing the service.
- Every string that originates from a firmware image is HTML-escaped in the dashboard, which also ships with a
  restrictive Content-Security-Policy and no third-party resources.
- Services talk over an internal Docker network with no route out. Only the CVE agent (NVD lookups) and the API
  (published on localhost) also join a network with egress, so a compromised extractor cannot reach the internet.
  Postgres and Redis are not published to the host. The optional Ghidra container joins only the internal network,
  mounts `/work` read-only, drops all capabilities, and has memory, CPU and process limits. A read-only root
  filesystem is a sensible next hardening step once Ghidra's write locations are confirmed.

## Adding an agent

1. Write `scalable/agents/<name>_agent.py`: an `MCPServer` with one tool that takes `root` (a path under `/work`),
   guards the path the way the existing agents do, and returns a JSON-serializable dict.
2. Add `Containerfile.<name>` and a compose service (read-only `work` volume, its own port via `AGENT_PORT`).
3. In `worker/tasks.py`, add the URL setting and run it with `_optional_stage` inside the concurrent group.
4. If it should influence chains, pass its result to `build_chain_scored` and add evidence pointers there.
5. In `api/static/index.html`, add a stage name, a panel renderer and a count.
