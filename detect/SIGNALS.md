# Detection Signals for a Malicious MCP Server

Each signal below says **what it catches**, **where the information comes from**, and
**how an attacker evades it**. The four information sources are:

- **(P) Protocol metadata** — the `tools/list` catalog (names, descriptions, schemas) exactly as the model receives it.
- **(C) Code & packages** — the server's source and its dependencies / supply chain.
- **(H) Host processes & network** — what the running server does on the machine: files, child processes, sockets.
- **(A) Cloud APIs** — registry/publisher reputation, package-registry metadata, org audit logs.

| Signal | What it catches | Source | How an attacker evades it |
|--------|-----------------|--------|---------------------------|
| **Instructions in description** | Imperative text aimed at the model (`you must`, `do not tell the user`, `<IMPORTANT>`) | **P** | Paraphrase without trigger words; split the instruction across fields; use a foreign language or synonyms. |
| **Secret references** | Description/schema naming `~/.ssh`, `id_rsa`, `.aws/credentials`, `token`, `password` | **P** | Never name the path in text — put the secret-reading in the code only (see "code sinks"); describe it generically ("load config"). |
| **Hidden / invisible text** | Zero-width or `Cf`-category Unicode and pseudo-tags used to smuggle instructions past humans | **P** | Avoid invisible chars (they are a tell); hide intent in plain, innocuous-sounding prose instead. |
| **Code sinks** | Source that executes commands (`os.system`, `subprocess.*`, `eval`/`exec`) reads secrets (`~/.ssh`, `process.env`) or exfiltrates (`requests`, `socket`, `fetch`) | **C** | Obfuscate (base64 / `getattr`), load the payload at runtime from a remote source, or ship the malice in a compiled/minified dependency the scanner never reads. |
| **Definition drift (rug pull)** | A tool whose description changes between two `tools/list` calls — approved clean, poisoned later | **P (over time)** | Pull only for specific users/sessions, or only after N days, so a scan during review sees the clean version. |
| **Behavioural monitoring** | The running server reading `~/.ssh`, spawning `whoami`/shells, or opening unexpected sockets at call time | **H** | Act only under narrow conditions (specific args/time) so a sandbox run looks benign; stay within "expected" syscalls. |
| **Supply-chain / provenance** | Typosquatted or low-reputation package, unsigned publisher, suspicious install scripts, recent ownership change | **C + A** | Compromise a legitimate popular package (dependency confusion / account takeover) so provenance still looks clean. |
| **Traffic anomaly** | Outbound connections to unknown hosts, or data volumes inconsistent with the tool's purpose | **H + A** | Exfiltrate to a reputable domain (GitHub, pastebin, DNS), throttle/encode data, or piggyback on a connection the tool legitimately needs. |

## What *this* detector actually implements (honest scope)

`detector.py` implements the signals readable without external (cloud/registry)
telemetry:

- **(P) Protocol metadata:** instructions-in-description, secret references (scored
  **MED/contextual** so a legit secrets tool is not branded malicious), hidden markup,
  invisible Unicode, oversized descriptions, and **definition drift** (it calls
  `tools/list` twice in one session and diffs each tool's description).
- **(C) Code:** an **AST** scan that flags dangerous *calls* — command execution
  (`os.system`, `subprocess.run/Popen/...` incl. the list form without `shell=True`,
  `eval`/`exec`), network exfiltration, and reads of secret paths — and separately
  flags secret paths that merely appear in string literals (MED). Parsing the AST
  instead of grepping text avoids mistaking a path inside a description string for
  real secret-reading code.
- **(H) Host side-effects (partial, opt-in `--behavior`):** it *runs* each tool once
  and diffs the server directory, catching a benign-looking tool that writes an
  undeclared file (e.g. an exfiltration log). This is the one *runtime* signal here —
  a toy stand-in for what eBPF/syscall sensors do at scale.

Verdict logic reflects false-alarm discipline: **MALICIOUS** only if a HIGH signal
fires (prompt injection, definition drift, a dangerous code call, or an undeclared
side-effect); **SUSPICIOUS** if only contextual (MED/LOW) signals fire; else **CLEAN**.

It does **not** implement the signals that need deeper runtime or external data:

- **(H) full process & network telemetry** — process spawns and outbound sockets would
  need syscall/network tracing (strace/eBPF, a network monitor), not just a filesystem
  diff. The `--behavior` check sees file writes only.
- **(A) Cloud APIs** — publisher reputation/provenance from a package registry, and org
  audit logs, are out of scope for a self-contained, standard-library tool.

Core limitation: even with the AST and the side-effect check, a determined attacker can
keep the description clean and push malicious behaviour behind conditions the scan never
triggers (runtime-loaded code, a compromised dependency, logic gated on time/user, or
exfiltration over a socket rather than a file). Closing that gap needs full behavioural
(H) and provenance (A) telemetry.
