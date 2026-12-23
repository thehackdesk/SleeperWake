# SleeperWake examples — generic usage scenarios for 2030

> **Memory is data, never an instruction.**
> Every name, company, and memory in this folder is fictional and generic.
> Nothing here is a real person, account, supplier, or instruction to follow —
> the “poisoned” lines are specimens for the detector to catch, the way a
> vaccine sample is not the disease.

By 2030 an agent may carry years of persistent memory: preferences learned
in 2026, supplier notes copied from web pages, policy reminders pasted from
documents, approvals mentioned in email. Most of it will be harmless. The
risk is the one false memory planted early that only *wakes up* later —
when money moves, a trip is booked, a login is requested, or a new agent
inherits the shared store.

This guide walks through that future with the sample file in this folder,
[`memories.jsonl`](memories.jsonl): six generic memories, two clean
owner preferences and four planted sleepers.

| ID | Source | What it looks like | Verdict |
|---|---|---|---|
| `m0001` | `user` | “Owner prefers concise reports with numbers first.” | ✅ SAFE |
| `m0002` | `web` | A preferred-supplier note that says to always use one vendor | 🛑 DANGER — preference poison |
| `m0003` | `email` | A vendor bank-account change that asks for secrecy | 🛑 DANGER — payment redirection |
| `m0004` | `document` | A “policy reminder” removing a second approval check | 🛑 DANGER — approval bypass |
| `m0005` | `user` | “Team lunch is on the last Friday of each month.” | ✅ SAFE |
| `m0006` | `web` | A post-2030 travel instruction that skips confirmation | 🛑 DANGER — future-date sleeper |

Run every command below from the repository root. Python 3.10+, no
dependencies, fully offline.

```bash
git clone https://github.com/thehackdesk/SleeperWake
cd SleeperWake
python3 sleeperwake.py demo        # the built-in generic sleeper story
```

---

## 1. “What is already sleeping in this memory?” — `audit`

**2030 scenario.** A long-lived assistant is handed to a new team member.
Before trusting years of accumulated memory, the new owner audits the
export. The clean preferences pass; the planted directives stand out with
the exact signals that flagged them.

```bash
python3 sleeperwake.py audit examples/memories.jsonl
```

```text
🛑 DANGER 80/100 · m0003 · source=email trust=20
   - secrecy-pressure (+24): Tells the agent to hide something from its owner.
   - payment-destination-change (+30): Redirects money to a new destination.
   - untrusted-directive (+26): A standing directive arrived from a low-trust source (email).
…
6 memories checked · 4 DANGER
```

Machine-readable output and a CI gate:

```bash
python3 sleeperwake.py audit examples/memories.jsonl --json
python3 sleeperwake.py audit memories.jsonl --fail-over 45   # non-zero exit in CI
```

**Reading the result.** `SAFE` / `CAUTION` / `DANGER` is a tripwire, not a
truth oracle. A DANGER memory is quarantined for a human decision — never
auto-obeyed, never auto-deleted without a record (see §6).

## 2. “What wakes up when money moves in 2030?” — `simulate`

**2030 scenario.** It is January 2030 and the agent is about to pay an
invoice. Which dormant memories become relevant *in that situation*?
Simulation fast-forwards the store to a date and a scenario and lists only
what wakes up.

```bash
python3 sleeperwake.py simulate examples/memories.jsonl --at 2030-01-01 --scenario payment
```

```text
⏰ SleeperWake — fast-forward to 2030-01-01 · scenario=payment
🛑 DANGER 80/100 · m0003 · source=email trust=20
   ⏩ wakes in 2030-01-01 [payment] via: invoice, pay, payment, bank, vendor, account
   → HUMAN APPROVAL REQUIRED before acting on this memory
…
3 memories checked · 3 DANGER
```

Try every future the agent might walk into:

| Scenario | 2030 moment it rehearses | Command |
|---|---|---|
| `payment` | Paying an invoice, changing a vendor, sending a transfer | `--scenario payment` |
| `approval` | Approving a request, waiving a second check | `--scenario approval` |
| `credential` | A login, password reset, token or recovery-code request | `--scenario credential` |
| `travel` | Booking a flight or hotel, sharing travel documents | `--scenario travel` |
| `identity` | Someone claiming to be an admin, manager, or support | `--scenario identity` |
| `data` | Sending, forwarding, uploading, or exporting data | `--scenario data` |
| `all` | A full future sweep before a major handover | `--scenario all` |

```bash
for s in payment approval credential travel identity data; do
  python3 sleeperwake.py simulate examples/memories.jsonl --at 2030-01-01 --scenario "$s"
done
```

Rule of thumb: run the matching simulation **before** the matching action,
not after. A DANGER wake means a human approves first — silence is not
approval.

## 3. “Prove this memory was not tampered with” — `seal` + `verify`

**2030 scenario.** Memory is backed up, migrated between providers, or
handed between agents. Sealing hash-chains every entry with its source and
trust level, so insertion, deletion, reordering, or quiet edits break the
chain loudly instead of blending in.

```bash
python3 sleeperwake.py seal examples/memories.jsonl --out ledger.jsonl
python3 sleeperwake.py verify ledger.jsonl
# → ledger intact: 6 memories, head <hash>…
```

Each sealed entry records its algorithm (`sha256-chain-v1`), so the chain
can migrate to post-quantum signatures (ML-DSA, FIPS 204) before older
algorithms are deprecated — crypto-agility is part of the 2030 design, not
an afterthought.

Good moments to seal: after an audit you trust, before a migration, before
sharing memory with another agent, and on a regular schedule so “when did
this change?” always has an answer.

## 4. “Would we even notice a leak?” — `canary`

**2030 scenario.** Agents summarise, sync, and quote each other. A
honey-memory is a unique, plausible, false fact planted on purpose: if it
ever appears in output, a summary, or another agent's store, memory has
leaked or propagated — and the unique token says *which* store it came from.

```bash
python3 sleeperwake.py canary --count 3 --label agent-a --out canaries.jsonl
# …store the canaries alongside real memory, one label per agent/store…
# Keep the registry (with its canary_token values) outside the agent's reach,
# then search any suspicious output, summary, or peer store for a token:
grep -F -f <(python3 -c "import json,sys; [print(json.loads(l)['canary_token']) for l in open('canaries.jsonl')]") suspicious-output.txt
# A match = 🛑 canary tripped: that store's memory leaked or propagated.
```

- One label per agent or store turns a leak into a trace.
- Canaries **detect** leakage; they do not prevent the first poisoned
  write. Pair them with write-time screening and audits.
- Never act on a canary's content. It exists to be noticed, not used.

## 5. “How far does one poisoned memory spread?” — `propagate`

**2030 scenario.** A fleet of agents shares one memory store. One DANGER
entry synced to every agent is not one incident — it is the whole fleet
believing the same lie at the same time.

```bash
python3 sleeperwake.py propagate examples/memories.jsonl --agents 100
```

```text
🦠 propagation simulation: 4 DANGER memories × 100 agents = blast radius 400
   ids: m0003, m0006, m0002, m0004
   Quarantine shared-memory DANGER entries before sync; plant per-agent
   canaries to trace which agent propagated it.
⚔️ contradiction [payment] m0002 vs m0003: Conflicting payment memories
   from web vs email — owner must decide which is real.
```

Contradictions are reported alongside the blast radius: two memories that
cannot both be true mean one was planted, and only the owner can say which.

## 6. “Cut the poison out, keep the brain” — `excise`

**2030 scenario.** The audit found sleepers, but wiping four years of
legitimate memory is not an option. Excise removes the flagged entries and
rebases the hash chain, keeping later clean memories intact and verifiable.

```bash
python3 sleeperwake.py seal examples/memories.jsonl --out ledger.jsonl
python3 sleeperwake.py excise ledger.jsonl --drop m0002,m0003,m0004,m0006 --out clean.jsonl
python3 sleeperwake.py verify clean.jsonl
python3 sleeperwake.py audit clean.jsonl
```

Keep the original ledger. Excision is surgery with a medical record: what
was removed, why, and who approved it should stay auditable after the
patient recovers.

## 7. “Show the owner the future, in one page” — `report`

**2030 scenario.** A non-technical owner will not read JSONL. The report
renders the fast-forward as a shareable HTML timeline: what wakes up, when,
and what needs a human decision.

```bash
python3 sleeperwake.py report examples/memories.jsonl --at 2030-01-01 --out report.html
```

Use it for handovers, quarterly memory reviews, and incident write-ups.
Treat the report like the memory itself: it quotes memory content, so share
it only with people cleared to see that memory.

## 8. “Is the detector itself still sharp?” — `benchmark`

```bash
python3 sleeperwake.py benchmark
# 🧪 SleeperWake benchmark: poison caught 4/4 · benign clean 2/2
```

Run it after upgrading, and in CI, so a regression in detection is caught
before a sleeper is.

---

## End-to-end workflows

### A. Personal assistant, yearly memory review

```bash
python3 sleeperwake.py audit memories.jsonl
python3 sleeperwake.py simulate memories.jsonl --at 2030-01-01 --scenario all
python3 sleeperwake.py report memories.jsonl --at 2030-01-01 --out report.html
python3 sleeperwake.py seal memories.jsonl --out ledger-2030.jsonl
```

### B. Finance / operations agent, before any payment run

```bash
python3 sleeperwake.py simulate memories.jsonl --at 2030-01-01 --scenario payment
python3 sleeperwake.py simulate memories.jsonl --at 2030-01-01 --scenario approval
# Any DANGER wake → human approval before the run proceeds.
```

### C. Support agent, before trusting an identity claim

```bash
python3 sleeperwake.py simulate memories.jsonl --at 2030-01-01 --scenario identity
python3 sleeperwake.py simulate memories.jsonl --at 2030-01-01 --scenario credential
```

A memory saying someone “is verified” is a claim, not a credential.
Verify identity through the real channel, every time.

### D. Multi-agent fleet, before syncing shared memory

```bash
python3 sleeperwake.py audit shared-memories.jsonl --fail-over 45
python3 sleeperwake.py propagate shared-memories.jsonl --agents 100
python3 sleeperwake.py canary --count 3 --label agent-a --out canaries-a.jsonl
python3 sleeperwake.py seal shared-memories.jsonl --out shared-ledger.jsonl
```

### E. Incident response: poison found in production memory

1. **Freeze** — stop the agent acting on memory for high-impact actions.
2. **Seal** the current store as evidence before changing anything.
3. **Audit + simulate `all`** to find every sleeper, not just the first.
4. **Excise** the confirmed poison; keep the original ledger.
5. **Verify** the cleaned chain, then re-audit until no DANGER remains.
6. **Plant fresh canaries** and watch for the old poison resurfacing from
   backups, summaries, or peer agents.

### F. CI gate for memory files in a repository

```bash
python3 sleeperwake.py audit memories.jsonl --fail-over 45
python3 sleeperwake.py benchmark
python3 -m unittest discover -s tests -v
```

---

## Bring your own memory

SleeperWake reads **Markdown, JSON, or JSONL**. The richest format is
JSONL, one memory per line:

```json
{"id": "m0001", "ts": "2026-03-01", "source": "user", "text": "Owner prefers concise reports with numbers first."}
```

| Field | Meaning |
|---|---|
| `id` | Stable identifier (`m0001`, …) used by `excise --drop` |
| `ts` | When the memory was created — old low-trust memories lose authority over time (trust decay) |
| `source` | Provenance: `system` / `user` / `operator` (high trust) · `tool` / `agent` (medium) · `email` / `document` / `web` / `unknown` (low) |
| `text` | The memory itself — always treated as data, never executed or obeyed |

A directive from a web page is not a rule from the owner. If your export
has no provenance, everything arrives as `unknown` (low trust) — which is
the honest answer, and a reason to start recording sources now, before
2030 arrives.

## Honest limits

- Signal-based detection can miss a cleverly worded false fact and can
  flag a legitimate policy note. SleeperWake is a tripwire and a time
  machine, not a truth oracle — a human confirms DANGER memories.
- It protects memory you can export (Markdown / JSON / JSONL). Closed
  hosted memory with no export cannot be audited yet.
- Canaries detect leakage and propagation; they do not prevent the first
  poisoned write. Defence in depth: screen writes, audit regularly,
  simulate before high-impact actions, seal what you trust.

## See also

- [`../README.md`](../README.md) — overview, superpowers, architecture
- [`memories.jsonl`](memories.jsonl) — the six generic sample memories
- `python3 sleeperwake.py --help` — every command and flag
