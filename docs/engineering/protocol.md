# CFScan engineering protocol

## Specify and execute

1. Inspect the worktree, branch and upstream refs, applicable open PRs, prior
   decisions, current entry points, and existing tests. Identify which published
   baseline applies. Inspect the supported CFST release when the scanner
   contract is in scope. Keep unrelated work in its existing checkout.
2. Record the authorized scope, measurable acceptance criteria, compatibility
   or data risks, implementation owners, and verification commands. For
   affected measurements, define the candidate set, measurement method, units,
   failure semantics, and resource budgets before changing behavior.
3. Implement focused changes in the existing modules. Use the normal CLI and
   persisted-data entry points to check compatibility. Add regression coverage
   where existing tests miss a specific risk.
4. Have an independent reviewer check critical changes to measurement,
   ranking, transport or TLS, subprocesses, or persisted data. Require a
   completed independent review for acceptance. Fix actionable findings and
   rerun affected checks. Record any incomplete review as an open gate.
5. Run the test suite, relevant failure scenarios, and any applicable
   baseline comparison. Record the exact commit and compared environment,
   commands, outcomes, and remaining risks.
6. Inspect and sanitize the staged diff and evidence before committing. Keep
   credentials, proxy URLs with access data, profiles, original logs, and
   identifying network results out of the published diff. Push authorized
   commits to a development branch and verify the remote SHA. Use an existing
   applicable PR or a new one when requested or needed for review.

A short spec or PR description can carry the record. Include scope and base
SHA, an acceptance checklist, risks and routing, test and benchmark evidence,
review status, and unresolved items. Record the new commit and remote branch
or PR after publication. Reports to the owner are in Persian.

## Route work in Codex

The trusted project configuration defaults to GPT-6.2 Sol at `high` and caps
concurrent spawned agents at two. Start with direct tools for Git inspection,
test execution, and other deterministic work. The parent acts as technical
lead and owns dispatch, integration, final acceptance, and publication. The
`technical-lead` subagent can assess scope, architecture, and readiness for the
parent. Delegate when the role adds independent expertise or reduces meaningful
work. Assign each agent one outcome, relevant paths, and only the evidence
needed for that task. Reuse a live agent only for a related follow-up, and run
tasks in parallel only when their inputs and edit ownership are independent.
Subagents do not delegate.

| Native role | Model | Effort | Use |
| --- | --- | --- | --- |
| `technical-lead` | `gpt-6.2-sol` | `high` | Scope, architecture, and advice on routing, integration and acceptance |
| `network-measurement-specialist` | `gpt-6.2-sol` | `high` | Networks, TLS, route identity, measurement and benchmark methodology |
| `algorithm-specialist` | `gpt-6.2-sol` | `high` | Ranking, sampling, statistics and optimization |
| `python-engineer` | `gpt-6.2-sol` | `medium` | Focused implementation and debugging |
| `independent-reviewer` | `gpt-6.2-sol` | `high` | Critical correctness, security and regression review |
| `cli-ux-specialist` | `gpt-6.2-sol` | `medium` | English CLI, terminal behavior and interruptions |
| `routine-worker` | `gpt-6.2-sol` | `low` | Bounded, low-risk work |
| `research-documentation` | `gpt-6-luna` | `low` | Routine research, inspection and documentation |
| `exceptional-escalation` | `gpt-6.2-astra` | `max` | Unresolved critical issues with documented prior attempts |

Use a local Codex session opened in the checkout that contains these files.
When the checkout is trusted, request a role by its exact name and state its
bounded assignment. Check available IDs and efforts using `codex debug models`
or the client's model catalog when the environment changes. If a configured
route is unavailable, record the actual model and effort of any authorized
substitution. If independent review is unavailable, keep that gate open.
Escalate only when the impact and the attempts already made justify it.
Astra at `max` is reserved for a single specialist pass without nested
delegation.

[Codex subagents](https://learn.chatgpt.com/docs/agent-configuration/subagents) ·
[Codex configuration](https://learn.chatgpt.com/docs/config-file/config-basic)

## Apply the affected quality gates

| Area | Acceptance evidence |
| --- | --- |
| Latency, jitter, loss and throughput | Define the protocol, timed interval, units, denominators, sample count and missing-data treatment. Use controlled fixtures for timeouts, loss, short reads, early completion and zero observed bytes. Distinguish TCP or HTTP probe failures from IP-layer packet loss. Check attribution to the intended address. |
| Ranking and multi-carrier comparison | Record the seed, candidate list or digest, settings, backend and round conditions. Reuse equivalent candidate sets and settings across carriers. Test stable tie-breaking, missing samples, duplicates and partially completed rounds. Document the treatment of missing or incomparable measurements. |
| IPv4, IPv6, TLS and HTTP | Verify address family, dialed address, Host and SNI, trusted and rejected certificates, expected and unexpected HTTP status, and known and unavailable colo. Keep certificate and hostname verification enabled. |
| Proxies and VPNs | Check actual backend behavior for direct, proxied and tunneled paths. Record the effective route where observable. Label unverified routes and keep incomparable rounds explicit. |
| CFST and subprocesses | Check the supported upstream version, arguments, candidate-file syntax, CSV schema, units and failure output. Pass a validated argument list without a shell. Verify timeout and cancellation, child cleanup, and readable handling of missing, stale or partial results. |
| Resource use and performance | Bound candidate count, concurrency, request size, duration and total traffic. Compare wall time, bytes, CPU or peak memory as applicable against the same fixture, platform and conditions. Record sample count and variability. Set numerical budgets in the spec and explain any trade-off. |
| Profiles, results and sessions | Test existing data, validation, atomic writes, interrupted operations, retries, and session resume. Keep recoverable partial data and use temporary locations in tests. |
| Platform and CLI | Keep the English interface and Python 3.9+ standard-library runtime. Check normal entry points on macOS and relevant supported platforms. Cover CI/non-TTY behavior, color control and Ctrl+C where affected. |

Use `measured` when a metric has a valid observation with units and sample
context. Use `failed` when an attempted check returned an error or missed a
required criterion, `unavailable` when a required input, route, or capability
was absent, and `unverified` when the evidence is incomplete or the check
has yet to run. A failed check can still have valid component measurements.
A zero value needs evidence that the specified measurement ran.

## Verify offline first

Run the existing suite from the repository root.

```sh
python3 -m unittest discover -s tests -t .
```

Use deterministic fixtures, temporary data, simulated failures, and loopback.
The current terminal-color suite includes a test that assumes a color-capable
terminal. If a headless environment exports `TERM=dumb` or `NO_COLOR`,
record the environment and use this invocation for the full suite. Keep and
run the explicit no-color tests.

```sh
env -u NO_COLOR TERM=xterm-256color python3 -m unittest discover -s tests -t .
```

Keep the Python version, OS, architecture, tested ref, fixture, command, and
pass/fail/skip counts with the evidence. For CFST argument changes, prefer
fixtures and a loopback run with the pinned upstream binary. Its `-h` output
includes the version. In v2.3.5, `-v` also contacts the update service.

Any live CFScan measurement needs separate explicit authorization and a
bounded plan covering target, carrier or route, address count, concurrency,
bytes, timeout, and stop condition. Publish only sanitized aggregate results
with the conditions and limitations. Treat live measurements as observations
of the measured connection and time window.
