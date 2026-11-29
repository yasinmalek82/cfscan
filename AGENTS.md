# CFScan engineering

Keep the English application interface and the Python 3.9+ standard-library
runtime. Use Persian for reports to the project owner.

- Inspect local changes, the relevant refs and PRs, tests, and existing
  implementation before designing a change. Use a separate worktree when the
  active checkout contains unrelated work. Preserve existing profiles, results,
  sessions, and unmerged changes.
- For each authorized spec, record the scope, observable acceptance criteria,
  affected measurement invariants, and verification plan. Reuse existing
  modules, keep the diff focused, and ask about unresolved requirements before
  implementing behavior.
- Start with direct tools for deterministic work. Use the native roles in
  `.codex/agents/` only for distinct tasks that warrant delegation. Give each
  agent the minimum context and a single deliverable. Delegate from the lead
  only. Require independent review for critical changes.
- Run `python3 -m unittest discover -s tests -t .` and the applicable failure
  and regression scenarios. Preserve test strength. Use fixtures and loopback
  by default. Obtain separate authorization for bounded live CFScan tests.
- Record the tested commit, commands, environment, results, and remaining risks.
  Compare performance with the matching baseline when relevant. Review the
  staged diff for sensitive data, then commit and push authorized changes to a
  development branch targeting the applicable PR or base.

Follow the [engineering protocol](docs/engineering/protocol.md) for role
selection, acceptance criteria, and evidence. Open its [initial baseline
report](docs/engineering/baseline-fa.md) when comparing repository state.
