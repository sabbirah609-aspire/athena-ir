# Contributing

Thanks for helping make autonomous incident response safer.

## Ground rules

1. **The trusted tier is sacred.** `core/policy.py`, `core/state.py`,
   `ir/containment.py`, `ir/evidence.py`, `verify/` may only change with
   matching test/spec updates.
2. **Code/spec parity.** Changing `_TRANSITIONS` requires changing
   `formal/sentinel.tla`; changing containment counting requires changing
   `formal/dafny/Quarantine.dfy`.
3. All PRs must pass: `pytest`, `ruff check`, `mypy`, and the CI
   formal-verification + mutation-check jobs.

## Workflow

```bash
pip install -e ".[dev]"
pytest tests/ -q
ruff check src tests
```

## Commit style

Conventional commits: `feat:`, `fix:`, `docs:`, `test:`, `spec:` (for
TLA+/Dafny changes), `refactor:`.
