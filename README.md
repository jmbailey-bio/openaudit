# OpenAudit Free

Review a Python change locally and see which findings appeared since your last baseline.
The scanner parses source without running the target. It returns a text summary, JSON
evidence and SARIF 2.1.0 with SHA-256 sidecars. Findings require human review.

## Quick start (PyPI)

Install from [PyPI (`openaudit-cli`)](https://pypi.org/project/openaudit-cli/) with Python 3.11 or newer:

    pip install openaudit-cli
    openaudit-cli src --json before.json --sarif before.sarif
    openaudit-cli --verify before.sarif
    openaudit-cli src --baseline before.json --fail-on high


## Run a local scan

Use Python 3.11 or newer. In a clean environment, install a reviewed local wheel with
its dependencies from your trusted wheelhouse.

```sh
python3 -m venv .venv
.venv/bin/python -I -m pip install --disable-pip-version-check --no-index \
  --find-links "$WHEELHOUSE" ./dist/openaudit_cli-1.0.0-py3-none-any.whl
.venv/bin/openaudit-cli src --json before.json --sarif before.sarif
.venv/bin/openaudit-cli --verify before.sarif
.venv/bin/openaudit-cli src --baseline before.json --fail-on high
```

Exit 0 means the configured gate passed. Exit 1 means new findings met the threshold.
Exit 2 means the scan or an input failed. Review the first report before adopting it
as a baseline. Keep the report and its digest together. A digest detects changes
relative to a trusted copy. It does not authenticate the report's origin.

## Run on a disposable GitHub Actions runner

Use a trusted copy of this action, pinned to a reviewed commit. Keep the repository
under review separate. Require only read access to source. Do not run an action
definition supplied by an untrusted pull request.

Prepare Bash, Python 3.11+, venv and pip on Linux. Supply trusted local wheels for
setuptools 77+, cryptography 43+ and all their dependencies in
`$RUNNER_TEMP/wheelhouse`. The composite action installs itself from the checked-out
action directory into a fresh virtual environment. It makes no registry, comment or
report-upload requests. Use one invocation per clean runner.

| Input | Behaviour |
| --- | --- |
| `target` | Workspace-relative source directory or Python file. Defaults to the workspace. |
| `sarif-output` | Report basename ending in .sarif. Retrieve the generated path from the `sarif` output. |
| `baseline` | Optional earlier report under the workspace. Use a trusted copy. |
| `fail-on` | Lowest blocking severity. Defaults to low. |
| `fail-on-findings` | Defaults to true. False keeps findings informational. Invalid scans still stop the job. |

## Check a release candidate

Run `python -m pytest -q`, `python -m build`, `python -IB tools/check_free.py` and
`twine check --strict dist/*` on a clean tree. The manual release workflow requires
a reviewed SHA, a protected tag and a separately approved publishing environment.

## Scope

Free includes local Python review and baseline checks under Apache-2.0. The optional
Indie Pro edition costs $49 once. Org CI costs $199 per organization per year.
Paid checks require a separate distribution. No registration is required for Free.
No scan can guarantee security or certify compliance.

## OpenAudit Pro

For teams and CI pipelines that need extended AI/ML supply-chain and compliance checks verified offline via Ed25519 license keys:

- **Indie Pro:** $49 one-time
- **Org CI:** $199/year flat (unlimited developers, repositories, and CI runs)

[Get OpenAudit Pro via Polar](https://buy.polar.sh/polar_cl_XDdit9sJyJTi5oywcVz5Qg1xLsYecSOepoffZ1oKmW0) — instant self-serve checkout with automated license delivery by email.
