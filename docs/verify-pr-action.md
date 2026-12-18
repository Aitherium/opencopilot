# OpenCopilot Empirical PR Verification Action

Drop empirical security scanning, sandboxed candidate verification, and signed PR attestation into any GitHub Actions workflow in 5 lines:

```yaml
on: [pull_request]
jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: Aitherium/opencopilot/.github/actions/verify-pr@main
```

## Inputs

| Input | Default | Description |
| :--- | :--- | :--- |
| `path` | `.` | Repository or subdirectory to verify. |
| `fail-on` | `high` | Minimum `opencopilot guard` severity to fail (`critical`, `high`, `medium`, `low`, `none`). |
| `candidates-json` | `""` | Optional JSON array (or path to a JSON file) of candidate futures to verify via `opencopilot bricks verify`. |
| `enable-fuzz` | `false` | Set to `"true"` to enable adversarial fuzzing (`--fuzz`) during empirical verification. |

## Outputs

| Output | Description |
| :--- | :--- |
| `verdict` | Overall verification verdict (`PASS`, `VERIFIED_PASS`, `FAIL`, `TESTED_FAILED`, `REJECTED_MICROSEC`). |
| `attestation` | Markdown PR attestation written to `$GITHUB_STEP_SUMMARY`. |
| `receipt-trailer` | Signed git trailer (`X-Aither-Verified-Receipt: ...`) emitted by `opencopilot bricks attest` when a signed receipt is present. |

## Empirical Verification Example

```yaml
- id: oc
  uses: Aitherium/opencopilot/.github/actions/verify-pr@main
  with:
    path: "."
    fail-on: "high"
    candidates-json: '[{"id":"pr_check","title":"Smoke test","python_probe":"assert 2 + 2 == 4"}]'
    enable-fuzz: "true"
```
