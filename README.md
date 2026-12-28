# betterleaks-action

Scan Git history or directory contents for leaked credentials with Betterleaks v1.9.0. The GitHub Action runs on Node 24 and can write SARIF, a job summary, and a pull request comment.

![Betterleaks Node 24 Action Demo](assets/demo.gif)

## Migrate a GitHub Actions workflow

Replace the `uses` step for `gitleaks/gitleaks-action@v2` or `DariuszPorowski/github-action-gitleaks` with the following workflow. Substitute your action repository and release ref for `YOUR-ORG/betterleaks-action@v0.1.0`. Keep `fetch-depth: 0` so a Git scan can see the full history.

```yaml
name: Secret scan
on: [push, pull_request]

permissions:
  contents: read
  pull-requests: write

jobs:
  secret-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
        with:
          fetch-depth: 0
      - uses: YOUR-ORG/betterleaks-action@v0.1.0
        id: betterleaks
        with:
          sarif-output: betterleaks.sarif
          comment-pr: true
        env:
          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
```

- **From `gitleaks/gitleaks-action@v2`**. Move `GITLEAKS_CONFIG` to `with.config-path` if you use a custom path. Replace `GITLEAKS_ENABLE_COMMENTS` with `with.comment-pr` and pass `GITHUB_TOKEN` as shown. Remove `GITLEAKS_LICENSE` for the default rules. If the old workflow uploaded a report, use `sarif-output` and pass `${{ steps.betterleaks.outputs.sarif-path }}` to your upload step. Use `if: always()` if you need the report after a blocking scan.
- **From `DariuszPorowski/github-action-gitleaks`**. Move the scan directory and custom config to `with.path` and `with.config-path`. Set `scan-mode: dir` for a file-only scan. Use `fail-on-findings: false` if the old step was report-only. Replace references to the previous report output with `${{ steps.betterleaks.outputs.sarif-path }}` and use `${{ steps.betterleaks.outputs.findings-count }}` for the count.
- **Existing repository configuration**. Betterleaks looks for `.betterleaks.toml` followed by `.gitleaks.toml` in the scan directory and uses `.gitleaksignore` from that directory. An explicit `config-path` controls which TOML file is selected.

PR comments work in private repositories without GitHub Advanced Security. They use the GitHub comment API and require `GITHUB_TOKEN` with `pull-requests: write`. GitHub generally grants read-only tokens to workflows triggered by fork pull requests. The job summary works without a token. The optional SARIF file can be kept as a workflow artifact.

### Action inputs and outputs

| Input | Default | Behavior |
| --- | --- | --- |
| `path` | `.` | Scan directory, relative to `GITHUB_WORKSPACE`. |
| `scan-mode` | `git` | Use `git` for history or `dir` for files. |
| `config-path` | | TOML config path, relative to the scan directory. |
| `redact` | `true` | The current scanner runner always redacts reports. Setting this to `false` emits a warning. |
| `fail-on-findings` | `true` | Block the step when the scanner reports a finding. |
| `sarif-output` | | SARIF output path, relative to `GITHUB_WORKSPACE`. Missing parent directories are created automatically. |
| `comment-pr` | `false` | Post the summary on the pull request when a token and PR number are available. |
| `rules-pack` | `none` | Select `none` or `modern-2026`. |
| `license-key` | | Offline Pro or Team key. `BETTERLEAKS_LICENSE_KEY` is the fallback. |
| `binary-path` | | Executable path, relative to `GITHUB_WORKSPACE`. Otherwise the action uses the pinned Betterleaks release. |

The outputs are `findings-count` and `sarif-path`. `sarif-path` is absolute when a file was requested and empty otherwise.

### Modern rules pack

Set `rules-pack: modern-2026` or pass `--rules-pack modern-2026` to add rules for OpenAI project keys, Anthropic API and admin keys, Supabase server-side keys and service-role JWTs, Vercel token assignments, Stripe live keys, and MCP bearer headers. The pack extends Betterleaks defaults on its own. If the scan selects a custom config, the pack extends that config through Betterleaks' TOML extension mechanism.

If `BETTERLEAKS_LICENSE_PUBLIC_KEY` contains an Ed25519 public key in PEM format, selecting the pack requires a valid offline Pro or Team key. Set the Action input `license-key` from a GitHub secret or set `BETTERLEAKS_LICENSE_KEY` in the environment. The Action input takes precedence. Selecting the pack with no public key configured requires no license.

## Local CLI

With Node 24+, use the installed `betterleaks-action` executable or run `node dist/cli.js` from a built checkout.

```bash
betterleaks-action scan . --mode git --format text
betterleaks-action scan ./snapshot --mode dir --config .gitleaks.toml --binary /usr/local/bin/betterleaks --format json --sarif-out betterleaks.sarif
betterleaks-action scan . --rules-pack modern-2026 --format sarif --no-fail-on-findings
```

The default scan directory is `.` and the default format is `text`. `--config` is relative to the scan directory. `--binary` and `--sarif-out` are relative to the current working directory. The CLI creates missing parent directories for `--sarif-out`. Explicit CLI commands also work in GitHub Actions `run:` steps.

Both entrypoints return `0` for a clean or report-only scan, `1` for blocking findings, and `2` for errors such as invalid configuration, a checksum mismatch, or failed offline license verification.

## Build and run with `act`

For a release, include the standalone bundle at `dist/cli.js` on the ref used by GitHub Actions. Keep `action.yml`, `package.json`, and `rules/modern-2026.toml` on that ref alongside the bundle.

```bash
npm ci
npx esbuild src/cli.ts --bundle --platform=node --target=node24 --format=esm \
  --banner:js="import { createRequire } from 'node:module'; const require = createRequire(import.meta.url);" \
  --outfile=dist/cli.js
```

Use a recent `act` version and runner image with Node 24 support. From the workflow repository, run the `secret-scan` job from the example. For a local checkout of the action itself, build the bundle first and use `uses: ./` in the workflow. Set `comment-pr: false` in your local workflow to exercise the scan without posting to GitHub. To exercise comments, supply `GITHUB_TOKEN` through `act` secrets and use a `pull_request` event payload with a real PR number.

```bash
act pull_request -j secret-scan -P ubuntu-latest=ghcr.io/catthehacker/ubuntu:act-latest
```

## Local development

```bash
npm ci
npm run typecheck
npm test
npm run build
```
