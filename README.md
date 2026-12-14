# CoreLink secret scan

[![Marketplace](https://img.shields.io/badge/Marketplace-CoreLink%20secret%20scan-blue?logo=github)](https://github.com/marketplace/actions/corelink-secret-scan)
[![Release](https://img.shields.io/github/v/release/Tech-Blend-Consulting/corelink-secret-scan)](https://github.com/Tech-Blend-Consulting/corelink-secret-scan/releases)
[![Stars](https://img.shields.io/github/stars/Tech-Blend-Consulting/corelink-secret-scan?style=social)](https://github.com/Tech-Blend-Consulting/corelink-secret-scan/stargazers)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

Stops leaked API keys, tokens and private keys from reaching your main branch.
On a pull request it checks only the lines the pull request adds, so it is fast
and never blames you for old code. It covers cloud, payment and Git provider
keys, and the AI provider keys that agents and side projects leak most often:
OpenAI, Anthropic, Groq, OpenRouter, xAI and Hugging Face.

Free, open source, no account, no network calls. Findings never print the full
value: each one shows the first four characters and the length.

## Use it in GitHub Actions

```yaml
# .github/workflows/secret-scan.yml
name: secret scan
on: [pull_request]
permissions:
  contents: read
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: Tech-Blend-Consulting/corelink-secret-scan@v1.0.0
```

Each finding is annotated on the line in the pull request, and the run summary
lists them all.

| Input | Default | What it does |
| --- | --- | --- |
| `scope` | `auto` | `auto` scans the lines a pull request adds, or the whole repository on other events. `diff` or `all` to force one. |
| `fail-on` | `high` | Lowest severity that fails the check: `critical`, `high`, `medium` or `none`. |
| `exclude` | | Newline-separated globs to skip. |
| `sarif-file` | | Also write SARIF, to upload with `github/codeql-action/upload-sarif`. |

Outputs: `findings` (all findings) and `failing` (findings at or above `fail-on`).

To scan the whole repository every week:

```yaml
on:
  schedule: [{cron: '0 6 * * 1'}]
  workflow_dispatch:
# ... same job, with:
      - uses: Tech-Blend-Consulting/corelink-secret-scan@v1.0.0
        with:
          scope: all
```

## Use it as a pre-commit hook

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/Tech-Blend-Consulting/corelink-secret-scan
    rev: v1.0.0
    hooks:
      - id: corelink-secret-scan
```

Or run it by hand from any git repository: `python3 scan.py --all`.

## Not a secret?

- Add `corelink-scan:allow` to the line, or
- list the path or glob in `.corelink-scan-ignore` at the repository root.

Values that are plainly placeholders (`EXAMPLE`, `your_key`, `${VAR}`) and
credentials in URLs that point at `localhost` are skipped.

## Found a real key?

Deleting the line is not enough: the key is still in git history and anyone
who cloned the repository has it. Revoke or rotate it with the provider first,
then remove it.

## More free checks

- [CoreLink MCP scan](https://github.com/marketplace/actions/corelink-mcp-scan): keys hardcoded in AI agent MCP configs.
- [CoreLink workflow scan](https://github.com/marketplace/actions/corelink-workflow-scan): risky GitHub Actions workflows, such as write-all tokens, `pull_request_target` checkouts, script injection and unpinned actions.
- [CoreLink crypto scan](https://github.com/marketplace/actions/corelink-crypto-scan): weak crypto, plus a post-quantum inventory of RSA and ECC and a CBOM.

## Every repository, continuously

This action sees one repository, one change at a time.
[CoreLink Identity](https://usecorelink.com/?utm_source=github&utm_medium=secret-scan-readme)
scans every repository in your organization on a schedule, checks which keys
are still live, and tracks each one until it is rotated, alongside the rest of
your service accounts and AI agent credentials.
[Start a free trial](https://usecorelink.com/create-account?trial=1&utm_source=github&utm_medium=secret-scan-readme).

## Useful?

If this caught something for you, star the repository so other teams can find it, and [open an issue](https://github.com/Tech-Blend-Consulting/corelink-secret-scan/issues) with anything it missed or flagged wrongly. Using it in a public repository? Add the badge to your README:

```markdown
[![Scanned by CoreLink secret scan](https://img.shields.io/badge/scanned%20by-CoreLink%20secret%20scan-blue)](https://github.com/marketplace/actions/corelink-secret-scan)
```

## License

MIT.
