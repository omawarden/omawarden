# Agent Instructions — Omawarden Engine

This repository owns the **Omawarden Engine** and **Omawarden CLI** only. The
Overlay lives in the plugin repository; the app lives in its own repository.

## Canonical docs (thin pointers)

Architecture decisions, the domain glossary, contribution guidance, triage
labels and agent conventions are canonical in [`omawarden/home`](https://github.com/omawarden/home):

- [`GLOSSARY.md`](https://github.com/omawarden/home/blob/main/GLOSSARY.md)
- [ADR index](https://github.com/omawarden/home/tree/main/docs/adr)
- [Agent instructions](https://github.com/omawarden/home/tree/main/docs/agents)
- [CONTRIBUTING.md](https://github.com/omawarden/home/blob/main/CONTRIBUTING.md)

ADR 0040 in home records the repository boundary and the stable plugin-identity
contract. Do not copy these documents here; edit them in home.

## Repository-local conventions

- Branch off `develop`; formal releases are prepared by `mise run bump` and
  `auto-release-pr.yml`, then merged into `main`.
- `ci.yml` runs backend checks only. Packaging scripts are in `scripts/` and
  changelog configuration is in `cliff.toml`.
- `scripts/verify-bitwarden-interop.sh` is the interoperability gate for the
  Vault export/import formats. It round-trips every format through the official
  `bw` CLI against a throwaway Vaultwarden across both PBKDF2-SHA256 and
  Argon2id accounts (use `--argon2`, `--pbkdf2`, or `--kdf <all|pbkdf2|argon2>`);
  run it whenever `vault_export` or `vault_import` changes (requires docker,
  node >= 24.7 and a Bitwarden CLI).
- Keep third-party Actions pinned to full commit SHAs; the pinning and runner
  contract tests live in `tests/`.
