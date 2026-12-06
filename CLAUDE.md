# CLAUDE.md

_Last verified: 2026-12-06._

Curiosity Workstation: the public, scrubbed Ansible collection `curiosity.workstation` (role `developer_workstation`) that maintains Linux workstations and research VMs. The public base of a private downstream, `Curiosity-Corp/catalog-internal`; general fixes land here first (ADR 0001).
Owner: Curiosity Corp (cmd-curiosity).

## Build, test, ship
- Agents never build locally: push a Draft and let CI build and gate it (read the Draft's T1 lane).
- Contributor gate (CONTRIBUTING.md): `make validate`, which runs `yaml syntax lint test tools reference-check packages-check register-check collection sbom third-party`.
- Tests run from explicit file lists in two places: the `test:` target in the Makefile and the `policy:` job in `.gitlab-ci.yml`. A new test file is run only once it is named in one of them: `grep -rn test_<name> Makefile .gitlab-ci.yml`.
- Python tooling installs only from the hash lock: `python -m pip install --require-hashes -r ci/requirements.txt`. Direct pins live in `ci/requirements.in`; Renovate regenerates the lock.
- Pipeline (`.gitlab-ci.yml`, stages prepare, validate, test, security, package), tiers set by `LS_TIER`:
  - Draft MR: fast lane only (validate, unit and policy tests, secret scans).
  - Ready MR, merge train, default branch, tags: every job. Marking the MR ready runs the full set.
- CI builds the collection, SBOM and provenance (`collection`, `sbom`, `provenance`). A tag adds `release_assets`.
- Deploy: none. This is a library; nothing reaches a cluster. Controllers install the artifact (`docs/collection-artifact.md`). Release steps: `docs/release-checklist.md`. 0.1.0 is prepared, not published.

## Layout and traps
- `playbooks/site.yml` runs `roles/developer_workstation`. Capabilities are selected by `workstation_capabilities` (ADR 0009).
- Only the `galaxy-collections` job reaches galaxy.ansible.com; other jobs use the `.ci-collections` artifact. A job with `needs:` must list `galaxy-collections` (catalog#182).
- `-trixie` jobs stay on Python 3.13 (catalog#184); `renovate.json` holds them there.
- Image tags must carry a `@sha256:` digest, or `test_ci_toolchain_is_locked` fails.
- Integrations that need private services default to off (ADR 0002).
- Never commit private hostnames, IPs, CA material, credentials or secret-store paths. Gitleaks runs in CI.
- Variables are collection-scoped (ADR 0008; `docs/variable-names.md`).
- User-visible change: update `CHANGELOG.md` and `docs/compatibility.md`. A changed default states its safety impact.
- The role changes packages, services, firewall and system files. Test in a disposable VM first (README).

## Binding ADRs (accepted)
0001 public base and private downstream · 0002 optional integrations default off · 0005 tools are one Rust crate (`tools/`) · 0006 release SBOM from a checked inventory · 0007 dependency register held to declarations · 0008 collection-scoped variable names · 0009 capabilities in one role · 0010 native defaults with a carried-over old name. 0003 and 0004 are proposed, not binding.

## Fleet standards
Fleet rules: `~/.claude/CLAUDE.md`. Ownership: group_02/hyperharness `src/hyperharness/prompts/ownership.md`.
