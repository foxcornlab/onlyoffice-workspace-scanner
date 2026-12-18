# `onlyoffice-workspace-scanner`

Detection-only triage for `ONLYOFFICE Workspace` `CVE-2026-142118` (`CVSS 3.1 9.8`), `CVE-2026-142119` (`CVSS 3.1 9.8`) and `CVE-2026-142121` (`CVSS 3.1 8.8`).

## `the flaw`

`Airbus` (as `CNA`) published all three records on `7 Dec 2026`. Two are unauthenticated and critical:

- `CVE-2026-142118` (`CWE-321`) — `Workspace 12.8.0` and earlier sign authentication cookies with a key that ships in the public source: `Vskoproizvolny Salt par Chivreski`. Anyone who knows that key can forge a session for another user, including a portal administrator. The official `Docker` image keeps the shipped default unless the operator sets one; the `deb` and `rpm` packages generate a random key at install, but an upgrade keeps whatever is already in the config.
- `CVE-2026-142119` — ViewState integrity is not validated on an authentication page when the portal runs on `Mono`, so an unauthenticated attacker can execute commands as the `ONLYOFFICE` service account. `Mono` covers the `Linux` packages and the official `Docker` image. The `Windows` build (`IIS` / `.NET`) is not affected.

The third is local:

- `CVE-2026-142121` (`CWE-269`) — in `Docker` deployments the `onlyoffice` service account can run service-management commands with excessive passwordless `sudo` rights, reaching root inside the container. Local access is required.

All three are fixed in `Workspace 12.9.0`, released `18 Nov 2026` (`12.9.1` is current). No exploitation in the wild and no `CISA KEV` entry had been reported for any of the three as of `9 Dec 2026`. `CVE-2026-142119` entered `CISA KEV` on `15 Dec 2026`, due `18 Dec 2026`, forensic triage required, so treat that one as exploited; the other two are not in `KEV` as of `18 Dec 2026`. A public token-forging tool for `CVE-2026-142118` has been reported, so the default-key check below is not theoretical.

## `what this does`

- grades a `Workspace` version against the `12.9.0` fix, per `CVE`, with the deployment in mind
- reads the version and the signing key out of a local install (`--local`): `dpkg` / `rpm`, `web.appsettings.config`, the `Docker` image tag and the `.private/machinekey` file
- checks whether the signing key is the shipped default (`--machinekey-file`, `--machinekey-value`)
- grades a `Docker` image tag (`--docker-image onlyoffice/communityserver:12.8.0`)
- grades a whole fleet from a `JSON` inventory (`--inventory-json`) or a `CSV` version file (`--version-file`)
- does one plain `GET` of a portal's front page and grades the version if the portal itself exposes one (`--url`)
- reads `sudoers` lines mentioning `onlyoffice` without changing anything (`--sudoers-file`)

It sends no payloads, no `POST` bodies and no exploit traffic. It never forges a token, never submits `ViewState` and never runs a `sudo` command. The remote check can only grade a version the portal itself exposes; most portals do not, so a remote verdict is usually `UNKNOWN` and the version has to be confirmed on the box.

## `fixed versions`

| `CVE` | `fixed in` | `applies to` |
| --- | --- | --- |
| `CVE-2026-142118` | `12.9.0` | all deployments, `12.8.0` and earlier |
| `CVE-2026-142119` | `12.9.0` | `Mono` only: `Linux` packages and the `Docker` image |
| `CVE-2026-142121` | `12.9.0` | `Docker` deployments only |

`12.9.1` (`12.9.1.1989` on `Docker Hub`) is the current build. Upgrading to `12.9.0` or later also means every user signs in again, because tokens signed under the old key stop working, and the `12.9.0` background services need `Node.js 24.22.1` or later.

## `traps this catches`

- `the default-key trap` — `12.8.0` with the shipped default key (`Vskoproizvolny Salt par Chivreski`) is confirmed exploitable for `CVE-2026-142118`, not just old. A `12.8.0` box with a random key grades `NOT_EXPOSED` for that one `CVE` only, and only while the key stays secret.
- `the Docker-keeps-the-default trap` — the official image writes the shipped default on first start unless `ONLYOFFICE_CORE_MACHINEKEY` or `APP_CORE_MACHINEKEY` is set. A `Docker` portal at `12.8.0` is vulnerable to all three `CVE`s at once.
- `the package-upgrade-keeps-the-key trap` — the `deb` / `rpm` installers generate a random `12`-character key on fresh installs (`12.7.1` and later), but an upgrade keeps the value already in the config. Check the key, do not assume the install type.
- `the 12.9.0-keeps-the-key-line trap` — `12.9.0` keeps the same `core.machinekey` line in the config, so the default key can still be sitting there after the upgrade. The version decides the verdict (`PATCHED`), but the tool still tells you to rotate it.
- `the Mono trap` — `CVE-2026-142119` only bites on `Mono`. A `Windows` portal at `12.8.0` grades `NOT_AFFECTED` for it while still being vulnerable to `CVE-2026-142118`. Pass `--deployment windows` or the tool assumes `Mono` and grades it vulnerable.
- `the Docker-only trap` — `CVE-2026-142121` only applies to `Docker`. A package install at `12.8.0` grades `NOT_AFFECTED` for it while still being vulnerable to the other two.
- `the 12.9.0-affected trap` — the `CVE-2026-142121` record first listed `12.9.0` as affected while recommending an upgrade to it, and was corrected on `7 Dec 2026` to list `12.9.0` as the fix. The tool grades it `PATCHED` per the corrected record and tells you to re-check the `sudoers` rules inside the container before closing it.
- `the bare-version trap` — a bare `12.8` grades `VULNERABLE` (the whole `12.8` line is fixed only by `12.9.0`), while a bare `12.9` grades `PATCHED`. A lone `12` cannot be graded at all.
- `the silent-portal trap` — `--url` usually comes back `UNKNOWN`, because the portal does not expose its version to an unauthenticated `GET`. That is not a clean bill of health; grade it on the box with `--local`.
- `the post-patch-cleanup trap` — the upgrade kills forged cookies, it does not remove accounts an attacker already created. Review the account and administrator lists after patching.

## `usage`

```bash
# grade one version (assumes Mono; pass --deployment windows for the Windows build)
python3 onlyoffice_workspace_scanner.py --version 12.8.0 --deployment docker

# grade with the signing key checked
python3 onlyoffice_workspace_scanner.py --version 12.8.0 --deployment package \
  --machinekey-file /var/www/onlyoffice/Data/.private/machinekey

# grade a Docker image tag
python3 onlyoffice_workspace_scanner.py --docker-image onlyoffice/communityserver:12.8.0

# grade the install on this box (dpkg/rpm, web.appsettings.config, Docker, machinekey file)
python3 onlyoffice_workspace_scanner.py --local

# grade a fleet from JSON
python3 onlyoffice_workspace_scanner.py --inventory-json fleet.example.json

# one plain GET of a portal, graded only if it exposes a version
python3 onlyoffice_workspace_scanner.py --url https://portal.example.com/

# print the fixed-version table
python3 onlyoffice_workspace_scanner.py --list
```

Exit codes: `0` patched / not affected / not exposed, `1` vulnerable, `2` unknown, `3` usage error.

## `sources`

- `CVE-2026-142118`, `CVE-2026-142119`, `CVE-2026-142121` records, published `7 Dec 2026` (`Airbus` CNA) — the `9.8` / `9.8` / `8.8` scores, the affected ranges and the `12.9.0` fix. No `CVSS 4.0` score is published for any of the three.
- `CISA KEV` — `CVE-2026-142119` added `15 Dec 2026`, due `18 Dec 2026`, forensic triage required; `CVE-2026-142118` / `CVE-2026-142121` not in `KEV` as of `18 Dec 2026`
- `ONLYOFFICE` `Workspace v12.9.0` release notes, `18 Nov 2026` — per-installation signing secrets, `ViewState MAC` validation on `Mono`, narrowed `Docker` service-account rights, `Node.js 24.22.1` requirement. `12.9.1` image released `26 Nov 2026`.
- `Ostorlab` write-up, `7 Dec 2026` — the default-key mechanics, the `Docker` vs package key behaviour, the config and machinekey file paths, the `12.9.1.1989` tag.
- No `nuclei` template for `CVE-2026-142118` or `CVE-2026-142119` exists as of `9 Dec 2026` (both canonical paths return `404`), and no dedicated public version-grading scanner was found. The write-ups above give manual check commands only; this tool automates them.

## `caveats`

- The `CVE-2026-142121` record contradicts itself: it first listed `12.9.0` as affected while recommending an upgrade to it, then was corrected on `7 Dec 2026` (`10:27 UTC`) to list `12.9.0` as the fix. This tool follows the corrected record. If a later vendor clarification reopens it, the table needs updating.
- `CVE-2026-142118` grades `NOT_EXPOSED` when the key is custom, which assumes the custom key is secret and has never appeared in docs, backups or tickets. The tool cannot prove that; it can only read the value.
- A version newer than the `12.9` line grades `PATCHED` on the assumption the fix carries forward. If a later line reintroduces any of the three flaws, the table needs updating.
- `--url` grades only a version string the portal exposes. A portal that hides its version grades `UNKNOWN`, never `PATCHED`.
- `12.9.0` was released three weeks before the records went public, so a portal patched in November was already fixed before anyone knew the `CVE` IDs.

## `tests`

```bash
python3 -m unittest discover -s tests
```

`41` tests: every grading row, every trap above, the config and machinekey parsers, the inventory loaders, mock-server `--url` probes, and the CLI exit codes.

## `Thanks to`

- `Airbus` for the three `CVE` records and the clean `12.9.0` fix table.
- `ONLYOFFICE` for the `12.9.0` release notes describing all three fixes.
- `Ostorlab` for the default-key mechanics and the exact config and machinekey paths.
- The researchers who reported the flaws through the vendor.

## `disclaimer`

Detection only. This tool reads versions and keys and opens one plain `GET`; it never forges a token, never submits `ViewState` and never sends exploit traffic. Use it on systems you own or are authorised to assess. Educational and defensive use only.

> Research by `Vineeth Kumar` (`foxcornlab`). Found a bug or want a feature, open an `issue`.
