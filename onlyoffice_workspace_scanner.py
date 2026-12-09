#!/usr/bin/env python3
"""Detection-only triage for ONLYOFFICE Workspace CVE-2026-142118,
CVE-2026-142119 and CVE-2026-142121.

Airbus (as CNA) published all three CVE records on `7 Dec 2026`.
Two are unauthenticated and rated `CVSS 3.1 9.8` Critical:

- `CVE-2026-142118` (CWE-321): Workspace `12.8.0` and earlier sign
  authentication cookies with a key that ships in the public
  source (`Vskoproizvolny Salt par Chivreski`). Anyone who knows
  that key can forge an administrator session.
- `CVE-2026-142119`: ViewState integrity is not validated on an
  authentication page when the portal runs on Mono, so an
  unauthenticated attacker can execute commands as the ONLYOFFICE
  service account. Mono covers the Linux packages and the official
  Docker image; the Windows build is not affected.

The third is local and rated `CVSS 3.1 8.8` High:

- `CVE-2026-142121` (CWE-269): in Docker deployments the
  `onlyoffice` service account can run service-management commands
  with excessive passwordless sudo rights, reaching root inside
  the container.

All three are fixed in Workspace `12.9.0`, released `18 Nov 2026`
(`12.9.1` is current). No exploitation in the wild and no KEV
entry had been reported for any of the three as of `9 Dec 2026`,
but a public token-forging tool for `CVE-2026-142118` has been
reported, so the default-key check below is not theoretical.

This tool grades a Workspace version against the `12.9.0` fix,
reads the version and the signing key out of a local install, and
(optionally) does one plain GET of a portal's front page to look
for an exposed version string. It sends no payloads, no POST
bodies and no exploit traffic of any kind: it never forges a
token, never submits ViewState and never runs a sudo command.
The remote check can only grade a version the portal itself
exposes; most portals do not, so a remote verdict is usually
`UNKNOWN` and the version has to be confirmed on the box.

Exit codes: `0` patched / not affected / not exposed,
`1` vulnerable, `2` unknown, `3` usage error.
"""

import argparse
import json
import re
import shutil
import socket
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path

VERSION = "1.0.0"

CVE_AUTH = "CVE-2026-142118"
CVE_VIEWSTATE = "CVE-2026-142119"
CVE_DOCKER_SUDO = "CVE-2026-142121"

# The shipped default signing key, from the public source. It is
# printed here so the tool can recognise it in a config file; it
# is public knowledge and this tool never uses it to sign anything.
DEFAULT_MACHINEKEY = "Vskoproizvolny Salt par Chivreski"

FIXED = (12, 9, 0)
CURRENT = "12.9.1"

DEPLOYMENTS = {"docker", "package", "windows"}

VERSION_RE = re.compile(r"(\d+(?:\.\d+){1,3})")
# version.number / core.machinekey lines in web.appsettings.config:
#   <add key="version.number" value="12.8.0" />
CONFIG_KEY_RE = re.compile(
    r'<add\s+key="([^"]+)"\s+value="([^"]*)"\s*/>', re.IGNORECASE
)

CONFIG_PATHS = (
    "/var/www/onlyoffice/WebStudio/web.appsettings.config",
    "/etc/onlyoffice/communityserver/web.appsettings.config",
    r"C:\Program Files\Ascensio System SIA\CommunityServer\WebStudio\web.appsettings.config",
    r"C:\Program Files (x86)\Ascensio System SIA\CommunityServer\WebStudio\web.appsettings.config",
)
MACHINEKEY_PATHS = (
    "/var/www/onlyoffice/Data/.private/machinekey",
)
DOCKER_CONTAINER = "onlyoffice-community-server"
DOCKER_IMAGE = "onlyoffice/communityserver"


def parse_version(text):
    """Return the version tuple from a string, or None.

    Accepts `12.8.0`, `12.9.1.1989`, `v12.8.0` and
    `onlyoffice/communityserver:12.8.0`. A bare `12.8` returns
    `(12, 8)`: the whole `12.8` line is fixed only by `12.9.0`,
    so it still grades, while a bare `12.9` pads to `12.9.0`
    and grades `PATCHED`. A lone major (`12`) or no digits at
    all returns None: there is nothing to compare.
    """
    if not text:
        return None
    match = VERSION_RE.search(str(text))
    if not match:
        return None
    parts = tuple(int(p) for p in match.group(1).split("."))
    if len(parts) < 2:
        return None
    return parts


def _pad(a, b):
    n = max(len(a), len(b))
    return a + (0,) * (n - len(a)), b + (0,) * (n - len(b))


def version_tuple_str(parts):
    return ".".join(str(p) for p in parts)


def normalise_deployment(deployment):
    if not deployment:
        return None
    key = str(deployment).strip().lower().replace(" ", "-").replace("_", "-")
    if key in ("deb", "rpm", "pkg", "linux-package", "package-install"):
        return "package"
    if key in ("win", "win32", "win64", "iis", "dotnet", ".net"):
        return "windows"
    if key in DEPLOYMENTS:
        return key
    return None


def _grade_auth(parts, machinekey):
    """Grade CVE-2026-142118 (default signing key)."""
    a, b = _pad(parts, FIXED)
    if a >= b:
        if machinekey == DEFAULT_MACHINEKEY:
            return (
                "PATCHED",
                "%s is at or above the %s fix, so tokens signed "
                "under the shared key stop working; rotate the key "
                "anyway, because a shared secret is still a shared "
                "secret."
                % (version_tuple_str(parts), version_tuple_str(FIXED)),
            )
        return (
            "PATCHED",
            "%s is at or above the %s fix; every install gets its "
            "own signing secret."
            % (version_tuple_str(parts), version_tuple_str(FIXED)),
        )
    if machinekey == DEFAULT_MACHINEKEY:
        return (
            "VULNERABLE",
            "%s still signs auth cookies with the shipped default "
            "key (%r), which is public; anyone who knows it can "
            "forge an administrator session. Upgrade to %s or "
            "later, and rotate the key."
            % (
                version_tuple_str(parts),
                DEFAULT_MACHINEKEY,
                version_tuple_str(FIXED),
            ),
        )
    if machinekey:
        return (
            "NOT_EXPOSED",
            "%s is below the %s fix, but its signing key is not "
            "the shipped default, so forgery needs the attacker "
            "to know your key. That holds only while the key stays "
            "secret and out of docs and backups; upgrade to %s "
            "anyway, because the ViewState flaw below does not "
            "care about the key."
            % (
                version_tuple_str(parts),
                version_tuple_str(FIXED),
                version_tuple_str(FIXED),
            ),
        )
    return (
        "VULNERABLE",
        "%s is below the %s fix and no signing key was checked, "
        "so the shipped default is assumed. Check the key with "
        "--machinekey-file (or --local) and upgrade to %s or "
        "later."
        % (
            version_tuple_str(parts),
            version_tuple_str(FIXED),
            version_tuple_str(FIXED),
        ),
    )


def _grade_viewstate(parts, deployment):
    """Grade CVE-2026-142119 (ViewState RCE on Mono)."""
    a, b = _pad(parts, FIXED)
    if a >= b:
        return (
            "PATCHED",
            "%s is at or above the %s fix; ViewState MAC "
            "validation is on."
            % (version_tuple_str(parts), version_tuple_str(FIXED)),
        )
    if deployment == "windows":
        return (
            "NOT_AFFECTED",
            "%s runs on Windows (IIS/.NET), not Mono, so the "
            "ViewState flaw does not apply to this deployment."
            % version_tuple_str(parts),
        )
    if deployment in ("docker", "package"):
        return (
            "VULNERABLE",
            "%s on Mono (%s) does not validate ViewState on the "
            "authentication page; an unauthenticated attacker can "
            "execute commands as the ONLYOFFICE service account. "
            "Upgrade to %s or later."
            % (
                version_tuple_str(parts),
                deployment,
                version_tuple_str(FIXED),
            ),
        )
    return (
        "VULNERABLE",
        "%s is below the %s fix; the ViewState flaw applies to "
        "Mono deployments (Linux packages and the Docker image). "
        "Pass --deployment windows if this is the Windows build, "
        "and upgrade to %s or later either way."
        % (
            version_tuple_str(parts),
            version_tuple_str(FIXED),
            version_tuple_str(FIXED),
        ),
    )


def _grade_docker_sudo(parts, deployment):
    """Grade CVE-2026-142121 (Docker service-account sudo)."""
    a, b = _pad(parts, FIXED)
    if a >= b:
        return (
            "PATCHED",
            "%s is at or above the %s fix, which narrows the "
            "service account's sudo rights. See the caveats: the "
            "CVE record first listed %s as affected and was "
            "corrected on 7 Dec 2026, so re-check the sudoers "
            "rules inside the container before closing this one."
            % (
                version_tuple_str(parts),
                version_tuple_str(FIXED),
                version_tuple_str(FIXED),
            ),
        )
    if deployment == "docker":
        return (
            "VULNERABLE",
            "%s in Docker lets the onlyoffice service account run "
            "service-management commands with excessive "
            "passwordless sudo rights, reaching root inside the "
            "container. Upgrade to %s or later."
            % (version_tuple_str(parts), version_tuple_str(FIXED)),
        )
    if deployment in ("package", "windows"):
        return (
            "NOT_AFFECTED",
            "%s is a %s deployment, not Docker, so the container "
            "sudo flaw does not apply."
            % (version_tuple_str(parts), deployment),
        )
    return (
        "UNKNOWN",
        "%s is below the %s fix, but the sudo flaw only applies "
        "to Docker deployments and no deployment was given. Pass "
        "--deployment docker, package or windows."
        % (version_tuple_str(parts), version_tuple_str(FIXED)),
    )


def grade(version_text, deployment=None, machinekey=None):
    """Grade one Workspace version against all three CVEs.

    Returns `(overall, per_cve, detail)` where `per_cve` maps
    each CVE ID to `(verdict, detail)`. Overall verdicts:
    `PATCHED`, `VULNERABLE`, `UNKNOWN`, `NOT_EXPOSED`,
    `NOT_AFFECTED`.
    """
    deployment = normalise_deployment(deployment)
    parts = parse_version(version_text)
    if parts is None:
        detail = (
            "Version %r cannot be graded; Workspace versions look "
            "like 12.8.0 or 12.9.1.1989."
            % (version_text,)
        )
        return (
            "UNKNOWN",
            {
                CVE_AUTH: ("UNKNOWN", detail),
                CVE_VIEWSTATE: ("UNKNOWN", detail),
                CVE_DOCKER_SUDO: ("UNKNOWN", detail),
            },
            detail,
        )

    per_cve = {
        CVE_AUTH: _grade_auth(parts, machinekey),
        CVE_VIEWSTATE: _grade_viewstate(parts, deployment),
        CVE_DOCKER_SUDO: _grade_docker_sudo(parts, deployment),
    }
    verdicts = [v for v, _ in per_cve.values()]

    if "VULNERABLE" in verdicts:
        overall = "VULNERABLE"
    elif "UNKNOWN" in verdicts:
        overall = "UNKNOWN"
    elif all(v in ("NOT_EXPOSED", "NOT_AFFECTED") for v in verdicts):
        overall = "NOT_EXPOSED"
    elif all(v in ("PATCHED", "NOT_AFFECTED", "NOT_EXPOSED") for v in verdicts):
        overall = "PATCHED"
    else:
        overall = "UNKNOWN"

    vulnerable = [c for c, (v, _) in per_cve.items() if v == "VULNERABLE"]
    if vulnerable:
        detail = "%s is VULNERABLE to %s; upgrade to %s or later." % (
            version_tuple_str(parts),
            ", ".join(vulnerable),
            version_tuple_str(FIXED),
        )
    elif overall == "UNKNOWN":
        detail = "%s cannot be fully graded; %s." % (
            version_tuple_str(parts),
            "; ".join(
                d for c, (v, d) in per_cve.items() if v == "UNKNOWN"
            ),
        )
    else:
        detail = "%s is %s; see the per-CVE verdicts." % (
            version_tuple_str(parts),
            overall,
        )
    return overall, per_cve, detail


# ---------------------------------------------------------------- local

def _run_capture(argv):
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=15)
    except (OSError, subprocess.SubprocessError):
        return None
    out = (proc.stdout or "") + "\n" + (proc.stderr or "")
    return out.strip() or None


def parse_config_text(text):
    """Return `(version, machinekey)` from web.appsettings.config text."""
    version = None
    machinekey = None
    if not text:
        return version, machinekey
    for key, value in CONFIG_KEY_RE.findall(text):
        if key.lower() == "version.number":
            version = value.strip() or None
        elif key.lower() == "core.machinekey":
            machinekey = value or None
    return version, machinekey


def read_config_file(path):
    try:
        text = Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None, None
    return parse_config_text(text)


def read_machinekey_file(path):
    try:
        text = Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    first = text.strip().splitlines()
    return first[0].strip() if first and first[0].strip() else None


def find_sudoers_lines(paths=None):
    """Return sudoers lines mentioning onlyoffice, if any are readable."""
    found = []
    candidates = list(paths or ())
    candidates.append("/etc/sudoers")
    sudoers_d = Path("/etc/sudoers.d")
    if sudoers_d.is_dir():
        try:
            candidates.extend(str(p) for p in sorted(sudoers_d.iterdir()))
        except OSError:
            pass
    for path in candidates:
        try:
            text = Path(path).read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            if "onlyoffice" in stripped.lower():
                found.append("%s: %s" % (path, stripped))
    return found


def detect_local():
    """Find Workspace installs on this machine.

    Returns a list of dicts with `source`, `version`,
    `deployment` and `machinekey` (any of which may be None).
    An empty list means no install was found, not that the
    machine is clean: a remote portal or a container on another
    host cannot be read from here.
    """
    found = []

    # Docker: image tag of the community-server container.
    if shutil.which("docker"):
        image = _run_capture(
            [
                "docker", "inspect", DOCKER_CONTAINER,
                "--format", "{{.Config.Image}}",
            ]
        )
        if image:
            version = parse_version(image)
            key = None
            out = _run_capture(
                [
                    "docker", "exec", DOCKER_CONTAINER, "cat",
                    "/var/www/onlyoffice/Data/.private/machinekey",
                ]
            )
            if out:
                key = out.strip().splitlines()[0].strip() or None
            found.append(
                {
                    "source": "docker %s (%s)" % (DOCKER_CONTAINER, image),
                    "version": version_tuple_str(version) if version else image,
                    "deployment": "docker",
                    "machinekey": key,
                }
            )

    # Debian / Ubuntu package database.
    if shutil.which("dpkg-query"):
        out = _run_capture(
            ["dpkg-query", "-W", "-f=${Version}", "onlyoffice-communityserver"]
        )
        if out:
            version = parse_version(out)
            if version is not None:
                found.append(
                    {
                        "source": "dpkg onlyoffice-communityserver",
                        "version": version_tuple_str(version),
                        "deployment": "package",
                        "machinekey": None,
                    }
                )

    # RHEL / Fedora package database.
    if shutil.which("rpm"):
        out = _run_capture(
            ["rpm", "-q", "--queryformat", "%{VERSION}",
             "onlyoffice-communityserver"]
        )
        if out and "is not installed" not in out:
            version = parse_version(out)
            if version is not None:
                found.append(
                    {
                        "source": "rpm onlyoffice-communityserver",
                        "version": version_tuple_str(version),
                        "deployment": "package",
                        "machinekey": None,
                    }
                )

    # web.appsettings.config on disk (Linux paths, then Windows).
    for path in CONFIG_PATHS:
        version, machinekey = read_config_file(path)
        if version or machinekey:
            deployment = (
                "windows" if path.startswith("C:") else "package"
            )
            found.append(
                {
                    "source": path,
                    "version": version,
                    "deployment": deployment,
                    "machinekey": machinekey,
                }
            )

    # The machinekey file Docker writes on first start.
    for path in MACHINEKEY_PATHS:
        key = read_machinekey_file(path)
        if key:
            found.append(
                {
                    "source": path,
                    "version": None,
                    "deployment": "docker",
                    "machinekey": key,
                }
            )

    # Merge rows that describe the same install: a config file
    # gives version + key, dpkg gives version only.
    merged = []
    for item in found:
        target = None
        for row in merged:
            if row["version"] and item["version"] and row["version"] == item["version"]:
                target = row
                break
            if row["machinekey"] and item["machinekey"] and row["machinekey"] == item["machinekey"]:
                target = row
                break
        if target is None:
            merged.append(dict(item))
            continue
        if not target["version"]:
            target["version"] = item["version"]
        if not target["machinekey"]:
            target["machinekey"] = item["machinekey"]
        if target["deployment"] is None:
            target["deployment"] = item["deployment"]
        target["source"] = "%s; %s" % (target["source"], item["source"])
    return merged


# ---------------------------------------------------------------- remote

def probe_portal(url, timeout=10):
    """One plain GET of a portal's front page. No payloads.

    Returns `(verdict, version, detail)` where verdict is
    `VULNERABLE`, `PATCHED`, `UNKNOWN` or `NOT_EXPOSED` from
    grading the version, when one is exposed at all.
    """
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    request = urllib.request.Request(
        url, headers={"User-Agent": "onlyoffice-workspace-scanner/1.0.0"}
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as resp:
            body = resp.read().decode("utf-8", errors="replace")
            headers = dict(resp.headers or {})
    except urllib.error.HTTPError as exc:
        try:
            body = exc.read().decode("utf-8", errors="replace")
        except OSError:
            body = ""
        headers = dict(exc.headers or {})
    except (urllib.error.URLError, socket.timeout, OSError) as exc:
        return "UNKNOWN", None, "Could not reach %s: %s." % (url, exc)

    haystack = body + "\n" + "\n".join(
        "%s: %s" % (k, v) for k, v in headers.items()
    )
    fingerprinted = any(
        marker in haystack
        for marker in ("ONLYOFFICE", "OnlyOffice", "Ascensio", "TeamLab")
    )
    if not fingerprinted:
        return (
            "UNKNOWN",
            None,
            "%s does not look like an ONLYOFFICE portal (no "
            "ONLYOFFICE / Ascensio marker in the page or headers)."
            % url,
        )

    # Version strings turn up in script and stylesheet URLs and
    # in the page itself. Take the first version-shaped token
    # near an ONLYOFFICE marker; anything else is guesswork.
    version = None
    for match in VERSION_RE.finditer(haystack):
        parts = tuple(int(p) for p in match.group(1).split("."))
        if len(parts) >= 3 and parts[0] in (12, 11, 10):
            version = match.group(1)
            break
    if version is None:
        return (
            "UNKNOWN",
            None,
            "%s looks like an ONLYOFFICE portal but exposes no "
            "version string to an unauthenticated GET, so it "
            "cannot be graded remotely. Grade it on the box with "
            "--local." % url,
        )
    overall, per_cve, detail = grade(version)
    return overall, version, "Portal exposes version %s. %s" % (version, detail)


# ---------------------------------------------------------------- inventory

def grade_row(row):
    """Grade one inventory row dict with version/deployment/machinekey."""
    version = row.get("version")
    deployment = row.get("deployment")
    machinekey = row.get("machinekey")
    overall, per_cve, detail = grade(version, deployment, machinekey)
    out = {
        "name": row.get("name") or row.get("host") or version,
        "version": version,
        "deployment": normalise_deployment(deployment),
        "verdict": overall,
        "detail": detail,
        "cves": {
            cve: {"verdict": v, "detail": d} for cve, (v, d) in per_cve.items()
        },
    }
    if machinekey == DEFAULT_MACHINEKEY:
        out["default_machinekey"] = True
    return out


def load_inventory(path):
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    if isinstance(data, dict):
        data = data.get("hosts") or data.get("inventory") or []
    if not isinstance(data, list):
        raise ValueError("inventory JSON must be a list of rows")
    return data


def load_version_file(path):
    rows = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            cells = [c.strip() for c in line.split(",")]
            row = {"version": cells[0]}
            if len(cells) > 1 and cells[1]:
                row["deployment"] = cells[1]
            if len(cells) > 2 and cells[2]:
                row["machinekey"] = cells[2]
            rows.append(row)
    return rows


# ---------------------------------------------------------------- output

FIXED_TABLE = """Fixed versions (CVE-2026-142118 / CVE-2026-142119 / CVE-2026-142121,
all CVSS 3.1: 9.8 / 9.8 / 8.8; records published 7 Dec 2026):

  ONLYOFFICE Workspace, all deployments ......... 12.9.0 (12.9.1 current)

  CVE-2026-142118  auth-token forgery via the shipped default signing key
                    (all deployments, 12.8.0 and earlier)
  CVE-2026-142119  unauthenticated ViewState RCE on Mono only
                    (Linux packages and the Docker image; Windows not affected)
  CVE-2026-142121  Docker onlyoffice service-account passwordless sudo
                    to container root (Docker deployments only, local access)

The signing key is `core.machinekey` in web.appsettings.config
(or /var/www/onlyoffice/Data/.private/machinekey in Docker).
The shipped default is `Vskoproizvolny Salt par Chivreski`.
"""


def print_result(result, as_json=False):
    if as_json:
        print(json.dumps(result, indent=2))
        return
    verdict = result["verdict"]
    print("[%s] %s" % (verdict, result.get("name") or result.get("version", "")))
    print("  %s" % result["detail"])
    if result.get("version"):
        print("  version: %s  deployment: %s" % (result["version"], result.get("deployment")))
    if result.get("default_machinekey"):
        print("  default signing key: YES (shipped default in use)")
    for cve, entry in (result.get("cves") or {}).items():
        print("  %s: [%s] %s" % (cve, entry["verdict"], entry["detail"]))
    for note in result.get("notes") or []:
        print("  note: %s" % note)


def exit_for(results):
    verdicts = [r["verdict"] for r in results]
    if "VULNERABLE" in verdicts:
        return 1
    if "UNKNOWN" in verdicts:
        return 2
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Detection-only triage for ONLYOFFICE Workspace "
        "CVE-2026-142118 (9.8), CVE-2026-142119 (9.8) and "
        "CVE-2026-142121 (8.8). Grades a Workspace version against "
        "the 12.9.0 fix. Sends no payloads."
    )
    parser.add_argument("--version", help="Workspace version to grade, e.g. 12.8.0")
    parser.add_argument(
        "--deployment",
        help="Deployment: docker, package (deb/rpm) or windows "
        "(decides whether CVE-2026-142119 and CVE-2026-142121 apply)",
    )
    parser.add_argument(
        "--machinekey-value", help="core.machinekey value to check for the shipped default"
    )
    parser.add_argument(
        "--machinekey-file",
        help="File holding the core.machinekey value (first line)",
    )
    parser.add_argument(
        "--docker-image",
        help="Docker image tag to grade, e.g. onlyoffice/communityserver:12.8.0",
    )
    parser.add_argument("--version-file", help="File with one version per line (CSV: version,deployment,machinekey)")
    parser.add_argument(
        "--inventory-json", help="JSON file with a list of version rows"
    )
    parser.add_argument(
        "--local", action="store_true",
        help="Grade the Workspace install on this machine",
    )
    parser.add_argument(
        "--url", help="Portal URL to fetch once for an exposed version string"
    )
    parser.add_argument(
        "--sudoers-file",
        help="Sudoers file to scan for onlyoffice NOPASSWD lines (read-only)",
    )
    parser.add_argument("--list", action="store_true", help="Print the fixed-version table")
    parser.add_argument("--json", action="store_true", help="Machine-readable output")
    args = parser.parse_args(argv)

    if args.list:
        print(FIXED_TABLE)
        return 0

    machinekey = args.machinekey_value
    if args.machinekey_file and not machinekey:
        machinekey = read_machinekey_file(args.machinekey_file)

    results = []

    if args.version:
        overall, per_cve, detail = grade(
            args.version, args.deployment, machinekey
        )
        results.append(
            {
                "name": args.version,
                "version": args.version,
                "deployment": normalise_deployment(args.deployment),
                "verdict": overall,
                "detail": detail,
                "cves": {
                    cve: {"verdict": v, "detail": d}
                    for cve, (v, d) in per_cve.items()
                },
                "default_machinekey": machinekey == DEFAULT_MACHINEKEY,
            }
        )

    if args.docker_image:
        tag = args.docker_image.rsplit(":", 1)[-1]
        overall, per_cve, detail = grade(tag, "docker", machinekey)
        results.append(
            {
                "name": args.docker_image,
                "version": tag,
                "deployment": "docker",
                "verdict": overall,
                "detail": detail,
                "cves": {
                    cve: {"verdict": v, "detail": d}
                    for cve, (v, d) in per_cve.items()
                },
            }
        )

    if args.version_file:
        for row in load_version_file(args.version_file):
            results.append(grade_row(row))

    if args.inventory_json:
        for row in load_inventory(args.inventory_json):
            results.append(grade_row(row))

    if args.local:
        found = detect_local()
        if not found:
            results.append(
                {
                    "name": "local",
                    "version": None,
                    "deployment": normalise_deployment(args.deployment),
                    "verdict": "UNKNOWN",
                    "detail": "No Workspace install found on this "
                    "machine (docker, dpkg, rpm, web.appsettings.config "
                    "and the machinekey file all came back empty). That "
                    "is not a clean bill of health: a portal on another "
                    "host cannot be read from here.",
                }
            )
        sudoers_lines = find_sudoers_lines(
            [args.sudoers_file] if args.sudoers_file else None
        )
        for item in found:
            version = item["version"]
            deployment = item.get("deployment") or args.deployment
            key = item.get("machinekey") or machinekey
            if version is None and key is not None:
                # A key with no version: the key alone decides
                # CVE-2026-142118 exposure, nothing else can grade.
                results.append(
                    {
                        "name": "local (%s)" % item["source"],
                        "version": None,
                        "deployment": normalise_deployment(deployment),
                        "verdict": "UNKNOWN",
                        "detail": "A signing key was found at %s but "
                        "no version, so nothing can be graded. The key "
                        "%s the shipped default."
                        % (
                            item["source"],
                            "IS" if key == DEFAULT_MACHINEKEY else "is NOT",
                        ),
                        "default_machinekey": key == DEFAULT_MACHINEKEY,
                    }
                )
                continue
            overall, per_cve, detail = grade(version, deployment, key)
            result = {
                "name": "local (%s)" % item["source"],
                "version": version,
                "deployment": normalise_deployment(deployment),
                "verdict": overall,
                "detail": detail,
                "cves": {
                    cve: {"verdict": v, "detail": d}
                    for cve, (v, d) in per_cve.items()
                },
                "default_machinekey": key == DEFAULT_MACHINEKEY,
            }
            if sudoers_lines:
                result["notes"] = [
                    "sudoers lines mentioning onlyoffice: %s"
                    % "; ".join(sudoers_lines)
                ]
            results.append(result)

    if args.url:
        verdict, version, detail = probe_portal(args.url)
        overall, per_cve, _ = (
            grade(version) if version else ("UNKNOWN", {}, detail)
        )
        results.append(
            {
                "name": args.url,
                "version": version,
                "deployment": None,
                "verdict": verdict if version is None else overall,
                "detail": detail,
                "cves": {
                    cve: {"verdict": v, "detail": d}
                    for cve, (v, d) in per_cve.items()
                },
            }
        )

    if args.sudoers_file and not args.local:
        lines = find_sudoers_lines([args.sudoers_file])
        results.append(
            {
                "name": args.sudoers_file,
                "version": None,
                "deployment": "docker",
                "verdict": "UNKNOWN",
                "detail": "Sudoers lines mentioning onlyoffice: %s"
                % ("; ".join(lines) if lines else "none found"),
            }
        )

    if not results:
        parser.print_usage(sys.stderr)
        print(
            "error: give --version, --docker-image, --version-file, "
            "--inventory-json, --local, --url or --list",
            file=sys.stderr,
        )
        return 3

    if args.json:
        print(json.dumps(results, indent=2))
    else:
        for result in results:
            print_result(result)
            print()

    return exit_for(results)


if __name__ == "__main__":
    sys.exit(main())
