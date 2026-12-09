#!/usr/bin/env python3
"""Tests for onlyoffice_workspace_scanner.py.

Covers CVE-2026-142118 (9.8, default signing key),
CVE-2026-142119 (9.8, ViewState RCE on Mono) and
CVE-2026-142121 (8.8, Docker sudo), all fixed in 12.9.0.
"""

import json
import os
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import onlyoffice_workspace_scanner as oo

DEFAULT_KEY = oo.DEFAULT_MACHINEKEY


class TestParseVersion(unittest.TestCase):
    def test_plain(self):
        self.assertEqual(oo.parse_version("12.8.0"), (12, 8, 0))

    def test_four_part_build(self):
        self.assertEqual(oo.parse_version("12.9.1.1989"), (12, 9, 1, 1989))

    def test_bare_minor(self):
        # The whole 12.8 line is fixed only by 12.9.0, so a bare
        # 12.8 still grades.
        self.assertEqual(oo.parse_version("12.8"), (12, 8))
        self.assertEqual(oo.parse_version("12.9"), (12, 9))

    def test_prefixed_and_tag(self):
        self.assertEqual(oo.parse_version("v12.8.0"), (12, 8, 0))
        self.assertEqual(
            oo.parse_version("onlyoffice/communityserver:12.8.0"), (12, 8, 0)
        )

    def test_ungradeable(self):
        self.assertIsNone(oo.parse_version("12"))
        self.assertIsNone(oo.parse_version(""))
        self.assertIsNone(oo.parse_version("no version here"))


class TestAuthKeyGrading(unittest.TestCase):
    def test_fixed_line(self):
        verdict, per_cve, _ = oo.grade("12.9.0")
        self.assertEqual(verdict, "PATCHED")
        self.assertEqual(per_cve[oo.CVE_AUTH][0], "PATCHED")

    def test_current_build(self):
        self.assertEqual(oo.grade("12.9.1.1989")[0], "PATCHED")

    def test_default_key_confirmed(self):
        verdict, per_cve, _ = oo.grade(
            "12.8.0", deployment="docker", machinekey=DEFAULT_KEY
        )
        self.assertEqual(verdict, "VULNERABLE")
        self.assertEqual(per_cve[oo.CVE_AUTH][0], "VULNERABLE")
        self.assertIn("default", per_cve[oo.CVE_AUTH][1])

    def test_custom_key_not_exposed_for_auth(self):
        # A random key means the forgery needs the attacker's
        # knowledge of it, but the ViewState flaw still bites on
        # Mono, so the overall verdict stays VULNERABLE.
        verdict, per_cve, _ = oo.grade(
            "12.8.0", deployment="docker", machinekey="a-random-12-char-key"
        )
        self.assertEqual(per_cve[oo.CVE_AUTH][0], "NOT_EXPOSED")
        self.assertEqual(verdict, "VULNERABLE")

    def test_custom_key_windows_only_auth(self):
        # Windows + custom key: ViewState and sudo do not apply,
        # so the portal is only NOT_EXPOSED, not VULNERABLE.
        verdict, per_cve, _ = oo.grade(
            "12.8.0", deployment="windows", machinekey="custom-key-here"
        )
        self.assertEqual(per_cve[oo.CVE_AUTH][0], "NOT_EXPOSED")
        self.assertEqual(per_cve[oo.CVE_VIEWSTATE][0], "NOT_AFFECTED")
        self.assertEqual(per_cve[oo.CVE_DOCKER_SUDO][0], "NOT_AFFECTED")
        self.assertEqual(verdict, "NOT_EXPOSED")

    def test_key_unchecked_assumes_default(self):
        verdict, per_cve, _ = oo.grade("12.8.0")
        self.assertEqual(per_cve[oo.CVE_AUTH][0], "VULNERABLE")

    def test_default_key_on_fixed_version_warns(self):
        # 12.9.0 keeps the same config line, so the default key
        # can still be sitting there; the verdict is PATCHED but
        # the detail must say to rotate it.
        _, per_cve, _ = oo.grade("12.9.0", machinekey=DEFAULT_KEY)
        self.assertEqual(per_cve[oo.CVE_AUTH][0], "PATCHED")
        self.assertIn("rotate", per_cve[oo.CVE_AUTH][1])

    def test_older_line_vulnerable(self):
        self.assertEqual(oo.grade("12.5.2.1848")[0], "VULNERABLE")
        self.assertEqual(oo.grade("11.0.0")[0], "VULNERABLE")


class TestViewstateGrading(unittest.TestCase):
    def test_mono_docker_vulnerable(self):
        _, per_cve, _ = oo.grade("12.8.0", deployment="docker")
        self.assertEqual(per_cve[oo.CVE_VIEWSTATE][0], "VULNERABLE")

    def test_mono_package_vulnerable(self):
        _, per_cve, _ = oo.grade("12.8.0", deployment="package")
        self.assertEqual(per_cve[oo.CVE_VIEWSTATE][0], "VULNERABLE")

    def test_windows_not_affected(self):
        _, per_cve, _ = oo.grade("12.8.0", deployment="windows")
        self.assertEqual(per_cve[oo.CVE_VIEWSTATE][0], "NOT_AFFECTED")

    def test_unknown_deployment_assumes_mono(self):
        _, per_cve, _ = oo.grade("12.8.0")
        self.assertEqual(per_cve[oo.CVE_VIEWSTATE][0], "VULNERABLE")
        self.assertIn("windows", per_cve[oo.CVE_VIEWSTATE][1])

    def test_bare_128_line(self):
        # A bare 12.8 is the 12.8 line: still vulnerable.
        self.assertEqual(oo.grade("12.8", deployment="docker")[0], "VULNERABLE")

    def test_bare_129_line(self):
        # Every 12.9.x is at or above the fix.
        self.assertEqual(oo.grade("12.9", deployment="docker")[0], "PATCHED")


class TestDockerSudoGrading(unittest.TestCase):
    def test_docker_vulnerable(self):
        _, per_cve, _ = oo.grade("12.8.0", deployment="docker")
        self.assertEqual(per_cve[oo.CVE_DOCKER_SUDO][0], "VULNERABLE")

    def test_package_not_affected(self):
        _, per_cve, _ = oo.grade("12.8.0", deployment="package")
        self.assertEqual(per_cve[oo.CVE_DOCKER_SUDO][0], "NOT_AFFECTED")

    def test_unknown_deployment_unknown(self):
        _, per_cve, _ = oo.grade(
            "12.8.0", deployment="windows", machinekey="custom-key"
        )
        # Windows + custom key: auth NOT_EXPOSED, the other two
        # NOT_AFFECTED, so no UNKNOWN survives.
        self.assertEqual(per_cve[oo.CVE_DOCKER_SUDO][0], "NOT_AFFECTED")
        _, per_cve2, _ = oo.grade("12.8.0", machinekey=DEFAULT_KEY)
        self.assertEqual(per_cve2[oo.CVE_DOCKER_SUDO][0], "UNKNOWN")

    def test_fixed_line_notes_record_correction(self):
        _, per_cve, _ = oo.grade("12.9.0", deployment="docker")
        self.assertEqual(per_cve[oo.CVE_DOCKER_SUDO][0], "PATCHED")
        self.assertIn("corrected", per_cve[oo.CVE_DOCKER_SUDO][1])


class TestDeploymentNormalisation(unittest.TestCase):
    def test_aliases(self):
        self.assertEqual(oo.normalise_deployment("deb"), "package")
        self.assertEqual(oo.normalise_deployment("rpm"), "package")
        self.assertEqual(oo.normalise_deployment("IIS"), "windows")
        self.assertEqual(oo.normalise_deployment("Docker"), "docker")
        self.assertIsNone(oo.normalise_deployment("bare-metal"))
        self.assertIsNone(oo.normalise_deployment(None))


class TestConfigParsing(unittest.TestCase):
    def test_version_and_key(self):
        text = (
            '<?xml version="1.0"?>\n<appSettings>\n'
            '  <add key="version.number" value="12.8.0" />\n'
            '  <add key="core.machinekey" value="%s" />\n'
            "</appSettings>\n" % DEFAULT_KEY
        )
        version, key = oo.parse_config_text(text)
        self.assertEqual(version, "12.8.0")
        self.assertEqual(key, DEFAULT_KEY)

    def test_missing_keys(self):
        self.assertEqual(oo.parse_config_text("<appSettings />"), (None, None))
        self.assertEqual(oo.parse_config_text(""), (None, None))

    def test_config_file_on_disk(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "web.appsettings.config"
            path.write_text(
                '<add key="version.number" value="12.9.0" />\n'
                '<add key="core.machinekey" value="rotated-key-1" />\n',
                encoding="utf-8",
            )
            version, key = oo.read_config_file(str(path))
            self.assertEqual(version, "12.9.0")
            self.assertEqual(key, "rotated-key-1")

    def test_machinekey_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "machinekey"
            path.write_text(DEFAULT_KEY + "\n", encoding="utf-8")
            self.assertEqual(oo.read_machinekey_file(str(path)), DEFAULT_KEY)

    def test_sudoers_lines(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "onlyoffice"
            path.write_text(
                "# comment\n"
                "onlyoffice ALL=(ALL) NOPASSWD: /usr/bin/systemctl *\n"
                "root ALL=(ALL:ALL) ALL\n",
                encoding="utf-8",
            )
            lines = oo.find_sudoers_lines([str(path)])
            self.assertEqual(len(lines), 1)
            self.assertIn("NOPASSWD", lines[0])
            self.assertIn("onlyoffice", lines[0])


class TestInventoryLoaders(unittest.TestCase):
    def test_version_file_csv(self):
        with tempfile.NamedTemporaryFile(
            "w", suffix=".txt", delete=False, encoding="utf-8"
        ) as fh:
            fh.write("# comment\n12.8.0,docker\n12.9.0,package\n")
            name = fh.name
        try:
            rows = oo.load_version_file(name)
            self.assertEqual(len(rows), 2)
            self.assertEqual(rows[0]["deployment"], "docker")
            graded = [oo.grade_row(r) for r in rows]
            self.assertEqual(graded[0]["verdict"], "VULNERABLE")
            self.assertEqual(graded[1]["verdict"], "PATCHED")
        finally:
            os.unlink(name)

    def test_inventory_json(self):
        with tempfile.NamedTemporaryFile(
            "w", suffix=".json", delete=False, encoding="utf-8"
        ) as fh:
            json.dump(
                [
                    {
                        "name": "portal-a",
                        "version": "12.8.0",
                        "deployment": "docker",
                        "machinekey": DEFAULT_KEY,
                    },
                    {"name": "portal-b", "version": "12.9.1", "deployment": "package"},
                ],
                fh,
            )
            name = fh.name
        try:
            rows = oo.load_inventory(name)
            graded = [oo.grade_row(r) for r in rows]
            self.assertEqual(graded[0]["verdict"], "VULNERABLE")
            self.assertTrue(graded[0]["default_machinekey"])
            self.assertEqual(graded[1]["verdict"], "PATCHED")
        finally:
            os.unlink(name)


class _PortalHandler(BaseHTTPRequestHandler):
    page = ""
    status = 200

    def do_GET(self):
        body = self.page.encode("utf-8")
        self.send_response(self.status)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def _serve(page, status=200):
    _PortalHandler.page = page
    _PortalHandler.status = status
    server = HTTPServer(("127.0.0.1", 0), _PortalHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, "http://127.0.0.1:%d/" % server.server_address[1]


class TestPortalProbe(unittest.TestCase):
    def test_version_exposed(self):
        page = (
            "<html><head><title>ONLYOFFICE Portal</title></head>"
            '<script src="/skins/default/js/12.8.0/app.js"></script>'
            "</html>"
        )
        server, url = _serve(page)
        try:
            verdict, version, _ = oo.probe_portal(url)
            self.assertEqual(version, "12.8.0")
            self.assertEqual(verdict, "VULNERABLE")
        finally:
            server.shutdown()

    def test_no_version_exposed(self):
        page = "<html><head><title>ONLYOFFICE Portal</title></head></html>"
        server, url = _serve(page)
        try:
            verdict, version, detail = oo.probe_portal(url)
            self.assertIsNone(version)
            self.assertEqual(verdict, "UNKNOWN")
            self.assertIn("no version string", detail)
        finally:
            server.shutdown()

    def test_not_a_portal(self):
        page = "<html><head><title>Some other app</title></head></html>"
        server, url = _serve(page)
        try:
            verdict, version, detail = oo.probe_portal(url)
            self.assertIsNone(version)
            self.assertEqual(verdict, "UNKNOWN")
            self.assertIn("does not look like", detail)
        finally:
            server.shutdown()

    def test_unreachable(self):
        verdict, version, _ = oo.probe_portal("http://127.0.0.1:1/")
        self.assertIsNone(version)
        self.assertEqual(verdict, "UNKNOWN")


class TestCli(unittest.TestCase):
    def test_version_vulnerable_exit_1(self):
        self.assertEqual(
            oo.main(["--version", "12.8.0", "--deployment", "docker"]), 1
        )

    def test_version_patched_exit_0(self):
        self.assertEqual(oo.main(["--version", "12.9.0"]), 0)

    def test_version_unknown_exit_2(self):
        self.assertEqual(oo.main(["--version", "banana"]), 2)

    def test_no_args_exit_3(self):
        self.assertEqual(oo.main([]), 3)

    def test_list_exit_0(self):
        self.assertEqual(oo.main(["--list"]), 0)

    def test_docker_image_flag(self):
        self.assertEqual(
            oo.main(["--docker-image", "onlyoffice/communityserver:12.8.0"]), 1
        )
        self.assertEqual(
            oo.main(["--docker-image", "onlyoffice/communityserver:12.9.1.1989"]),
            0,
        )


if __name__ == "__main__":
    unittest.main()
