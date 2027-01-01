"""Exercise the release downloader with local archives and simulated HTTP clients."""

import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest


REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPT = REPO_ROOT / "download.sh"
INSTALL_SCRIPT = REPO_ROOT / "install.sh"
MACOS_RELEASE_SCRIPT = REPO_ROOT / "scripts" / "macos-release.py"
BINARIES = ("box", "strands-box-sock-alias", "strands-box-contain-trampoline")
TEAM = "94KV3E626L"
IDENTIFIER = "com.amazon.strands.box"
MACOS_LAUNCHER = (
    b"#!/bin/sh\n"
    b"set -eu\n"
    b'root=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)\n'
    b'exec "$root/Box.app/Contents/MacOS/box" "$@"\n'
)
CLIENT = r"""
import os
from pathlib import Path
import shutil
import signal
import sys

name = Path(sys.argv[0]).name
args = sys.argv[1:]
if name == "uname":
    print(os.environ["TEST_OS"] if args == ["-s"] else os.environ["TEST_ARCH"])
    sys.exit(0)
if os.environ.get("TEST_SIGNAL"):
    os.kill(os.getppid(), getattr(signal, os.environ["TEST_SIGNAL"]))
    sys.exit(0)
url = next(arg for arg in args if arg.startswith("https://"))
with open(os.environ["TEST_REQUESTS"], "a") as log:
    log.write(url + "\n")
if url.endswith("/releases/latest"):
    resolved = url.removesuffix("latest") + "tag/v9.9.9"
    if name == "curl":
        print(resolved)
    else:
        print("  Location: " + resolved, file=sys.stderr)
    sys.exit(0)
source = Path(os.environ["TEST_RELEASES"]) / url.split("/download/", 1)[1]
if not source.is_file():
    sys.exit(22)
flag = "-o" if name == "curl" else "-qO"
shutil.copyfile(source, args[args.index(flag) + 1])
"""
APPLE_TOOLS = r"""
import json
import os
from pathlib import Path
import sys

tool = Path(sys.argv[0]).name
args = sys.argv[1:]
target = Path(args[-1])
log_path = os.environ.get("TEST_APPLE_CHECKS")
team = os.environ.get("TEST_TEAM", "94KV3E626L")
identifier = os.environ.get("TEST_IDENTIFIER", "com.amazon.strands.box")

if tool == "codesign":
    if "--display" in args:
        if log_path:
            with open(log_path, "a") as log:
                log.write(json.dumps({"tool": "codesign", "action": "display", "target": target.name}) + "\n")
        if os.environ.get("TEST_BAD_SIGNATURE"):
            sys.exit(1)
        if os.environ.get("TEST_ADHOC"):
            print(f"Identifier={identifier}\nCodeDirectory v=20400 flags=0x2(adhoc)\nSignature=adhoc")
            sys.exit(0)
        flags = "flags=0x0(none)" if os.environ.get("TEST_NO_RUNTIME") else "flags=0x10000(runtime)"
        print(
            f"Identifier={identifier}\n"
            f"Authority=Developer ID Application: Test ({team})\n"
            f"TeamIdentifier={team}\n"
            f"CodeDirectory v=20500 {flags}\n"
            "Timestamp=Jan 1, 2026\n"
            f'designated => identifier "{identifier}"'
        )
        sys.exit(0)
    requirement = args[args.index("--test-requirement") + 1]
    if log_path:
        with open(log_path, "a") as log:
            log.write(json.dumps({
                "tool": "codesign", "action": "verify", "target": target.name, "requirement": requirement,
            }) + "\n")
    assert 'identifier "com.amazon.strands.box"' in requirement, requirement
    assert 'subject.OU] = "94KV3E626L"' in requirement, requirement
    if team != "94KV3E626L" or identifier != "com.amazon.strands.box" or os.environ.get("TEST_BAD_VERIFY"):
        print(f"{args[-1]}: code failed to satisfy specified code requirement(s)", file=sys.stderr)
        sys.exit(1)
    print(f"{args[-1]}: valid on disk", file=sys.stderr)
    sys.exit(0)

if tool == "spctl":
    assessment = args[args.index("--type") + 1]
    if log_path:
        with open(log_path, "a") as log:
            log.write(json.dumps({"tool": "spctl", "type": assessment, "target": target.name}) + "\n")
    if os.environ.get("TEST_BAD_GATEKEEPER"):
        print(f"{args[-1]}: rejected", file=sys.stderr)
        sys.exit(1)
    print(f"{args[-1]}: accepted", file=sys.stderr)
    sys.exit(0)
"""


class DownloaderTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="box-download-test-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.tools = self.root / "tools"
        self.tools.mkdir()
        # Use real archive/checksum tools, but prevent access to real HTTP clients.
        for command in ("sh", "tar", "gzip", "awk", "cat", "cmp", "readlink", "mktemp", "mkdir", "rm", "sha256sum", "shasum", "find", "dirname", "mount", "chmod"):
            executable = shutil.which(command)
            if executable:
                (self.tools / command).symlink_to(executable)
        for name in ("uname", "curl", "wget"):
            path = self.tools / name
            path.write_text(f"#!{sys.executable}\n" + CLIENT)
            path.chmod(0o755)
        for name in ("codesign", "spctl"):
            path = self.tools / name
            path.write_text(f"#!{sys.executable}\n" + APPLE_TOOLS)
            path.chmod(0o755)
        self.releases = self.root / "releases"
        self.requests = self.root / "requests"
        self.apple_checks = self.root / "apple-checks.jsonl"
        self.destination = self.root / "download destination"
        self.destination.mkdir()
        (self.destination / "box").write_bytes(b"existing box")
        (self.destination / "keep.txt").write_bytes(b"user file")
        self.temp = self.root / "temporary"
        self.temp.mkdir()
        self.env = dict(os.environ, PATH=str(self.tools), TEST_OS="Linux", TEST_ARCH="aarch64",
                        TEST_RELEASES=str(self.releases), TEST_REQUESTS=str(self.requests),
                        TEST_APPLE_CHECKS=str(self.apple_checks),
                        BOX_VERSION="v1.2.3", BOX_REPO="example/box",
                        BOX_DOWNLOAD_DIR=str(self.destination), TMPDIR=str(self.temp))
        self.env.pop("BOX_ALLOW_UNSIGNED", None)

    def archive(self, version="v1.2.3", triple="linux-arm64", omit=(),
                non_executable=(), symlink=None, marker="", mac_bundle=False, box_program=None, modes=None):
        folder = self.releases / version
        folder.mkdir(parents=True, exist_ok=True)
        asset = folder / f"box-{version}-{triple}.tar.gz"
        with tarfile.open(asset, "w:gz", format=tarfile.USTAR_FORMAT) as archive:
            def file(name, data, mode=0o755):
                info = tarfile.TarInfo("./" + name)
                info.size = len(data)
                info.mode = mode
                archive.addfile(info, io.BytesIO(data))
            def link(name, target):
                info = tarfile.TarInfo("./" + name)
                info.type = tarfile.SYMTYPE
                info.linkname = target
                archive.addfile(info)
            for name in BINARIES:
                if name in omit:
                    continue
                data = f"#!/bin/sh\nprintf '%s\\n' 'fixture {version} {name}'\n".encode()
                if name == "box" and box_program is not None:
                    data = box_program
                if mac_bundle and name != "box":
                    target = "Box.app/Contents/MacOS/" + name
                    file(target, data, (modes or {}).get(name, 0o644 if name in non_executable else 0o755))
                    link(name, target)
                elif name == symlink:
                    file("other-executable", data)
                    link(name, "other-executable")
                else:
                    top_data = MACOS_LAUNCHER if (mac_bundle and name == "box" and box_program is None) else data
                    file(name, top_data, (modes or {}).get(name, 0o644 if name in non_executable else 0o755))
                    if mac_bundle and name == "box" and "Box.app/Contents/MacOS/box" not in omit:
                        file("Box.app/Contents/MacOS/box", data,
                             (modes or {}).get("Box.app/Contents/MacOS/box", 0o755))
            if mac_bundle:
                file("Box.app/Contents/embedded.provisionprofile", b"fixture profile", 0o644)
        digest = hashlib.sha256(asset.read_bytes()).hexdigest()
        (folder / "SHA256SUMS.txt").write_text(f"{digest}  {marker}{asset.name}\n")
        return asset

    def run_script(self, noexec_tmp=False, noexec_destination=False):
        command = [str(self.tools / "sh"), str(SCRIPT)]
        if noexec_tmp or noexec_destination:
            self.env["TEST_NOEXEC_DESTINATION"] = str(self.destination) if noexec_destination else ""
            # The mount exists only in this child namespace and disappears on exit.
            self.assertIsNotNone(shutil.which("unshare"), "noexec tests require util-linux")
            command = [shutil.which("unshare"), "--user", "--map-root-user", "--mount",
                       str(self.tools / "sh"), "-c", r'''set -eu
if [ -n "$TEST_NOEXEC_DESTINATION" ]; then
    mount --bind "$TEST_NOEXEC_DESTINATION" "$TEST_NOEXEC_DESTINATION"
    mount -o remount,bind,noexec "$TEST_NOEXEC_DESTINATION"
    probe_dir="$TEST_NOEXEC_DESTINATION"
else
    mount -t tmpfs -o noexec,size=16m tmpfs "$TMPDIR"
    probe_dir="$TMPDIR"
fi
printf '#!/bin/sh\nexit 0\n' > "$probe_dir/exec-probe"
chmod 0755 "$probe_dir/exec-probe"
if [ -x "$probe_dir/exec-probe" ]; then
    echo "test requires a noexec mount" >&2
    exit 99
fi
rm "$probe_dir/exec-probe"
exec "$1" "$2"
''', "noexec-test", *command]
        result = subprocess.run(command, cwd=self.root,
                                env=self.env, capture_output=True, text=True, timeout=20)
        self.assertEqual(list(self.temp.iterdir()), [], "temporary downloads must be cleaned up")
        self.assertEqual(list(self.destination.parent.glob(".box-download.*")), [],
                         "candidate packages must be cleaned up")
        self.assertEqual(list(self.destination.glob(".box-download.*")), [],
                         "candidate packages inside the destination must be cleaned up")
        return result

    def urls(self):
        return self.requests.read_text().splitlines() if self.requests.exists() else []

    def checks(self):
        if not self.apple_checks.exists():
            return []
        return [json.loads(line) for line in self.apple_checks.read_text().splitlines() if line]

    def assert_refused(self, message):
        before = {p.name: p.read_bytes() for p in self.destination.iterdir()}
        result = self.run_script()
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(message, result.stderr)
        self.assertEqual({p.name: p.read_bytes() for p in self.destination.iterdir()}, before)
        return result

    def test_linux_arm64_aliases_download_all_helpers(self):
        self.archive()
        for arch in ("aarch64", "arm64"):
            with self.subTest(arch=arch):
                self.env["TEST_ARCH"] = arch
                result = self.run_script()
                self.assertEqual(result.returncode, 0, result.stderr)
                for name in BINARIES:
                    self.assertIn(b"fixture v1.2.3", (self.destination / name).read_bytes())
                    self.assertTrue(os.access(self.destination / name, os.X_OK))
                self.assertEqual((self.destination / "keep.txt").read_bytes(), b"user file")
                self.assertTrue(self.urls()[-1].endswith("box-v1.2.3-linux-arm64.tar.gz"))
                self.assertIn("(Linux ARM64)", result.stderr)
                self.assertNotIn("unknown", result.stderr)
                self.assertNotIn("EXPERIMENTAL_X86_SUPPORT", result.stderr)

    def test_linux_x86_64_aliases_download_without_a_runtime_opt_in(self):
        self.env.pop("EXPERIMENTAL_X86_SUPPORT", None)
        for version in ("v1.2.3", "v9.9.9"):
            program = ("#!/bin/sh\n"
                       '[ "$1" = --version ] || exit 90\n'
                       '[ "${EXPERIMENTAL_X86_SUPPORT+x}" != x ] || exit 91\n'
                       f"printf '%s\\n' 'fixture {version} box x86_64'\n").encode()
            self.archive(version=version, triple="linux-x86_64", box_program=program)
        for client in ("curl", "wget"):
            if client == "wget":
                (self.tools / "curl").unlink()
            for arch in ("x86_64", "amd64"):
                for selection, version in (("pinned", "v1.2.3"), ("latest", "v9.9.9")):
                    with self.subTest(client=client, arch=arch, selection=selection):
                        self.env.update(TEST_ARCH=arch, BOX_VERSION=version if selection == "pinned" else "")
                        self.requests.write_text("")
                        result = self.run_script()
                        self.assertEqual(result.returncode, 0, result.stderr)
                        for name in BINARIES:
                            executable = self.destination / name
                            self.assertIn(f"fixture {version} {name}".encode(), executable.read_bytes())
                            self.assertFalse(executable.is_symlink())
                            self.assertTrue(os.access(executable, os.X_OK))
                        self.assertEqual((self.destination / "keep.txt").read_bytes(), b"user file")
                        base = f"https://github.com/example/box/releases/download/{version}"
                        expected = [f"{base}/SHA256SUMS.txt", f"{base}/box-{version}-linux-x86_64.tar.gz"]
                        if selection == "latest":
                            expected.insert(0, "https://github.com/example/box/releases/latest")
                        self.assertEqual(self.urls(), expected)
                        self.assertIn(f"fixture {version} box x86_64", result.stdout)
                        self.assertIn("(Linux x86-64)", result.stderr)
                        self.assertNotIn("EXPERIMENTAL_X86_SUPPORT", result.stderr)
                        self.assertNotIn("experimental", result.stderr.lower())
                        self.assertIn(
                            f"{self.destination}/box run --config ./box.toml",
                            result.stderr,
                        )

    def test_linux_x86_64_refuses_arm_only_releases_before_archive_fetch(self):
        for client in ("curl", "wget"):
            if client == "wget":
                (self.tools / "curl").unlink()
            for triple in ("linux-arm64", "aarch64-unknown-linux-gnu"):
                with self.subTest(client=client, triple=triple):
                    self.archive(triple=triple)
                    self.env["TEST_ARCH"] = "x86_64"
                    self.requests.write_text("")
                    result = self.assert_refused("no SHA256SUMS.txt entry for box-v1.2.3-linux-x86_64.tar.gz")
                    self.assertIn("Check whether this release includes Linux x86-64", result.stderr)
                    self.assertEqual(self.urls(), [
                        "https://github.com/example/box/releases/download/v1.2.3/SHA256SUMS.txt",
                    ])

    def test_invalid_x86_64_archive_never_falls_back_to_arm(self):
        for client in ("curl", "wget"):
            if client == "wget":
                (self.tools / "curl").unlink()
            for failure in ("missing", "corrupt"):
                with self.subTest(client=client, failure=failure):
                    arm, _legacy = self.both_linux_names()
                    sums = arm.parent / "SHA256SUMS.txt"
                    arm_entries = sums.read_text()
                    x86 = self.archive(triple="linux-x86_64")
                    sums.write_text(sums.read_text() + arm_entries)
                    if failure == "missing":
                        x86.unlink()
                    else:
                        x86.write_bytes(b"corrupt")
                    self.env["TEST_ARCH"] = "x86_64"
                    self.requests.write_text("")
                    self.assert_refused("could not download" if failure == "missing" else "checksum mismatch")
                    self.assertEqual(self.urls(), [
                        "https://github.com/example/box/releases/download/v1.2.3/SHA256SUMS.txt",
                        "https://github.com/example/box/releases/download/v1.2.3/box-v1.2.3-linux-x86_64.tar.gz",
                    ])

    def test_legacy_linux_archive_uses_the_same_release_checksum(self):
        asset = self.archive(triple="aarch64-unknown-linux-gnu")
        result = self.run_script()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.urls(), [
            "https://github.com/example/box/releases/download/v1.2.3/SHA256SUMS.txt",
            f"https://github.com/example/box/releases/download/v1.2.3/{asset.name}",
        ])
        self.assertIn("(Linux ARM64)", result.stderr)

    def both_linux_names(self):
        legacy = self.archive(triple="aarch64-unknown-linux-gnu")
        legacy_entry = (legacy.parent / "SHA256SUMS.txt").read_text()
        current = self.archive()
        sums = current.parent / "SHA256SUMS.txt"
        sums.write_text(sums.read_text() + legacy_entry)
        return current, legacy

    def test_friendly_name_wins_when_both_are_listed(self):
        current, legacy = self.both_linux_names()
        result = self.run_script()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(self.urls()[-1].endswith(current.name))
        self.assertFalse(any(url.endswith(legacy.name) for url in self.urls()))

    def test_invalid_preferred_archive_never_falls_back_to_legacy(self):
        for failure in ("missing", "corrupt"):
            with self.subTest(failure=failure):
                current, legacy = self.both_linux_names()
                if failure == "missing":
                    current.unlink()
                else:
                    current.write_bytes(b"corrupt")
                self.requests.write_text("")
                self.assert_refused("could not download" if failure == "missing" else "checksum mismatch")
                self.assertFalse(any(url.endswith(legacy.name) for url in self.urls()))

    def test_macos_bundle_and_helper_links_survive(self):
        self.archive(triple="aarch64-apple-darwin", mac_bundle=True)
        self.env.update(TEST_OS="Darwin", TEST_ARCH="arm64")
        result = self.run_script()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.destination / "box").read_bytes(), MACOS_LAUNCHER)
        self.assertFalse((self.destination / "box").is_symlink())
        self.assertIn("fixture v1.2.3 box", result.stdout)
        for name in BINARIES[1:]:
            self.assertTrue((self.destination / name).is_symlink())
            self.assertEqual(os.readlink(self.destination / name), "Box.app/Contents/MacOS/" + name)
            self.assertIn(b"fixture v1.2.3", (self.destination / name).read_bytes())
        self.assertEqual((self.destination / "Box.app/Contents/embedded.provisionprofile").read_bytes(),
                         b"fixture profile")
        self.assertIn("aarch64-apple-darwin.tar.gz", self.urls()[-1])
        self.assertIn("(macOS ARM64)", result.stderr)
        self.assertIn("Apple signature verified.", result.stderr)
        self.assertNotIn("EXPERIMENTAL_X86_SUPPORT", result.stderr)
        verified = [c["target"] for c in self.checks() if c["tool"] == "codesign" and c["action"] == "verify"]
        self.assertEqual(verified, ["Box.app", "strands-box-sock-alias", "strands-box-contain-trampoline"])
        gatekeeper = [(c["target"], c["type"]) for c in self.checks() if c["tool"] == "spctl"]
        self.assertEqual(gatekeeper, [
            ("Box.app", "execute"),
            ("strands-box-sock-alias", "install"),
            ("strands-box-contain-trampoline", "install"),
        ])

    def test_macos_legacy_flat_release_refused_by_default_with_override_hint(self):
        self.archive(version="v0.1.0", triple="aarch64-apple-darwin", mac_bundle=False)
        self.env.update(TEST_OS="Darwin", TEST_ARCH="arm64", BOX_VERSION="v0.1.0")
        self.assert_refused("box-v0.1.0-aarch64-apple-darwin.tar.gz predates signed macOS releases; set BOX_ALLOW_UNSIGNED=1 to download it")
        self.assertEqual(self.checks(), [])

    def test_macos_legacy_flat_release_allowed_with_allow_unsigned(self):
        self.archive(version="v0.1.0", triple="aarch64-apple-darwin", mac_bundle=False)
        (self.tools / "codesign").unlink()
        (self.tools / "spctl").unlink()
        self.env.update(TEST_OS="Darwin", TEST_ARCH="arm64", BOX_VERSION="v0.1.0", BOX_ALLOW_UNSIGNED="1")
        result = self.run_script()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Allowing unsigned release; Apple signature and Gatekeeper checks are skipped.", result.stderr)
        self.assertEqual(self.checks(), [])
        for name in BINARIES:
            self.assertIn(f"fixture v0.1.0 {name}".encode(), (self.destination / name).read_bytes())
            self.assertFalse((self.destination / name).is_symlink())
            self.assertTrue(os.access(self.destination / name, os.X_OK))

    def test_constants_and_launcher_match_install_and_release_scripts(self):
        download_text = SCRIPT.read_text()
        install_text = INSTALL_SCRIPT.read_text()
        release_text = MACOS_RELEASE_SCRIPT.read_text()
        dl_team = re.search(r"^readonly BOX_TEAM_ID='([^']+)'$", download_text, re.MULTILINE)
        inst_team = re.search(r"^readonly BOX_TEAM_ID='([^']+)'$", install_text, re.MULTILINE)
        self.assertIsNotNone(dl_team)
        self.assertIsNotNone(inst_team)
        self.assertEqual(dl_team.group(1), inst_team.group(1))
        self.assertEqual(dl_team.group(1), TEAM)

        dl_id = re.search(r"^readonly BOX_IDENTIFIER='([^']+)'$", download_text, re.MULTILINE)
        rel_id = re.search(r'^IDENTIFIER = "([^"]+)"$', release_text, re.MULTILINE)
        self.assertIsNotNone(dl_id)
        self.assertIsNotNone(rel_id)
        self.assertEqual(dl_id.group(1), rel_id.group(1))
        self.assertEqual(dl_id.group(1), IDENTIFIER)

        dl_launcher = re.search(
            r"<<'BOX_CORE_LAUNCHER'\n(.*?)^BOX_CORE_LAUNCHER$",
            download_text,
            re.MULTILINE | re.DOTALL,
        )
        rel_launcher = re.search(r"^LAUNCHER = '''(.*?)'''$", release_text, re.MULTILINE | re.DOTALL)
        self.assertIsNotNone(dl_launcher)
        self.assertIsNotNone(rel_launcher)
        self.assertEqual(dl_launcher.group(1).encode(), rel_launcher.group(1).encode())
        self.assertEqual(dl_launcher.group(1).encode(), MACOS_LAUNCHER)

    def test_macos_rejects_bad_signatures_and_gatekeeper_failures_without_touching_destination(self):
        self.archive(triple="aarch64-apple-darwin", mac_bundle=True)
        cases = (
            ("display-error", {"TEST_BAD_SIGNATURE": "1"}, "cannot read signing identity: Box.app"),
            ("wrong-team", {"TEST_TEAM": "WRONGTEAM1"}, "unexpected publisher or signing options: Box.app"),
            ("wrong-identifier", {"TEST_IDENTIFIER": "com.example.other"}, "unexpected publisher or signing options: Box.app"),
            ("adhoc", {"TEST_ADHOC": "1"}, "unexpected publisher or signing options: Box.app"),
            ("no-runtime", {"TEST_NO_RUNTIME": "1"}, "unexpected publisher or signing options: Box.app"),
            ("verify-failed", {"TEST_BAD_VERIFY": "1"}, "signature verification failed: Box.app"),
            ("gatekeeper-failed", {"TEST_BAD_GATEKEEPER": "1"}, "Gatekeeper assessment failed: Box.app"),
        )
        for label, overrides, expected in cases:
            with self.subTest(case=label):
                saved = dict(self.env)
                try:
                    self.env.update(TEST_OS="Darwin", TEST_ARCH="arm64", **overrides)
                    self.assert_refused(expected)
                finally:
                    self.env = saved

    def test_macos_allow_unsigned_skips_apple_checks_and_logs_warning(self):
        self.archive(triple="aarch64-apple-darwin", mac_bundle=True)
        (self.tools / "codesign").unlink()
        (self.tools / "spctl").unlink()
        self.env.update(TEST_OS="Darwin", TEST_ARCH="arm64", BOX_ALLOW_UNSIGNED="1")
        result = self.run_script()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Allowing unsigned release; Apple signature and Gatekeeper checks are skipped.", result.stderr)
        self.assertEqual(self.checks(), [])
        self.assertIn(b"fixture v1.2.3", (self.destination / "Box.app/Contents/MacOS/box").read_bytes())

    def test_invalid_allow_unsigned_is_refused_before_downloading(self):
        self.archive(triple="aarch64-apple-darwin", mac_bundle=True)
        for value in ("", "yes", "2"):
            with self.subTest(value=value):
                self.env.update(TEST_OS="Darwin", TEST_ARCH="arm64", BOX_ALLOW_UNSIGNED=value)
                self.requests.write_text("")
                self.assert_refused("BOX_ALLOW_UNSIGNED must be 0 or 1")
                self.assertEqual(self.urls(), [])

    def test_macos_missing_verification_tools_refuse_before_downloading(self):
        self.archive(triple="aarch64-apple-darwin", mac_bundle=True)
        for tool in ("readlink", "cmp", "codesign", "spctl"):
            with self.subTest(tool=tool):
                path = self.tools / tool
                is_link = path.is_symlink()
                target = os.readlink(path) if is_link else None
                backup = None if is_link else path.read_text()
                path.unlink()
                try:
                    self.env.update(TEST_OS="Darwin", TEST_ARCH="arm64")
                    self.requests.write_text("")
                    self.assert_refused(f"required command not found: {tool}")
                    self.assertEqual(self.urls(), [])
                finally:
                    if is_link:
                        path.symlink_to(target)
                    else:
                        path.write_text(backup)
                        path.chmod(0o755)

    def test_macos_bundle_missing_binary_preserves_destination(self):
        self.archive(triple="aarch64-apple-darwin", mac_bundle=True, omit=("Box.app/Contents/MacOS/box",))
        self.env.update(TEST_OS="Darwin", TEST_ARCH="arm64")
        self.assert_refused("Box.app/Contents/MacOS/box")

    def test_linux_does_not_require_apple_tools(self):
        self.archive()
        (self.tools / "codesign").unlink()
        (self.tools / "spctl").unlink()
        result = self.run_script()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.checks(), [])
        self.assertNotIn("Apple", result.stderr)

    def test_unsupported_platforms_do_not_download(self):
        for system, arch in (("Linux", "i686"), ("Darwin", "x86_64"), ("FreeBSD", "aarch64")):
            with self.subTest(system=system, arch=arch):
                self.env.update(TEST_OS=system, TEST_ARCH=arch)
                self.assert_refused("unsupported platform")
                self.assertEqual(self.urls(), [])

    def test_explicit_version_does_not_resolve_latest(self):
        self.archive()
        self.archive(version="v9.9.9")
        result = self.run_script()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(all("/download/v1.2.3/" in url for url in self.urls()))
        self.assertIn(b"fixture v1.2.3", (self.destination / "box").read_bytes())

    def test_latest_resolves_once_and_uses_that_version(self):
        self.archive(version="v9.9.9")
        self.env.pop("BOX_VERSION")
        result = self.run_script()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.urls()[0], "https://github.com/example/box/releases/latest")
        self.assertEqual(len(self.urls()), 3)
        self.assertTrue(all("/download/v9.9.9/" in url for url in self.urls()[1:]))
        self.assertIn(b"fixture v9.9.9", (self.destination / "box").read_bytes())

    def test_missing_release_gives_release_and_version_guidance(self):
        result = self.assert_refused("failed to download SHA256SUMS.txt")
        self.assertIn("https://github.com/example/box/releases/tag/v1.2.3", result.stderr)
        self.assertIn("BOX_VERSION=vX.Y.Z", result.stderr)
        self.assertEqual(self.urls(), [
            "https://github.com/example/box/releases/download/v1.2.3/SHA256SUMS.txt",
        ])

    def test_missing_asset_gives_release_and_version_guidance(self):
        self.archive().unlink()
        result = self.assert_refused("could not download")
        self.assertIn("https://github.com/example/box/releases/tag/v1.2.3", result.stderr)
        self.assertIn("BOX_VERSION=", result.stderr)

    def test_missing_checksum_file(self):
        asset = self.archive()
        (asset.parent / "SHA256SUMS.txt").unlink()
        self.assert_refused("failed to download SHA256SUMS.txt")

    def test_checksum_missing_entry(self):
        asset = self.archive()
        (asset.parent / "SHA256SUMS.txt").write_text("0" * 64 + "  another.tar.gz\n")
        self.assert_refused("no SHA256SUMS.txt entry")

    def test_checksum_mismatch_refuses_before_unpacking(self):
        asset = self.archive()
        asset.write_bytes(b"corrupted bytes")
        self.assert_refused("checksum mismatch")

    def test_checksum_binary_marker_is_accepted(self):
        self.archive(marker="*")
        result = self.run_script()
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_missing_each_executable_preserves_destination(self):
        for name in BINARIES:
            with self.subTest(name=name):
                self.archive(omit=(name,))
                self.assert_refused("executable")

    def test_non_executable_payload_preserves_destination(self):
        for name in BINARIES:
            with self.subTest(name=name):
                self.archive(non_executable=(name,))
                self.assert_refused("executable")

    @unittest.skipIf(os.geteuid() == 0, "root bypasses owner execute permissions")
    def test_linux_helpers_must_be_executable_by_current_user(self):
        for name in BINARIES[1:]:
            with self.subTest(name=name):
                self.archive(modes={name: 0o641})
                self.assert_refused("regular executable")

    def test_linux_symlinks_cannot_substitute_for_executables(self):
        for name in BINARIES:
            with self.subTest(name=name):
                self.archive(symlink=name)
                self.assert_refused("regular executable")

    def test_checksum_valid_malformed_archive_preserves_destination(self):
        asset = self.archive()
        asset.write_bytes(b"not a gzip archive")
        digest = hashlib.sha256(asset.read_bytes()).hexdigest()
        (asset.parent / "SHA256SUMS.txt").write_text(f"{digest}  {asset.name}\n")
        self.assert_refused("could not unpack")

    def test_extraction_failure_after_writing_a_file_preserves_destination(self):
        self.archive()
        (self.tools / "tar").unlink()
        (self.tools / "tar").write_text(
            '#!/bin/sh\nprintf partial > "$2/box"\nexit 1\n'
        )
        (self.tools / "tar").chmod(0o755)
        self.assert_refused("could not unpack")

    def test_failed_validation_does_not_create_destination(self):
        self.archive(omit=(BINARIES[1],))
        destination = self.root / "new destination"
        self.env["BOX_DOWNLOAD_DIR"] = str(destination)
        self.assert_refused("regular executable")
        self.assertFalse(destination.exists())

    @unittest.skipIf(os.geteuid() == 0, "root bypasses parent write permissions")
    def test_writable_destination_with_read_only_parent(self):
        self.archive()
        self.requests.touch()
        self.root.chmod(0o555)
        try:
            result = self.run_script()
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("Downloaded box", result.stderr)
        finally:
            self.root.chmod(0o755)

    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux mount test")
    def test_noexec_symlink_destination_preserves_existing_files(self):
        self.archive()
        alias = self.root / "destination alias"
        alias.symlink_to(self.destination, target_is_directory=True)
        self.env["BOX_DOWNLOAD_DIR"] = str(alias)
        before = {p.name: p.read_bytes() for p in self.destination.iterdir()}
        result = self.run_script(noexec_destination=True)
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn("Downloaded box", result.stderr)
        self.assertEqual({p.name: p.read_bytes() for p in self.destination.iterdir()}, before)

    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux mount test")
    def test_noexec_download_storage_allows_valid_packages(self):
        for system, triple in (("Linux", "linux-arm64"),
                               ("Darwin", "aarch64-apple-darwin")):
            with self.subTest(platform=system):
                self.archive(triple=triple, mac_bundle=system == "Darwin")
                self.env["TEST_OS"] = system
                result = self.run_script(noexec_tmp=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("Downloaded box", result.stderr)

    def test_linux_loader_failure_preserves_destination_and_is_visible(self):
        self.archive(box_program=b"#!/bin/sh\necho 'GLIBC_2.34 not found' >&2\nexit 127\n")
        result = self.assert_refused("GLIBC_2.34 not found")
        self.assertIn("glibc 2.34", result.stderr)
        self.assertNotIn("Downloaded box", result.stderr)

    def test_linux_preflight_failure_does_not_create_destination(self):
        self.archive(box_program=b"#!/bin/sh\necho 'libgcc_s.so.1 missing' >&2\nexit 127\n")
        destination = self.root / "missing parent" / "new destination"
        self.env["BOX_DOWNLOAD_DIR"] = str(destination)
        self.assert_refused("libgcc_s.so.1 missing")
        self.assertFalse(destination.exists())
        self.assertEqual(list(destination.parent.glob(".box-download.*")), [])

    def test_linux_final_execution_failure_does_not_report_success(self):
        self.archive(box_program=b'''#!/bin/sh
case "$0" in
    */.box-download.*/box) exit 0 ;;
    *) echo 'destination execution refused' >&2; exit 126 ;;
esac
''')
        result = self.run_script()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("destination execution refused", result.stderr)
        self.assertIn("Destination files have been extracted", result.stderr)
        self.assertNotIn("Downloaded box", result.stderr)

    def test_signals_stop_without_changing_destination(self):
        self.archive()
        for name, status in (("SIGHUP", 129), ("SIGINT", 130), ("SIGTERM", 143)):
            with self.subTest(signal=name):
                self.env["TEST_SIGNAL"] = name
                result = self.assert_refused("")
                self.assertEqual(result.returncode, status, result.stderr)
                self.assertEqual(self.urls(), [])

    def test_wget_latest_and_shasum_fallback(self):
        self.archive(version="v9.9.9")
        (self.tools / "curl").unlink()
        if (self.tools / "sha256sum").exists():
            (self.tools / "sha256sum").unlink()
        self.env.pop("BOX_VERSION")
        result = self.run_script()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(b"fixture v9.9.9", (self.destination / "box").read_bytes())


if __name__ == "__main__":
    unittest.main()
