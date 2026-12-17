"""Execute native signing and verification workflow commands with controlled services."""

import json
import os
import re
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest

import test_distribution as distribution
import test_experimental_package as experimental
import test_release_source_cli as release_source


class NativeSigningWorkflow(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="native-release-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.capture = self.root / "calls.jsonl"
        self.profiles = self.root / "profiles.jsonl"
        self.tools = self.root / "tools"
        self.tools.mkdir()
        self.runner = self.root / "runner"
        self.runner.mkdir()
        self.context = {
            "inputs.version": "0.2.1",
            "inputs.tag": "v0.2.1",
            "inputs.sha": "a" * 40,
            "inputs.native_filesystem_policy": "true",
            "vars.BOX_TEST_INSTALLATION_ID": "",
        }
        self.recorder = f"""#!{sys.executable}
import json, os, pathlib, sys
with pathlib.Path({str(self.capture)!r}).open("a") as output:
    print(json.dumps(sys.argv[1:]), file=output)
with pathlib.Path({str(self.profiles)!r}).open("a") as output:
    print(json.dumps(os.environ.get("CD_SIGNER_PROFILE_NAME")), file=output)
if sys.argv[1] == "scripts/install-native-macos-package.py":
    if os.environ.get("TEST_INSTALL_FAILURE"): sys.exit(7)
    print("/var/tmp/installed-native/release")
"""
        distribution.executable(self.tools / "python3", self.recorder)
        interpreter = self.runner / "signing-venv/bin/python"
        interpreter.parent.mkdir(parents=True)
        distribution.executable(interpreter, self.recorder)

    def execute(self, step, *, native=True, prefix=None, extra_environment=None):
        self.context["inputs.native_filesystem_policy"] = str(native).lower()
        environment = (experimental.workflow_environment(step, self.context)
                       if "        env:" in experimental.workflow_step(step) else os.environ.copy())
        environment.update(
            PATH=f"{self.tools}:{os.environ['PATH']}", RUNNER_TEMP=str(self.runner),
            CD_SIGNER_PROFILE_NAME="Box CLI distribution", NOTARY_CREDENTIAL_SECRET="test-reference")
        environment.update(extra_environment or {})
        command = release_source.workflow_command(step)
        if step == "Verify the package and run a box with it":
            installed = self.root / "installed-cli"
            installed.mkdir(exist_ok=True)
            command = command.replace("/Library/Strands/Box/cli", str(installed))
        if prefix:
            command = command.split(prefix, 1)[0]
        result = subprocess.run(["bash", "-c", command], cwd=self.root, env=environment,
                                capture_output=True, text=True, timeout=20)
        calls = [json.loads(line) for line in self.capture.read_text().splitlines()] if self.capture.exists() else []
        return result, calls

    def test_native_host_refuses_old_or_unreadable_versions(self):
        distribution.executable(self.tools / "python3", f"#!/bin/sh\nexec {sys.executable} \"$@\"\n")
        for os_version, sdk_version, succeeds in (("27.0", "27.1", True), ("26.3", "27.0", False),
                                                   ("27.0", "26.4", False), ("invalid", "27.0", False)):
            with self.subTest(os=os_version, sdk=sdk_version):
                distribution.executable(self.tools / "sw_vers", f"#!/bin/sh\nprintf '%s\\n' '{os_version}'\n")
                distribution.executable(self.tools / "xcrun", f"#!/bin/sh\nprintf '%s\\n' '{sdk_version}'\n")
                result, _ = self.execute("Check the native macOS host")
                self.assertEqual(result.returncode == 0, succeeds, result.stdout + result.stderr)
                if not succeeds:
                    self.assertIn("requires", result.stderr)

    def workflow_value(self, job, section, key, context):
        lines = release_source.CLI_WORKFLOW.read_text().splitlines()
        start = lines.index(f"  {job}:") + 1
        end = next((i for i in range(start, len(lines))
                    if re.match(r"^  [a-z][a-z-]*:$", lines[i])), len(lines))
        block = lines[start:end]
        start = block.index(f"    {section}:") + 1
        end = next((i for i in range(start, len(block))
                    if block[i].startswith("    ") and not block[i].startswith("      ")), len(block))
        value = next(line.removeprefix(f"      {key}: ") for line in block[start:end]
                     if line.startswith(f"      {key}: "))
        match = re.fullmatch(r"\$\{\{\s*([^{}]+?)\s*\}\}", value)
        self.assertIsNotNone(match, value)
        return context.get(match[1].strip(), "")

    def assert_profile_reaches_signing_and_verification(self, context):
        expected = context["vars.CD_SIGNER_PROFILE_NAME"]
        signing = self.workflow_value("sign-macos", "env", "CD_SIGNER_PROFILE_NAME", context)
        result, _ = self.execute("Check native signing configuration",
                                 extra_environment={"CD_SIGNER_PROFILE_NAME": signing})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        result, _ = self.execute("Sign and notarize the executables",
                                 extra_environment={"CD_SIGNER_PROFILE_NAME": signing})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(json.loads(self.profiles.read_text().splitlines()[-1]), expected)
        context = {"needs.sign-macos.outputs.cli_profile_name":
                   self.workflow_value("sign-macos", "outputs", "cli_profile_name", context)}
        verification = self.workflow_value("verify-macos", "env", "CD_SIGNER_PROFILE_NAME", context)
        (self.root / "signed").mkdir()
        with tarfile.open(self.root / "signed/box-cli-v0.2.1-aarch64-apple-darwin.tar.gz", "w:gz"):
            pass
        result, _ = self.execute("Verify the package and run a box with it",
                                 prefix='"$package/box" --version',
                                 extra_environment={"CD_SIGNER_PROFILE_NAME": verification})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(json.loads(self.profiles.read_text().splitlines()[-1]), expected)

    def test_shared_profile_setting_reaches_signing_and_verification(self):
        self.assert_profile_reaches_signing_and_verification(
            {"vars.CD_SIGNER_PROFILE_NAME": "Shared Box distribution"})

    def test_legacy_profile_setting_cannot_override_the_shared_profile(self):
        self.assert_profile_reaches_signing_and_verification(
            {"vars.CD_SIGNER_PROFILE_NAME": "Shared Box distribution",
             "vars.CD_SIGNER_CLI_PROFILE_NAME": "Different legacy CLI profile"})

    def test_native_signing_requires_the_shared_profile_even_with_a_legacy_setting(self):
        profile = self.workflow_value("sign-macos", "env", "CD_SIGNER_PROFILE_NAME",
                                      {"vars.CD_SIGNER_PROFILE_NAME": "",
                                       "vars.CD_SIGNER_CLI_PROFILE_NAME": "Legacy CLI profile"})
        result, calls = self.execute("Check native signing configuration",
                                     extra_environment={"CD_SIGNER_PROFILE_NAME": profile})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("CD_SIGNER_PROFILE_NAME", result.stderr + result.stdout)
        self.assertEqual(calls, [])

    def test_native_signing_passes_the_archive_bound_build_record(self):
        result, calls = self.execute("Sign and notarize the executables")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(len(calls), 1)
        self.assertIn("--native-filesystem-policy", calls[0])
        self.assertEqual(calls[0][calls[0].index("--installer-output") + 1],
                         "signed/box-cli-v0.2.1-aarch64-apple-darwin.pkg")
        self.assertEqual(calls[0][calls[0].index("--build-metadata") + 1],
                         "unsigned-features/native-filesystem-policy.json")
        self.assertEqual(calls[0][calls[0].index("--source-sha") + 1], "a" * 40)

    def test_baseline_signing_does_not_request_native_authorization(self):
        for version in ("0.6.1", "2.1.3-preview.4"):
            with self.subTest(version=version):
                tag = f"v{version}"
                self.context.update({"inputs.version": version, "inputs.tag": tag})
                result, calls = self.execute("Sign and notarize the executables", native=False)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                args = calls[-1]
                self.assertNotIn("--native-filesystem-policy", args)
                self.assertNotIn("--build-metadata", args)
                self.assertEqual(args[args.index("--version") + 1], version)
                self.assertEqual(args[args.index("--installer-output") + 1],
                                 f"signed/box-cli-{tag}-aarch64-apple-darwin.pkg")

    def test_native_verification_receives_signed_archive_receipt_and_source(self):
        (self.root / "signed").mkdir()
        archive = self.root / "signed/box-cli-v0.2.1-aarch64-apple-darwin.tar.gz"
        with tarfile.open(archive, "w:gz"):
            pass
        result, calls = self.execute("Verify the package and run a box with it",
                                     prefix='"$package/box" --version')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(len(calls), 1)
        self.assertIn("--native-filesystem-policy", calls[0])
        expected = {"--package": str((self.root / "installed-cli").resolve()),
                    "--receipt": "native-receipt/receipt.json", "--archive": str(archive.relative_to(self.root)),
                    "--source-sha": "a" * 40}
        for argument, value in expected.items():
            self.assertEqual(calls[0][calls[0].index(argument) + 1], value)

    def test_native_runtime_gate_executes_the_installed_candidate_and_unsigned_control(self):
        (self.root / "unsigned-control").mkdir()
        archive = self.root / "unsigned-control/box-cli-v0.2.1-aarch64-apple-darwin.tar.gz"
        with tarfile.open(archive, "w:gz"):
            pass
        result, calls = self.execute("Check native filesystem policy in the signed package")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(len(calls), 2)
        self.assertEqual(calls[0][0], "scripts/install-native-macos-package.py")
        for argument, value in {"--package": str(self.runner / "box-package"),
                                "--archive": "signed/box-cli-v0.2.1-aarch64-apple-darwin.tar.gz",
                                "--receipt": "native-receipt/receipt.json", "--source-sha": "a" * 40,
                                "--evidence": str(self.runner / "package-verification/install")}.items():
            self.assertEqual(calls[0][calls[0].index(argument) + 1], value)
        self.assertEqual(calls[1][0], "scripts/check-native-macos-package.py")
        for argument, value in {"--package": "/var/tmp/installed-native/release",
                                "--unsigned-package": str(self.runner / "unsigned-package"),
                                "--evidence": str(self.runner / "package-verification/native")}.items():
            self.assertEqual(calls[1][calls[1].index(argument) + 1], value)
        self.assertIn("if: inputs.native_filesystem_policy == true",
                      "\n".join(experimental.workflow_step("Check native filesystem policy in the signed package")))

    def test_installer_failure_prevents_native_runtime_checks(self):
        (self.root / "unsigned-control").mkdir()
        with tarfile.open(self.root / "unsigned-control/box-cli-v0.2.1-aarch64-apple-darwin.tar.gz", "w:gz"):
            pass
        result, calls = self.execute("Check native filesystem policy in the signed package",
                                     extra_environment={"TEST_INSTALL_FAILURE": "1"})
        self.assertEqual(result.returncode, 7, result.stdout + result.stderr)
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0][0], "scripts/install-native-macos-package.py")

    def test_installer_runs_only_after_signed_package_verification(self):
        workflow = release_source.CLI_WORKFLOW.read_text()
        self.assertLess(workflow.index("- name: Verify the package and run a box with it"),
                        workflow.index("- name: Check native filesystem policy in the signed package"))
        verification = release_source.workflow_command("Verify the package and run a box with it")
        self.assertNotIn("install-native-macos-package.py", verification)


class NativeBaselineWorkflow(unittest.TestCase):
    def run_probe(self, behavior):
        temporary = tempfile.TemporaryDirectory(prefix="native-baseline-")
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        tools = root / "tools"
        tools.mkdir()
        runner = root / "runner"
        profile = runner / "home/.strands/box/profiles/probe/profile.toml"
        profile.parent.mkdir(parents=True)
        profile.write_text('[agent]\ncommand = ["/bin/bash", "--noprofile", "--norc"]\n')
        (runner / "package-verification").mkdir()
        binary = runner / "box-package/box"
        binary.parent.mkdir()
        calls = root / "calls.jsonl"
        distribution.executable(tools / "python3", f'#!/bin/sh\nexec {sys.executable} "$@"\n')
        distribution.executable(tools / "sw_vers", '#!/bin/sh\nprintf "15.7\\n"\n')
        distribution.executable(binary, f"""#!{sys.executable}
import json, os, pathlib, subprocess, sys, tomllib
profile = pathlib.Path(os.environ["HOME"]) / ".strands/box/profiles/probe/profile.toml"
selected = tomllib.loads(profile.read_text()).get("experimental-features", {{}}).get("native-filesystem-policy")
with pathlib.Path({str(calls)!r}).open("a") as output:
    print(json.dumps({{"selection": selected, "argv": sys.argv, "cwd": os.getcwd()}}), file=output)
behavior = {behavior!r}
if selected is True:
    if behavior == "native-success":
        print("native filesystem policy requires macOS 27 or later", file=sys.stderr)
        sys.exit(0)
    if behavior == "native-workload":
        pathlib.Path("native-started.txt").write_text("unexpected")
    message = ("unrelated startup error" if behavior == "wrong-refusal" else
               "native filesystem policy requires macOS 27 or later")
    print(message, file=sys.stderr)
    sys.exit(1)
if behavior == "missing-off-operation":
    sys.exit(0)
sys.exit(subprocess.run(["/bin/bash", *sys.argv[4:]], check=False).returncode)
""")
        environment = dict(os.environ, PATH=f"{tools}:{os.environ['PATH']}", RUNNER_TEMP=str(runner))
        command = release_source.workflow_command("Check native selection on the macOS baseline")
        result = subprocess.run(["bash", "-c", command], cwd=root, env=environment,
                                capture_output=True, text=True, timeout=20)
        observed = [json.loads(line) for line in calls.read_text().splitlines()] if calls.exists() else []
        return result, observed, runner

    def test_baseline_runs_explicit_off_then_refuses_native_before_the_workload(self):
        result, calls, runner = self.run_probe("correct")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual([call["selection"] for call in calls], [False, True])
        self.assertTrue(all(call["argv"][0] == str(runner / "box-package/box") for call in calls))
        self.assertEqual((runner / "home/baseline/proof.txt").read_text(), "baseline-off\n")
        self.assertFalse((runner / "home/baseline/native-started.txt").exists())

    def test_baseline_rejects_missing_operations_and_incorrect_native_refusals(self):
        for behavior in ("missing-off-operation", "native-success", "native-workload", "wrong-refusal"):
            with self.subTest(behavior=behavior):
                result, calls, runner = self.run_probe(behavior)
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                expected = [False] if behavior == "missing-off-operation" else [False, True]
                self.assertEqual([call["selection"] for call in calls], expected)
                if behavior == "native-workload":
                    self.assertTrue((runner / "home/baseline/native-started.txt").exists())
                else:
                    reason = {"missing-off-operation": "proof.txt", "native-success": "unexpectedly started",
                              "wrong-refusal": "unrelated startup error"}[behavior]
                    self.assertIn(reason, result.stdout + result.stderr)

    def test_both_macos_hosts_verify_the_same_signed_package_before_bundling(self):
        workflow = release_source.CLI_WORKFLOW.read_text()
        job = workflow.split("\n  verify-macos:\n", 1)[1].split("\n  bundle:\n", 1)[0]
        self.assertIn("    needs: sign-macos\n", job)
        self.assertIn("      fail-fast: false\n", job)
        self.assertIn("          - runner: macos-15\n            native_checks: false\n", job)
        self.assertIn("          - runner: ${{ inputs.native_filesystem_policy && 'xcode-27' || 'macos-latest' }}\n"
                      "            native_checks: true\n", job)
        self.assertIn("    runs-on: ${{ matrix.runner }}\n", job)
        self.assertEqual(experimental.step_mapping("Download the signed package", "with")["name"],
                         "cli-macos-signed-package")
        for step in ("Check the native macOS host", "Download the unsigned native macOS control",
                     "Check native filesystem policy in the signed package"):
            self.assertIn("        if: inputs.native_filesystem_policy == true && matrix.native_checks",
                          experimental.workflow_step(step))
        self.assertIn("        if: inputs.native_filesystem_policy == true && !matrix.native_checks",
                      experimental.workflow_step("Check native selection on the macOS baseline"))
        self.assertEqual(experimental.step_mapping("Retain package verification", "with")["name"],
                         "cli-macos-package-verification-${{ matrix.runner }}")
        shared = experimental.workflow_step("Verify the package and run a box with it")
        self.assertFalse(any(line.startswith("        if:") for line in shared),
                         "both hosts must verify and execute the signed package")
        bundle = workflow.split("\n  bundle:\n", 1)[1]
        bundle_condition = bundle.split("    if: >-\n", 1)[1].split("    runs-on:", 1)[0]
        self.assertIn("needs.verify-macos.result == 'success'", bundle_condition)


if __name__ == "__main__":
    unittest.main()
