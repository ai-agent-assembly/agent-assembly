#!/usr/bin/env python3
"""Self-tests for scripts/qa/b1/candidate_harness.py. Hermetic: build a fixture
release mirror (fake binaries), run the harness as a subprocess, assert on its
real exit code and JSON. Needs no candidate artifacts and no network.

Run: python3 -I scripts/tests/test_b1_candidate_harness.py
"""
from __future__ import annotations

import glob
import hashlib
import importlib.util
import io
import json
import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path
from unittest import TestCase, main, mock, skipUnless

ROOT = Path(__file__).resolve().parents[2]
HARNESS = ROOT / "scripts/qa/b1/candidate_harness.py"
CONTROL = ROOT / "scripts/qa/b1/fixtures/install-cli.pre-aaasm-6414.sh"
INSTALLER = ROOT / "scripts/install-cli.sh"
POLICY = ROOT / "policy-examples/low-risk.yaml"
VER = "v0.0.1-rc.8"
SHA = "a" * 40

_spec = importlib.util.spec_from_file_location("candidate_harness", HARNESS)
H = importlib.util.module_from_spec(_spec)
sys.modules["candidate_harness"] = H
_spec.loader.exec_module(H)

PY = sys.executable
_DEFAULT = object()
FIXTURE: dict = {}


def _git(root: Path, *args: str) -> str:
    p = subprocess.run(["/usr/bin/git", "-c", "user.email=t@t", "-c", "user.name=t", "-c", "commit.gpgsign=false",
                        "-C", str(root), *args], capture_output=True, text=True, check=True)
    return p.stdout.strip()


def setUpModule() -> None:
    """A throwaway git repo holding the files the harness ties to candidate_sha,
    so the tests do not depend on the real checkout's HEAD or cleanliness."""
    root = Path(tempfile.mkdtemp(prefix="b1-fixture-repo-"))
    for rel in ("scripts/install-cli.sh", "scripts/qa/b1/candidate_harness.py",
                "scripts/qa/b1_candidate_common.py", "scripts/qa/b1/fixtures/install-cli.pre-aaasm-6414.sh", "policy-examples/low-risk.yaml"):
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / rel, root / rel)
    _git(root, "init", "-q")
    _git(root, "add", "-A")
    _git(root, "commit", "-q", "-m", "candidate")
    first = _git(root, "rev-parse", "HEAD")
    _git(root, "commit", "-q", "--allow-empty", "-m", "later")
    FIXTURE.update(root=root, harness=root / "scripts/qa/b1/candidate_harness.py", sha=_git(root, "rev-parse", "HEAD"),
                   first=first)


def tearDownModule() -> None:
    shutil.rmtree(FIXTURE["root"], ignore_errors=True)


FAKE_PLAIN = "#!/bin/sh\necho fake\n"


def banner(name: str, version: str, sha: str | None) -> str:
    """The `--version` text the real binaries print; sha defaults to the fixture candidate."""
    return f"{name} {version}\nbuild-sha: {FIXTURE['sha'] if sha is None else sha}\nbuild-identity-source: checkout\n"


FOREIGN_SHA = "f" * 40


def fake_proxy(version: str = VER.lstrip("v"), sha: str | None = None) -> str:
    return f"#!/bin/sh\ncat <<'EOF'\n{banner('aa-proxy', version, sha)}EOF\n"


def fake_aasm(version: str = VER.lstrip("v"), flaws: tuple[str, ...] = ()) -> str:
    """flaws: status_always_ok | status_notok | any_key | stop_noop | start_fails (break the documented start/status/stop path)."""
    return f"""#!{PY}
import os, subprocess, sys
a = sys.argv[1:]
if a == ["--version"]:
    print("aasm {version}"); sys.exit(0)
try:
    open(os.path.join(os.environ["HOME"], "events.log"), "a").write(" ".join(a) + "\\n")
except OSError:
    pass
dd = os.environ.get("AA_DATA_DIR", "/nonexistent"); pidf = os.path.join(dd, "gateway.pid")
def alive():
    try:
        os.kill(int(open(pidf).read().split()[0]), 0); return True
    except Exception:
        return False
FLAWS = {flaws!r}
home_dir = os.path.join(os.environ["HOME"], ".aasm"); spid = os.path.join(home_dir, "gateway.pid")
skey = os.path.join(home_dir, "key"); sport = os.path.join(home_dir, "port")
def sup():
    try:
        os.kill(int(open(spid).read().split()[0]), 0); return True
    except Exception:
        return False
if a[:1] == ["start"]:
    if "start_fails" in FLAWS:
        sys.exit(1)
    port = a[a.index("--port") + 1]
    api = os.path.join(os.path.dirname(os.path.realpath(__file__)), "aa-api-server")
    p = subprocess.Popen([api], start_new_session=True, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, env=dict(os.environ, AA_API_ADDR="127.0.0.1:" + port))
    os.makedirs(home_dir, exist_ok=True)
    open(spid, "w").write(f"{{p.pid}}\\n"); open(skey, "w").write(os.environ["AASM_API_KEY"]); open(sport, "w").write(port)
    sys.exit(0)
if a[:1] == ["status"]:
    if "status_always_ok" in FLAWS:
        print("  Health:    \u2713 ok"); sys.exit(0)
    if "status_notok" in FLAWS and os.path.exists(spid):
        print("  Health:    notok"); sys.exit(0)
    up = False
    if sup():
        import socket
        try:
            socket.create_connection(("127.0.0.1", int(open(sport).read())), timeout=0.5).close(); up = True
        except OSError:
            pass
    print("  Health:    \u2713 ok" if up else "  Health:    \u2717 unreachable"); sys.exit(0 if up else 1)
if a[:2] in (["agent", "list"], ["topology", "overview"]):
    if not sup():
        sys.exit(1)
    if "any_key" not in FLAWS and os.environ["AASM_API_KEY"] != open(skey).read():
        sys.stderr.write("error: unauthorized\\n"); sys.exit(1)
    print("No agents found."); sys.exit(0)
if a[:1] == ["stop"]:
    if "stop_noop" in FLAWS:
        sys.exit(0)
    if sup():
        os.kill(int(open(spid).read().split()[0]), 15)
    if os.path.exists(spid):
        os.remove(spid)
    sys.exit(0)
if a[:2] == ["gateway", "start"]:
    pol = a[a.index("--policy") + 1]; listen = a[a.index("--listen") + 1]
    gw = os.path.join(os.path.dirname(os.path.realpath(__file__)), "aa-gateway")
    p = subprocess.Popen([gw, "--policy", pol, "--listen", listen], start_new_session=True,
                         stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    os.makedirs(dd, exist_ok=True); open(pidf, "w").write(f"{{p.pid}} {{listen}}\\n"); sys.exit(0)
if a[:2] == ["gateway", "status"]:
    sys.exit(0 if alive() else 1)
if a[:2] == ["gateway", "stop"]:
    if alive():
        os.kill(int(open(pidf).read().split()[0]), 15)
    if os.path.exists(pidf):
        os.remove(pidf)
    sys.exit(0)
sys.exit(2)
"""


def fake_gateway(mode: str = "ok", version: str = VER.lstrip("v"), sha: str | None = None) -> str:
    """mode: ok | hang (never listens, records pid) | ignore_policy (listens even without a policy)."""
    return f"""#!{PY}
import os, socket, sys, time
a = sys.argv[1:]
if a == ["--version"]:
    sys.stdout.write({banner('aa-gateway', version, sha)!r}); sys.exit(0)
if "--db-path" in a:
    d = os.path.dirname(a[a.index("--db-path") + 1]); os.makedirs(d, exist_ok=True)
    open(os.path.join(d, "pid"), "w").write(str(os.getpid()))
if "{mode}" == "hang":
    time.sleep(600)
pol = a[a.index("--policy") + 1] if "--policy" in a else None
if "{mode}" != "ignore_policy" and (not pol or not os.path.isfile(pol)):
    sys.stderr.write("policy file not found\\n"); sys.exit(2)
host, port = a[a.index("--listen") + 1].rsplit(":", 1)
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind((host, int(port))); s.listen(8)
time.sleep(600)
"""


def fake_api(version: str = VER.lstrip("v"), sha: str | None = None) -> str:
    return f"""#!{PY}
import os, socket, sys, time
if sys.argv[1:] == ["--version"]:
    sys.stdout.write({banner('aa-api-server', version, sha)!r}); sys.exit(0)
if "AASM_API_KEY" not in os.environ:
    sys.exit(3)
host, port = os.environ["AA_API_ADDR"].rsplit(":", 1)
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind((host, int(port))); s.listen(8)
time.sleep(600)
"""


def make_tar(path: Path, members: dict[str, str]) -> None:
    with tarfile.open(path, "w:gz") as t:
        for name, body in members.items():
            data = body.encode()
            ti = tarfile.TarInfo(name)
            ti.size, ti.mode = len(data), 0o755
            t.addfile(ti, io.BytesIO(data))


def write_sums(d: Path) -> None:
    lines = [f"{hashlib.sha256(f.read_bytes()).hexdigest()}  {f.name}" for f in sorted(d.glob("*.tar.gz"))]
    (d / "SHA256SUMS").write_text("\n".join(lines) + "\n")


def build_mirror(d: Path, plat: "H.Platform", cli_members=None, api_members=None, runtime=True, proxy=True,
                 gateway: str | None = None, proxy_version: str = VER.lstrip("v")) -> None:
    d.mkdir(parents=True, exist_ok=True)
    for old in d.glob("*.tar.gz"):
        old.unlink()
    make_tar(d / plat.cli_tarball(), cli_members or {"aasm": fake_aasm(), "aa-gateway": gateway or fake_gateway()})
    make_tar(d / plat.component_tarball("api", VER), api_members or {"aa-api-server": fake_api()})
    if runtime:
        make_tar(d / plat.component_tarball("runtime", VER), {"aa-runtime": FAKE_PLAIN})
    if proxy:
        make_tar(d / plat.component_tarball("proxy", VER), {"aa-proxy": fake_proxy(proxy_version)})
    write_sums(d)


def run(journey: str, mirror: Path, *extra: str, sha=_DEFAULT, harness: Path | None = None) -> tuple[int, dict]:
    sha = FIXTURE["sha"] if sha is _DEFAULT else sha
    cmd = [sys.executable, "-I", str(harness or FIXTURE["harness"]), journey, "--mirror-dir", str(mirror), "--version", VER]
    if sha:
        cmd += ["--candidate-sha", sha]
    p = subprocess.run(cmd + list(extra), capture_output=True, text=True, timeout=900)
    try:
        out = json.loads(p.stdout)
    except json.JSONDecodeError:
        raise AssertionError(f"harness stdout not JSON (rc={p.returncode}): {p.stdout[:300]} {p.stderr[:300]}")
    return p.returncode, out


def status(out: dict, cid: str) -> str:
    for c in out["candidate_checks"]:
        if c["id"] == cid:
            return c["status"]
    raise AssertionError(f"no check {cid}; have {[c['id'] for c in out['candidate_checks']]}")


J04_IDS = {
    "j04.source_matches_candidate_sha",
    "j04.sha256sums_match_artifacts", "j04.installer_default_installs_all_binaries", "j04.installer_version_pin_env",
    "j04.installer_latest_resolution", "j04.installer_refuses_tampered_tarball", "j04.installer_uninstall_removes_binaries",
    "j04.installer_components_cli_runtime", "j04.installer_profile_local_installs_runtime", "j04.installer_profile_full",
    "j04.installed_aasm_version_output", "j04.installed_gateway_version_output", "j04.installed_api_server_starts",
    "j04.installed_api_server_version_output", "j04.installed_proxy_version_output",
    "j04.negative_control_old_installer_fails",
}
J17_IDS = {
    "j17.source_matches_candidate_sha",
    "j17.installer_places_gateway_beside_aasm", "j17.installed_gateway_version_output", "j17.gateway_serves_sample_policy",
    "j17.aasm_gateway_start_status_stop", "j17.aasm_start_status_stop",
    "j17.negative_control_old_installer_has_no_gateway",
}


class HarnessTests(TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="b1-selftest-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.plat = H.Platform(None)
        self.mirror = self.tmp / "mirror"
        build_mirror(self.mirror, self.plat)

    # ---- good candidate
    def test_j04_good_candidate_passes_with_all_expected_checks(self) -> None:
        rc, out = run("j04", self.mirror)
        self.assertEqual(rc, 0, json.dumps(out["candidate_checks"], indent=1))
        self.assertEqual({c["id"] for c in out["candidate_checks"]}, J04_IDS)
        self.assertTrue(all(c["status"] == "PASS" for c in out["candidate_checks"]))
        self.assertEqual(out["not_run"], [])
        self.assertEqual(out["candidate_sha"], FIXTURE["sha"])
        self.assertEqual(out["overall"], "CANDIDATE_PASS_PUBLICATION_PENDING")

    def test_j17_good_candidate_passes_with_all_expected_checks(self) -> None:
        rc, out = run("j17", self.mirror)
        self.assertEqual(rc, 0, json.dumps(out["candidate_checks"], indent=1))
        self.assertEqual({c["id"] for c in out["candidate_checks"]}, J17_IDS)
        self.assertTrue(all(c["status"] == "PASS" for c in out["candidate_checks"]))

    # ---- installer signature default (AASM_REQUIRE_SIGNATURE unset => required, tag-exact)
    EXPECTED_IDENTITY = (r"^https://github\.com/(?i:ai-agent-assembly/agent-assembly)/\.github/workflows/"
                         r"release\.yml@refs/tags/v0\.0\.1\-rc\.8$")

    def _signed_mirror(self, sb, with_bundle: bool = True) -> Path:
        m = sb.fresh("signed-mirror")
        for f in self.mirror.iterdir():
            shutil.copy2(f, m / f.name)
        if with_bundle:
            (m / "SHA256SUMS.cosign.bundle").write_text("{}")
        return m

    def test_installer_default_path_hands_cosign_the_tag_exact_identity_in_every_version_mode(self) -> None:
        sb = H.Sandbox()
        self.addCleanup(sb.cleanup)
        m = self._signed_mirror(sb)
        for mode in ("flag", "env", "latest", "list"):
            r = H.run_installer(sb, self.plat, INSTALLER, m, VER, [], mode=mode, signature="default")
            self.assertEqual(r.rc, 0, f"{mode}: {r.output[-400:]}")
            self.assertIn("Cosign signature verified", r.output, mode)
            log = (r.home.parent / "cosign.log").read_text().splitlines()
            self.assertEqual(len(log), 1, (mode, log))
            argv = log[0].split()  # not shlex: the regexp carries backslashes
            self.assertEqual(argv[argv.index("--certificate-identity-regexp") + 1], self.EXPECTED_IDENTITY, mode)
            self.assertEqual(argv[argv.index("--certificate-oidc-issuer") + 1],
                             "https://token.actions.githubusercontent.com", mode)

    def test_installer_default_path_fails_closed_without_a_bundle(self) -> None:
        sb = H.Sandbox()
        self.addCleanup(sb.cleanup)
        m = self._signed_mirror(sb, with_bundle=False)
        r = H.run_installer(sb, self.plat, INSTALLER, m, VER, [], signature="default")
        self.assertNotEqual(r.rc, 0, r.output[-300:])
        self.assertIn("no cosign bundle", r.output)
        self.assertFalse(r.installed("aasm"))
        cosign_log = r.home.parent / "cosign.log"
        self.assertFalse(cosign_log.exists() and cosign_log.read_text(), "cosign must not be consulted without a bundle")

    # ---- negative controls
    def test_old_installer_fails_the_same_harness(self) -> None:
        for j, cid in (("j04", "j04.installer_default_installs_all_binaries"),
                       ("j17", "j17.installer_places_gateway_beside_aasm")):
            rc, out = run(j, self.mirror, "--installer", str(CONTROL))
            self.assertEqual(rc, 1)
            self.assertEqual(status(out, cid), "FAIL")
            self.assertEqual(out["overall"], "CANDIDATE_FAIL")

    def test_control_that_passes_everything_is_a_failure(self) -> None:
        rc, out = run("j04", self.mirror, "--control-installer", str(INSTALLER), "--allow-unpinned-control")
        self.assertEqual(rc, 1)
        self.assertEqual(status(out, "j04.negative_control_old_installer_fails"), "FAIL")

    def test_control_must_match_the_pinned_digest(self) -> None:
        rc, out = run("j04", self.mirror, "--control-installer", str(INSTALLER))
        self.assertEqual(rc, 1)
        c = next(c for c in out["candidate_checks"] if c["id"] == "j04.negative_control_old_installer_fails")
        self.assertEqual(c["status"], "FAIL")
        self.assertIn("pinned", c["detail"])

    def test_unpinned_but_defective_control_is_unpinned_not_pass(self) -> None:
        mod = self.tmp / "control-mod.sh"
        mod.write_bytes(CONTROL.read_bytes() + b"\n# modified\n")
        rc, out = run("j04", self.mirror, "--control-installer", str(mod), "--allow-unpinned-control")
        self.assertEqual(rc, 3)
        self.assertEqual(out["overall"], "UNPINNED_CONTROL")
        self.assertFalse(out["control_pinned"])
        self.assertEqual(status(out, "j04.negative_control_old_installer_fails"), "PASS")

    def test_control_must_show_the_specific_defect_not_just_any_failure(self) -> None:
        broken = self.tmp / "broken.sh"
        broken.write_text("#!/bin/sh\nexit 1\n")
        rc, out = run("j04", self.mirror, "--control-installer", str(broken), "--allow-unpinned-control")
        self.assertEqual(rc, 1)
        self.assertEqual(status(out, "j04.negative_control_old_installer_fails"), "FAIL")

    def test_control_fixture_is_byte_identical_to_history_and_pinned(self) -> None:
        self.assertEqual(hashlib.sha256(CONTROL.read_bytes()).hexdigest(), H.CONTROL_SHA256)
        p = subprocess.run(["/usr/bin/git", "-C", str(ROOT), "show", "1f6a2011f^1:scripts/install-cli.sh"],
                           capture_output=True)
        if p.returncode != 0:
            self.skipTest("history not available (shallow clone)")
        self.assertEqual(p.stdout, CONTROL.read_bytes())

    def test_installer_that_skips_checksum_verification_fails_the_tamper_check(self) -> None:
        text = INSTALLER.read_text()
        self.assertIn("sha256_verify() {\n", text)
        patched = self.tmp / "install-noverify.sh"
        patched.write_text(text.replace("sha256_verify() {\n", "sha256_verify() {\n  say 'SHA256 verified.'; return 0\n", 1))
        rc, out = run("j04", self.mirror, "--installer", str(patched))
        self.assertEqual(rc, 1)
        self.assertEqual(status(out, "j04.installer_refuses_tampered_tarball"), "FAIL")

    # ---- source tied to candidate_sha
    def test_source_matches_candidate_sha_passes_on_matching_checkout(self) -> None:
        for j in ("j04", "j17"):
            _, out = run(j, self.mirror)
            self.assertEqual(status(out, f"{j}.source_matches_candidate_sha"), "PASS")

    def test_checkout_at_another_commit_fails(self) -> None:
        rc, out = run("j04", self.mirror, sha=FIXTURE["first"])  # HEAD is one commit later
        self.assertEqual(rc, 1)
        c = next(c for c in out["candidate_checks"] if c["id"] == "j04.source_matches_candidate_sha")
        self.assertEqual(c["status"], "FAIL")
        self.assertIn("HEAD", c["detail"])

    def test_unknown_candidate_sha_fails(self) -> None:
        rc, out = run("j17", self.mirror, sha="b" * 40)
        self.assertEqual(rc, 1)
        self.assertEqual(status(out, "j17.source_matches_candidate_sha"), "FAIL")

    def test_dirty_installer_or_policy_fails(self) -> None:
        for rel, label in (("scripts/install-cli.sh", "installer"), ("policy-examples/low-risk.yaml", "policy")):
            clone = self.tmp / ("clone-" + label)
            shutil.copytree(FIXTURE["root"], clone)
            with open(clone / rel, "ab") as f:
                f.write(b"\n# dirty\n")
            rc, out = run("j04", self.mirror, sha=FIXTURE["sha"], harness=clone / "scripts/qa/b1/candidate_harness.py")
            self.assertEqual(rc, 1, label)
            c = next(c for c in out["candidate_checks"] if c["id"] == "j04.source_matches_candidate_sha")
            self.assertEqual(c["status"], "FAIL", label)
            self.assertIn(label, c["detail"])
            self.assertIn("differs", c["detail"])

    def test_installer_outside_the_checkout_cannot_be_tied(self) -> None:
        rc, out = run("j04", self.mirror, "--installer", str(INSTALLER))
        self.assertEqual(rc, 1)
        c = next(c for c in out["candidate_checks"] if c["id"] == "j04.source_matches_candidate_sha")
        self.assertEqual(c["status"], "FAIL")
        self.assertIn("outside", c["detail"])

    # ---- tamper / defect candidates
    def test_tampered_sha256sums_fails(self) -> None:
        sums = (self.mirror / "SHA256SUMS").read_text().replace(self.plat.cli_tarball(), self.plat.cli_tarball() + ".x", 1)
        (self.mirror / "SHA256SUMS").write_text(sums)
        rc, out = run("j04", self.mirror)
        self.assertEqual(rc, 1)
        self.assertEqual(status(out, "j04.sha256sums_match_artifacts"), "FAIL")
        self.assertEqual(status(out, "j04.installer_default_installs_all_binaries"), "FAIL")

    def test_tampered_tarball_fails(self) -> None:
        t = self.mirror / self.plat.cli_tarball()
        b = bytearray(t.read_bytes())
        b[len(b) // 2] ^= 0xFF
        t.write_bytes(bytes(b))
        rc, out = run("j04", self.mirror)
        self.assertEqual(rc, 1)
        self.assertEqual(status(out, "j04.sha256sums_match_artifacts"), "FAIL")
        self.assertEqual(status(out, "j04.installer_default_installs_all_binaries"), "FAIL")

    def test_cli_tarball_without_gateway_fails_j17(self) -> None:
        build_mirror(self.mirror, self.plat, cli_members={"aasm": fake_aasm()})
        rc, out = run("j17", self.mirror)
        self.assertEqual(rc, 1)
        self.assertEqual(status(out, "j17.installer_places_gateway_beside_aasm"), "FAIL")

    def test_gateway_that_never_listens_fails_j17(self) -> None:
        build_mirror(self.mirror, self.plat, gateway=fake_gateway("hang"))
        rc, out = run("j17", self.mirror)
        self.assertEqual(rc, 1)
        self.assertEqual(status(out, "j17.gateway_serves_sample_policy"), "FAIL")

    def test_gateway_that_ignores_a_missing_policy_fails_the_inversion(self) -> None:
        build_mirror(self.mirror, self.plat, gateway=fake_gateway("ignore_policy"))
        rc, out = run("j17", self.mirror)
        self.assertEqual(rc, 1)
        self.assertEqual(status(out, "j17.gateway_serves_sample_policy"), "FAIL")

    def _j17_with_aasm(self, *flaws: str) -> dict:
        build_mirror(self.mirror, self.plat, cli_members={"aasm": fake_aasm(flaws=flaws), "aa-gateway": fake_gateway()})
        _, out = run("j17", self.mirror)
        return out

    def test_start_status_stop_quickstart_passes_with_controls(self) -> None:
        out = self._j17_with_aasm()
        self.assertEqual(status(out, "j17.aasm_start_status_stop"), "PASS")
        c = next(c for c in out["candidate_checks"] if c["id"] == "j17.aasm_start_status_stop")
        self.assertIn("negative_control", c)
        self.assertIn("(they were)", c["negative_control"])

    def test_start_that_fails_fails_the_quickstart_check(self) -> None:
        self.assertEqual(status(self._j17_with_aasm("start_fails"), "j17.aasm_start_status_stop"), "FAIL")

    def test_status_that_reports_ok_regardless_fails_the_control(self) -> None:
        out = self._j17_with_aasm("status_always_ok")
        self.assertEqual(status(out, "j17.aasm_start_status_stop"), "FAIL")

    def test_status_that_says_notok_is_not_read_as_healthy(self) -> None:
        self.assertEqual(status(self._j17_with_aasm("status_notok"), "j17.aasm_start_status_stop"), "FAIL")

    def test_health_matcher_accepts_the_real_renderings_and_rejects_lookalikes(self) -> None:
        ok = H.status_reports_healthy
        for text in ("  Health:    \u2713 ok\n", "Health:    ok\n", "x\n  Health:    \u2713 ok  (3ms)\n"):
            self.assertTrue(ok(text), text)
        for text in ("  Health:    notok\n", "  Health:    not ok\n", "  Health:    \u2717 unreachable\n",
                     "  DB Health:   \u2713 ok  (1ms)\n", ""):
            self.assertFalse(ok(text), text)

    def test_status_after_stop_is_probed_before_the_harness_kills_the_daemon(self) -> None:
        home = self.tmp / "order-home"
        home.mkdir()
        bindir = self.tmp / "order-bin"
        bindir.mkdir()
        aasm = bindir / "aasm"
        aasm.write_text(fake_aasm())
        (bindir / "aa-api-server").write_text(fake_api())
        for exe in (aasm, bindir / "aa-api-server"):
            exe.chmod(0o755)
        real_kill = H.common.kill_owned_daemon

        def spy(pidfile, installed_dir):
            with open(home / "events.log", "a") as f:
                f.write("KILL\n")
            return real_kill(pidfile, installed_dir)

        H.common.kill_owned_daemon = spy
        try:
            H.aasm_start_status_stop(aasm, home)
        finally:
            H.common.kill_owned_daemon = real_kill
        events = [e for e in (home / "events.log").read_text().splitlines() if e]
        self.assertIn("stop", events)
        after_stop = events[events.index("stop"):]
        self.assertEqual(after_stop[-1], "KILL", after_stop)
        self.assertTrue(after_stop[-2].startswith("status"), after_stop)

    def test_agent_list_that_accepts_any_key_fails_the_control(self) -> None:
        self.assertEqual(status(self._j17_with_aasm("any_key"), "j17.aasm_start_status_stop"), "FAIL")

    def test_stop_that_leaves_the_server_running_fails(self) -> None:
        self.assertEqual(status(self._j17_with_aasm("stop_noop"), "j17.aasm_start_status_stop"), "FAIL")

    def test_wrong_version_output_fails(self) -> None:
        build_mirror(self.mirror, self.plat, cli_members={"aasm": fake_aasm("9.9.9"), "aa-gateway": fake_gateway()})
        rc, out = run("j04", self.mirror)
        self.assertEqual(rc, 1)
        self.assertEqual(status(out, "j04.installed_aasm_version_output"), "FAIL")

    def test_installed_proxy_with_wrong_version_fails(self) -> None:
        build_mirror(self.mirror, self.plat, proxy_version="9.9.9")
        rc, out = run("j04", self.mirror)
        self.assertEqual(rc, 1)
        self.assertEqual(status(out, "j04.installed_proxy_version_output"), "FAIL")

    # ---- AAASM-4542: darwin ships a proxy, so its full profile is a real install
    def test_darwin_full_profile_installs_the_proxy_tarball(self) -> None:
        mirror = self.tmp / "darwin"
        build_mirror(mirror, H.Platform("darwin/aarch64"))
        rc, out = run("j04", mirror, "--platform", "darwin/aarch64")
        self.assertEqual(status(out, "j04.installer_profile_full"), "PASS", json.dumps(out["candidate_checks"], indent=1))
        self.assertNotIn("j04.installer_profile_full", [n["id"] for n in out["not_run"]])

    def test_darwin_mirror_without_proxy_never_passes_the_full_profile(self) -> None:
        mirror = self.tmp / "darwin"
        build_mirror(mirror, H.Platform("darwin/aarch64"), proxy=False)
        rc, out = run("j04", mirror, "--platform", "darwin/aarch64")
        self.assertEqual(rc, 3)
        self.assertEqual(out["overall"], "INCOMPLETE")
        self.assertIn("j04.installer_profile_full", [n["id"] for n in out["not_run"]])

    def test_gateway_built_at_another_commit_fails_on_sha_not_version(self) -> None:
        build_mirror(self.mirror, self.plat, gateway=fake_gateway(sha=FOREIGN_SHA))
        rc, out = run("j04", self.mirror)
        self.assertEqual(rc, 1)
        self.assertEqual(status(out, "j04.installed_gateway_version_output"), "FAIL")
        rc, out = run("j17", self.mirror)
        self.assertEqual(status(out, "j17.installed_gateway_version_output"), "FAIL")

    def test_proxy_built_at_another_commit_fails(self) -> None:
        build_mirror(self.mirror, self.plat)
        make_tar(self.mirror / self.plat.component_tarball("proxy", VER), {"aa-proxy": fake_proxy(sha=FOREIGN_SHA)})
        write_sums(self.mirror)
        rc, out = run("j04", self.mirror)
        self.assertEqual(rc, 1)
        self.assertEqual(status(out, "j04.installed_proxy_version_output"), "FAIL")

    def test_api_server_built_at_another_commit_fails(self) -> None:
        build_mirror(self.mirror, self.plat, api_members={"aa-api-server": fake_api(sha=FOREIGN_SHA)})
        rc, out = run("j04", self.mirror)
        self.assertEqual(rc, 1)
        self.assertEqual(status(out, "j04.installed_api_server_version_output"), "FAIL")
        self.assertEqual(status(out, "j04.installed_api_server_starts"), "PASS")

    def test_api_server_without_a_build_sha_banner_fails(self) -> None:
        legacy = fake_api().replace(banner("aa-api-server", VER.lstrip("v"), None).__repr__(),
                                    repr(f"aa-api-server {VER.lstrip('v')}\n"))
        self.assertNotIn("build-sha", legacy.split("AASM_API_KEY")[0])
        build_mirror(self.mirror, self.plat, api_members={"aa-api-server": legacy})
        rc, out = run("j04", self.mirror)
        self.assertEqual(rc, 1)
        self.assertEqual(status(out, "j04.installed_api_server_version_output"), "FAIL")

    def test_api_server_that_does_not_start_fails(self) -> None:
        build_mirror(self.mirror, self.plat, api_members={"aa-api-server": "#!/bin/sh\nexit 1\n"})
        rc, out = run("j04", self.mirror)
        self.assertEqual(rc, 1)
        self.assertEqual(status(out, "j04.installed_api_server_starts"), "FAIL")

    # ---- INCOMPLETE (not_run) semantics
    def test_missing_runtime_tarball_is_incomplete(self) -> None:
        build_mirror(self.mirror, self.plat, runtime=False)
        rc, out = run("j04", self.mirror)
        self.assertEqual(rc, 3)
        self.assertEqual(out["overall"], "INCOMPLETE")
        ids = {n["id"] for n in out["not_run"]}
        self.assertIn("j04.installer_components_cli_runtime", ids)
        self.assertIn("j04.installer_profile_full", ids)

    def test_missing_proxy_tarball_is_incomplete(self) -> None:
        build_mirror(self.mirror, self.plat, proxy=False)
        rc, out = run("j04", self.mirror)
        self.assertEqual(rc, 3)
        self.assertEqual({n["id"] for n in out["not_run"]}, {"j04.installer_profile_full"})

    def _foreign(self) -> "H.Platform":
        spec = "linux/x86_64" if self.plat.host != ("linux", "x86_64") else "darwin/aarch64"
        return H.Platform(spec)

    def test_foreign_platform_is_incomplete_for_j04_and_j17(self) -> None:
        other = self._foreign()
        mirror = self.tmp / "other"
        build_mirror(mirror, other)
        spec = f"{other.os}/{other.arch}"
        rc, out = run("j04", mirror, "--platform", spec)
        self.assertEqual(rc, 3, json.dumps(out["candidate_checks"], indent=1))
        self.assertEqual(out["overall"], "INCOMPLETE")
        self.assertNotIn("j04.installed_aasm_version_output", [c["id"] for c in out["candidate_checks"]])
        self.assertIn("j04.installed_aasm_version_output", [n["id"] for n in out["not_run"]])
        rc, out = run("j17", mirror, "--platform", spec)
        self.assertEqual(rc, 3)
        self.assertEqual({n["id"] for n in out["not_run"]},
                         {"j17.installed_gateway_version_output", "j17.gateway_serves_sample_policy",
                          "j17.aasm_gateway_start_status_stop", "j17.aasm_start_status_stop"})

    # ---- usage
    def test_candidate_sha_is_required_and_validated(self) -> None:
        for sha in (None, "XYZ"):
            cmd = [sys.executable, "-I", str(HARNESS), "j04", "--mirror-dir", str(self.mirror), "--version", VER]
            if sha:
                cmd += ["--candidate-sha", sha]
            self.assertEqual(subprocess.run(cmd, capture_output=True, text=True).returncode, 2)

    def test_missing_mirror_is_usage_error(self) -> None:
        p = subprocess.run([sys.executable, "-I", str(HARNESS), "j04", "--mirror-dir", str(self.tmp / "nope"),
                            "--version", VER, "--candidate-sha", SHA], capture_output=True, text=True)
        self.assertEqual(p.returncode, 2)

    # ---- output contract
    def test_candidate_checks_carry_digests_bound_to_real_files(self) -> None:
        _, out = run("j17", self.mirror)
        cli = self.mirror / self.plat.cli_tarball()
        want = "sha256:" + hashlib.sha256(cli.read_bytes()).hexdigest()
        for c in out["candidate_checks"]:
            self.assertTrue(c["artifact_digests"])
            for k, v in c["artifact_digests"].items():
                self.assertRegex(v, r"^sha256:[0-9a-f]{64}$", k)
            self.assertEqual(c["fidelity"], "real_local_process")
            self.assertEqual(c["candidate_sha"], FIXTURE["sha"])
        first = next(c for c in out["candidate_checks"] if c["id"] == "j17.installer_places_gateway_beside_aasm")
        self.assertEqual(first["artifact_digests"][self.plat.cli_tarball()], want)
        gw = next(c for c in out["candidate_checks"] if c["id"] == "j17.gateway_serves_sample_policy")
        self.assertEqual(gw["artifact_digests"]["policy:low-risk.yaml"],
                         "sha256:" + hashlib.sha256(POLICY.read_bytes()).hexdigest())
        ctl = next(c for c in out["candidate_checks"] if c.get("negative_control") and "control" in c["id"])
        self.assertIn("control-installer:install-cli.pre-aaasm-6414.sh", ctl["artifact_digests"])

    def test_not_covered_is_explicit(self) -> None:
        _, j04 = run("j04", self.mirror)
        _, j17 = run("j17", self.mirror)
        self.assertEqual([n["id"] for n in j04["not_covered"]], ["j04.ac.cargo_install_aa_cli_docs_decision"])
        self.assertEqual({n["id"] for n in j17["not_covered"]},
                         {"j17.ac.docs_not_only_cargo_run", "j17.ac.policy_format_unambiguous",
                          "j17.ac.aasm_status_topology_agent_list_healthy"})
        for n in j04["not_covered"] + j17["not_covered"]:
            self.assertTrue(n["reason"].strip() and n["ac"].strip())

    def test_harness_cleans_up(self) -> None:
        before = set(glob.glob(os.path.join(tempfile.gettempdir(), "b1-harness-*")))
        run("j04", self.mirror)
        self.assertEqual(before, set(glob.glob(os.path.join(tempfile.gettempdir(), "b1-harness-*"))))

    def test_fragment_validates_against_publication_obligations_module(self) -> None:
        src = ROOT / "scripts/qa/publication_obligations.py"
        text = None
        if src.is_file():
            text = src.read_text()
        else:
            p = subprocess.run(["/usr/bin/git", "-C", str(ROOT), "show",
                                "remote/v0.0.1/AAASM-6419/feat/publication_pending_gate:scripts/qa/publication_obligations.py"],
                               capture_output=True, text=True)
            text = p.stdout if p.returncode == 0 else None
        if not text:
            if os.environ.get("B1_ALLOW_SKIP_FRAGMENT_TEST") == "1":
                self.skipTest("publication_obligations.py not available (B1_ALLOW_SKIP_FRAGMENT_TEST=1)")
            self.fail("publication_obligations.py not loadable; set B1_ALLOW_SKIP_FRAGMENT_TEST=1 to skip knowingly")
        spec = importlib.util.spec_from_file_location("publication_obligations", self.tmp / "po.py")
        (self.tmp / "po.py").write_text(text)
        po = importlib.util.module_from_spec(spec)
        sys.modules["publication_obligations"] = po
        spec.loader.exec_module(po)
        for j, ids in (("j04", J04_IDS), ("j17", J17_IDS)):
            rc, out = run(j, self.mirror)
            frag = dict(out["obligation_fragment"])
            self.assertEqual(frag["_unfilled"], ["registry_digest", "depends_on"])
            self.assertIsNone(frag["registry_digest"])
            self.assertIsNone(frag["depends_on"])
            for p in frag["pending_checks"]:
                self.assertEqual(p["status"], "PUBLICATION_PENDING")
            frag["registry_digest"] = "d"
            frag["depends_on"] = [{"repo": "agent-assembly", "event": "release-published"}]
            catalog = {"fidelity": "published_artifact", "negative_control": True,
                       "publication_checks": [{"id": p["id"]} for p in frag["pending_checks"]]}
            self.assertEqual(po.validate_obligation(j.upper(), frag, catalog, "d"), [])
            self.assertEqual(rc, 0)

    # ---- pending (publication) commands
    def _pending(self, j: str) -> list[dict]:
        _, out = run(j, self.mirror)
        for p in out["pending_checks"]:
            self.assertEqual(p["status"], "PENDING")
            for f in ("id", "channel", "why_publication_only", "command", "expected", "failure_response", "side_effects"):
                self.assertTrue(isinstance(p[f], str) and p[f].strip(), (p["id"], f))
            self.assertNotIn("<TAG>", p["command"])
            self.assertIn(VER, p["command"])
            self.assertNotIn(p["id"], {c["id"] for c in out["candidate_checks"]})
            for bad in ("git push", "git tag", "cargo publish", "npm publish", "twine", "gh release create",
                        "gh release delete", "sudo", "brew uninstall"):
                self.assertNotIn(bad, p["command"])
        return out["pending_checks"]

    def test_latest_pending_check_and_brew_upgrade_semantics(self) -> None:
        by = {p["id"]: p for p in self._pending("j04")}
        self.assertIn("j04.published_latest_resolves_to_candidate", by)
        self.assertIn("releases/latest", by["j04.published_latest_resolves_to_candidate"]["command"])
        self.assertIn("per_page=1", by["j04.published_latest_resolves_to_candidate"]["command"])
        for cid in ("j04.published_homebrew_tap_install", "j04.published_homebrew_runtime"):
            self.assertIn("brew upgrade", by[cid]["command"])
            self.assertIn("UPGRADES", by[cid]["side_effects"])

    def test_pending_commands_are_syntactically_valid_single_sh_c(self) -> None:
        for j in ("j04", "j17"):
            for p in self._pending(j):
                argv = shlex.split(p["command"])
                self.assertEqual(argv[:2], ["sh", "-c"], p["id"])
                self.assertEqual(len(argv), 3)
                f = self.tmp / (p["id"] + ".sh")
                f.write_text(argv[2])
                self.assertEqual(subprocess.run(["sh", "-n", str(f)], capture_output=True).returncode, 0, p["id"])

    def _release_stand_in(self) -> dict:
        rel = self.tmp / "rel"
        (rel / VER).mkdir(parents=True)
        for f in self.mirror.iterdir():
            shutil.copy2(f, rel / VER / f.name)
        (rel / VER / "SHA256SUMS.cosign.bundle").write_text("{}")
        wrap = self.tmp / "wrap"
        wrap.mkdir()
        (wrap / "shim").write_text(H.CURL_SHIM)
        (wrap / "curl").write_text(
            '#!/bin/sh\nfor a in "$@"; do case "$a" in file://*) exec /usr/bin/curl "$@";; esac; done\n'
            f'exec sh {wrap}/shim "$@"\n')
        (wrap / "cosign").write_text('#!/bin/sh\necho "$@" >> "$B1_COSIGN_LOG"\nexit 0\n')
        for n in ("curl", "cosign"):
            (wrap / n).chmod(0o755)
        os.symlink(PY, wrap / "python3")
        return {
            "PATH": f"{wrap}:/usr/bin:/bin", "HOME": str(self.tmp / "realhome"),
            "B1_RELEASE_BASE": f"file://{rel}", "B1_INSTALL_SH_URL": f"file://{INSTALLER}",
            "B1_POLICY_URL": f"file://{POLICY}", "B1_MIRROR": str(rel / VER), "B1_TAG": VER,
            "B1_URL_LOG": str(self.tmp / "urls"), "B1_UNEXPECTED_LOG": str(self.tmp / "bad"),
            "B1_LATEST_MODE": "none", "B1_LATEST_JSON": "/dev/null", "B1_COSIGN_LOG": str(self.tmp / "cosign.log"),
            "AASM_NO_MODIFY_PATH": "1", "TMPDIR": str(self.tmp),
        }

    def _exec_pending(self, p: dict, env: dict) -> subprocess.CompletedProcess:
        return subprocess.run(shlex.split(p["command"]), env=env, capture_output=True, text=True, timeout=300)

    def test_non_network_pending_commands_pass_against_a_stand_in_mirror(self) -> None:
        env = self._release_stand_in()
        by = {p["id"]: p for p in self._pending("j04") + self._pending("j17")}
        for cid in ("j04.published_install_sh_default", "j04.published_release_checksums_and_signature",
                    "j17.published_installer_profile_full_gateway"):
            r = self._exec_pending(by[cid], env)
            self.assertEqual(r.returncode, 0, f"{cid}: {r.stdout[-400:]} {r.stderr[-600:]}")
        self.assertIn("verify-blob", (self.tmp / "cosign.log").read_text())
        self.assertFalse((self.tmp / "realhome").exists(), "pending commands must not touch the caller's HOME")

    def test_pending_commands_bake_in_no_dry_run_binary_digest(self) -> None:
        # Release builds are not reproducible (AAASM-6464): a literal digest of the dry-run bytes can never match
        # the tag run's bytes. The only 64-hex literal allowed is the committed policy file's digest.
        policy = hashlib.sha256(POLICY.read_bytes()).hexdigest()
        digests = {hashlib.sha256(f.read_bytes()).hexdigest() for f in self.mirror.iterdir()}
        for j in ("j04", "j17"):
            for p in self._pending(j):
                found = set(re.findall(r"\b[0-9a-f]{64}\b", p["command"])) - {policy}
                self.assertFalse(found, (p["id"], found))
                self.assertFalse(digests & set(re.findall(r"\b[0-9a-f]{64}\b", p["command"])), p["id"])

    def test_pending_commands_pass_when_published_bytes_are_self_consistent_but_not_the_candidate_build(self) -> None:
        # A non-reproducible rebuild at the tag differs from the dry-run bytes but is internally consistent:
        # that is the normal case and must pass; only an inconsistency with the published SHA256SUMS may fail.
        env = self._release_stand_in()
        by = {p["id"]: p for p in self._pending("j04") + self._pending("j17")}
        rel = self.tmp / "rel" / VER
        make_tar(rel / self.plat.cli_tarball(), {"aasm": fake_aasm(), "aa-gateway": fake_gateway() + "# rebuilt\n"})
        write_sums(rel)
        for cid in ("j04.published_install_sh_default", "j04.published_release_checksums_and_signature",
                    "j17.published_installer_profile_full_gateway"):
            r = self._exec_pending(by[cid], env)
            self.assertEqual(r.returncode, 0, f"{cid}: {r.stdout[-400:]} {r.stderr[-600:]}")

    def test_pending_commands_fail_when_a_published_tarball_differs_from_sha256sums(self) -> None:
        env = self._release_stand_in()
        by = {p["id"]: p for p in self._pending("j04") + self._pending("j17")}
        rel = self.tmp / "rel" / VER
        write_sums(rel)  # records the real digests ...
        make_tar(rel / self.plat.cli_tarball(), {"aasm": fake_aasm(), "aa-gateway": fake_gateway() + "# tampered\n"})
        for cid in ("j04.published_install_sh_default", "j04.published_release_checksums_and_signature",
                    "j17.published_installer_profile_full_gateway"):
            r = self._exec_pending(by[cid], env)
            self.assertNotEqual(r.returncode, 0, cid)
        r = self._exec_pending(by["j04.published_release_checksums_and_signature"], env)
        self.assertIn("published digest != SHA256SUMS", r.stderr)

    def _need_published(self, installed: bytes, env: dict) -> subprocess.CompletedProcess:
        f = self.tmp / "installed-aasm"
        f.write_bytes(installed)
        script = H._sh(VER, f'need_published {shlex.quote(str(f))} "{self.plat.cli_tarball()}" aasm\n')
        return subprocess.run(shlex.split(script), env=env, capture_output=True, text=True, timeout=120)

    def test_need_published_compares_installed_bytes_with_the_published_tarball_member(self) -> None:
        env = self._release_stand_in()
        self.assertEqual(self._need_published(fake_aasm().encode(), env).returncode, 0)
        r = self._need_published(fake_aasm().encode() + b"# swapped\n", env)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("digest mismatch", r.stderr)

    def test_need_published_refuses_a_tarball_that_does_not_match_sha256sums(self) -> None:
        env = self._release_stand_in()
        rel = self.tmp / "rel" / VER
        make_tar(rel / self.plat.cli_tarball(), {"aasm": fake_aasm() + "# tampered\n", "aa-gateway": fake_gateway()})
        r = self._need_published(fake_aasm().encode() + b"# tampered\n", env)  # installed == tampered member
        self.assertNotEqual(r.returncode, 0, "the installed bytes match the tampered member, but the tarball is not the signed one")
        self.assertIn("published digest != SHA256SUMS", r.stderr)

    def test_signature_identity_is_bound_to_the_exact_tag(self) -> None:
        # The CLI tarball name carries no tag, so only a tag-bound identity stops an older signed SHA256SUMS being replayed.
        env = self._release_stand_in()
        by = {p["id"]: p for p in self._pending("j04")}
        for cid in ("j04.published_release_checksums_and_signature", "j04.published_install_sh_default"):
            (self.tmp / "cosign.log").write_text("")
            r = self._exec_pending(by[cid], env)
            self.assertEqual(r.returncode, 0, f"{cid}: {r.stderr[-400:]}")
            log = (self.tmp / "cosign.log").read_text()
            self.assertIn(r"refs/tags/" + re.escape(VER) + "$", log, cid)
            self.assertNotIn("tags/v.*", log, cid)

    def test_signature_check_names_the_bundle_and_the_github_actions_issuer(self) -> None:
        env = self._release_stand_in()
        by = {p["id"]: p for p in self._pending("j04")}
        (self.tmp / "cosign.log").write_text("")
        self.assertEqual(self._exec_pending(by["j04.published_install_sh_default"], env).returncode, 0)
        log = (self.tmp / "cosign.log").read_text()
        for needle in ("--bundle SHA256SUMS.cosign.bundle", "--certificate-oidc-issuer https://token.actions.githubusercontent.com",
                       "--certificate-identity-regexp"):
            self.assertIn(needle, log)

    INSTALL_STYLE = ("j04.published_install_sh_default", "j04.published_homebrew_tap_install",
                     "j04.published_homebrew_runtime", "j17.published_installer_profile_full_gateway",
                     "j17.published_homebrew_gateway")

    def test_install_style_checks_always_verify_published_bytes_even_when_the_candidate_lacks_tarballs(self) -> None:
        # A candidate mirror with no runtime/proxy/api tarball must not turn an install-style check into a
        # version-output-only pass: the check still reaches verify_sums and fails closed on the release.
        for lacking in ("runtime", "proxy", "api"):
            build_mirror(self.mirror, self.plat, runtime=lacking != "runtime", proxy=lacking != "proxy")
            if lacking == "api":
                (self.mirror / self.plat.component_tarball("api", VER)).unlink()
                write_sums(self.mirror)
            by = {p["id"]: p for p in self._pending("j04") + self._pending("j17")}
            for cid in self.INSTALL_STYLE:
                # an invocation line: the shared prelude defines need_published, so the bare word proves nothing
                self.assertRegex(by[cid]["command"], r'(?m)^need_published "', (lacking, cid))
        self.assertIn(self.plat.component_tarball("runtime", VER), by["j04.published_homebrew_runtime"]["command"])

    def test_install_style_check_fails_closed_when_the_release_lacks_the_tarball(self) -> None:
        env = self._release_stand_in()
        by = {p["id"]: p for p in self._pending("j04")}
        rel = self.tmp / "rel" / VER
        (rel / self.plat.component_tarball("api", VER)).unlink()
        write_sums(rel)
        self.assertNotEqual(self._exec_pending(by["j04.published_install_sh_default"], env).returncode, 0)

    def test_install_style_checks_authenticate_sha256sums_themselves(self) -> None:
        env = self._release_stand_in()
        by = {p["id"]: p for p in self._pending("j04") + self._pending("j17")}
        (self.tmp / "wrap" / "cosign").write_text('#!/bin/sh\necho "$@" >> "$B1_COSIGN_LOG"\nexit 1\n')
        for cid in ("j04.published_install_sh_default", "j17.published_installer_profile_full_gateway"):
            r = self._exec_pending(by[cid], env)
            self.assertNotEqual(r.returncode, 0, f"{cid} passed although cosign rejected SHA256SUMS")
        (self.tmp / "wrap" / "cosign").unlink()
        r = self._exec_pending(by["j04.published_install_sh_default"], env)
        self.assertNotEqual(r.returncode, 0)

    def test_need_published_fails_on_an_unreadable_installed_file_not_an_empty_hash_match(self) -> None:
        env = self._release_stand_in()
        script = H._sh(VER, f'need_published {shlex.quote(str(self.tmp / "does-not-exist"))} "{self.plat.cli_tarball()}" aasm\n')
        self.assertNotEqual(subprocess.run(shlex.split(script), env=env, capture_output=True, text=True, timeout=120).returncode, 0)
        # a published tarball lacking the member must also fail rather than compare two empty hashes
        rel = self.tmp / "rel" / VER
        make_tar(rel / self.plat.cli_tarball(), {"aa-gateway": fake_gateway()})
        write_sums(rel)
        r = self._need_published(b"", env)
        self.assertNotEqual(r.returncode, 0)
        # both sides unhashable (a directory on each side hashes to the empty string, with no pipefail): "" == "" must not pass
        with tarfile.open(rel / self.plat.cli_tarball(), "w:gz") as t:
            ti = tarfile.TarInfo("aasm")
            ti.type, ti.mode = tarfile.DIRTYPE, 0o755
            t.addfile(ti)
        write_sums(rel)
        d = self.tmp / "a-dir"
        d.mkdir()
        script = H._sh(VER, f'need_published {shlex.quote(str(d))} "{self.plat.cli_tarball()}" aasm\n')
        r = subprocess.run(shlex.split(script), env=env, capture_output=True, text=True, timeout=120)
        self.assertNotEqual(r.returncode, 0, "two unhashable sides compared equal")

    def test_need_published_refuses_a_missing_sha256sums_entry(self) -> None:
        env = self._release_stand_in()
        rel = self.tmp / "rel" / VER
        (rel / "SHA256SUMS").write_text("")
        r = self._need_published(fake_aasm().encode(), env)
        self.assertNotEqual(r.returncode, 0)

    def test_pending_install_fails_on_stale_version_not_a_false_pass(self) -> None:
        env = self._release_stand_in()
        by = {p["id"]: p for p in self._pending("j04")}
        rel = self.tmp / "rel" / VER
        make_tar(rel / self.plat.cli_tarball(), {"aasm": fake_aasm("0.0.0-old"), "aa-gateway": fake_gateway()})
        write_sums(rel)
        self.assertNotEqual(self._exec_pending(by["j04.published_install_sh_default"], env).returncode, 0)

    # ---- shim behaviour
    def _shim(self, *args: str, tag: str = VER) -> subprocess.CompletedProcess:
        shim = self.tmp / "curl-shim"
        shim.write_text(H.CURL_SHIM)
        env = {"PATH": "/usr/bin:/bin", "B1_MIRROR": str(self.mirror), "B1_TAG": tag, "B1_URL_LOG": str(self.tmp / "u"),
               "B1_UNEXPECTED_LOG": str(self.tmp / "b"), "B1_LATEST_MODE": "none", "B1_LATEST_JSON": "/dev/null"}
        return subprocess.run(["sh", str(shim), *args], env=env, capture_output=True)

    def test_shim_head_flag_does_not_copy_and_other_tags_are_refused(self) -> None:
        url = f"{H.REL_BASE}{VER}/SHA256SUMS"
        out = self.tmp / "o"
        self.assertEqual(self._shim("-fsIL", "-o", str(out), url).returncode, 0)
        self.assertFalse(out.exists())
        self.assertEqual(self._shim("-sSfL", "--max-time", "5", "-o", str(out), url).returncode, 0)
        self.assertTrue(out.exists())
        self.assertEqual(self._shim("-sSfL", "-o", str(self.tmp / "o2"), f"{H.REL_BASE}v9.9.9/SHA256SUMS").returncode, 99)
        self.assertEqual(self._shim("-sSfL", "https://example.com/x").returncode, 99)

    # ---- process hygiene (M3)
    def test_killing_the_harness_mid_gateway_start_leaves_no_orphan_or_tempdir(self) -> None:
        build_mirror(self.mirror, self.plat, gateway=fake_gateway("hang"))
        before = set(glob.glob(os.path.join(tempfile.gettempdir(), "b1-harness-*")))
        proc = subprocess.Popen([sys.executable, "-I", str(FIXTURE["harness"]), "j17", "--mirror-dir", str(self.mirror),
                                 "--version", VER, "--candidate-sha", FIXTURE["sha"]],
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        pid_file = None
        deadline = time.monotonic() + 90
        while time.monotonic() < deadline and pid_file is None:
            new = set(glob.glob(os.path.join(tempfile.gettempdir(), "b1-harness-*"))) - before
            for d in new:
                hits = glob.glob(os.path.join(d, "*", "home", "gw", "pid"))
                if hits and Path(hits[0]).read_text().strip():
                    pid_file = Path(hits[0])
            time.sleep(0.2)
        self.assertIsNotNone(pid_file, "gateway never started")
        gw_pid = int(pid_file.read_text())
        os.kill(proc.pid, signal.SIGTERM)
        proc.wait(timeout=60)
        time.sleep(0.5)
        with self.assertRaises(ProcessLookupError):
            os.kill(gw_pid, 0)
        self.assertEqual(before, set(glob.glob(os.path.join(tempfile.gettempdir(), "b1-harness-*"))))
        self.assertNotEqual(proc.returncode, 0)


FAKE_AASM_RECORDING_PID = f"""#!{PY}
import os, sys
a = sys.argv[1:]
if a[:2] == ["gateway", "start"]:
    dd = os.environ["AA_DATA_DIR"]
    os.makedirs(dd, exist_ok=True)
    pid = open(os.path.join(os.path.dirname(os.path.realpath(__file__)), "pidvalue")).read()
    open(os.path.join(dd, "gateway.pid"), "w").write(pid)
    sys.exit(0)
sys.exit(1)  # status: not running; stop: no-op, so only the harness cleanup path can signal
"""


class GatewayPidCleanupTests(TestCase):
    """The lifecycle cleanup reads gateway.pid, a file the candidate under test writes. Its PID
    is untrusted: only a process that executes a binary from the installed dir may be signalled."""

    def setUp(self) -> None:
        self.tmp = Path(os.path.realpath(tempfile.mkdtemp(prefix="b1-pidguard-")))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.owner = self.tmp / "owner"
        self.owner.mkdir()
        self.foreign = self.tmp / "foreign"
        self.foreign.mkdir()
        self.procs: list[subprocess.Popen] = []
        self.addCleanup(self._reap)
        self.policy = self.tmp / "policy.yaml"
        self.policy.write_text("x: 1\n")
        self.aasm = self.owner / "aasm"
        self.aasm.write_text(FAKE_AASM_RECORDING_PID)
        self.aasm.chmod(0o755)
        # The first exec of a freshly written script can stall for a long time under host
        # load (observed: each lifecycle call hitting its 60 s limit). Pay that cost here, with
        # a generous bound, so the tests measure the cleanup, not first-exec latency.
        subprocess.run([str(self.aasm), "warmup"], capture_output=True, timeout=300,
                       env={"PATH": "/usr/bin:/bin"})

    def _reap(self) -> None:
        for p in self.procs:
            if p.poll() is None:
                p.kill()
            p.wait(timeout=5)

    def _lifecycle(self, pid: int) -> None:
        (self.owner / "pidvalue").write_text(f"{pid} 127.0.0.1:1\n")
        H.aasm_gateway_lifecycle(self.aasm, self.policy, self.tmp / "home", timeout=0.3)

    def _spawn(self, argv: list[str], cwd: Path) -> subprocess.Popen:
        p = subprocess.Popen(argv, cwd=cwd, start_new_session=True)
        self.procs.append(p)
        time.sleep(0.3)
        return p

    def test_foreign_pid_in_gateway_pid_is_not_signalled(self) -> None:
        p = self._spawn([PY, "-c", "import time; time.sleep(60)"], self.foreign)
        self._lifecycle(p.pid)
        time.sleep(0.5)
        self.assertIsNone(p.poll(), "a foreign process named in gateway.pid was killed")

    def test_unsafe_pids_are_never_signalled(self) -> None:
        for pid in (0, 1, -1, os.getpid()):
            with self.subTest(pid=pid), mock.patch.object(os, "kill") as kill, \
                    mock.patch.object(os, "killpg") as killpg:
                self._lifecycle(pid)
                kill.assert_not_called()
                killpg.assert_not_called()

    @skipUnless(os.path.exists(H.common.LSOF), "lsof absent: the ownership proof fails closed")
    def test_daemon_executing_from_the_installed_dir_is_terminated(self) -> None:
        cc = shutil.which("cc")
        if cc is None:
            self.skipTest("no C compiler to build a real binary")
        src = self.foreign / "nap.c"
        src.write_text("#include <unistd.h>\nint main(void){sleep(60);return 0;}\n")
        built = self.foreign / "nap"
        subprocess.run([cc, "-o", str(built), str(src)], check=True, capture_output=True)
        shutil.copy2(built, self.owner / "aa-gateway")  # as the installer places the daemons
        p = self._spawn([str(self.owner / "aa-gateway")], self.foreign)
        # A just-copied binary can take a while to start executing (first-launch validation):
        # wait until it maps its image so the test measures cleanup, not exec latency.
        deadline = time.monotonic() + 120
        while not H.common.pid_owned_by(p.pid, self.owner) and time.monotonic() < deadline:
            time.sleep(0.5)
        self.assertTrue(H.common.pid_owned_by(p.pid, self.owner), "precondition: daemon never started")
        self._lifecycle(p.pid)
        self.assertIsNotNone(p.wait(timeout=30))


if __name__ == "__main__":
    main(verbosity=2)
