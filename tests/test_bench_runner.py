"""Unit tests for the coverage benchmark harness (tests/bench/runner.py).

Run with the rest of the suite: python -m unittest discover -s tests

The bench *cases* need Docker and are not run here. The harness itself does not:
a case with no `compose` key points at a target that is already up, so the whole
run-and-judge path is exercised end to end against a local socket. What Docker
would add is `docker compose up` — the one step these tests skip.

The properties locked in are the ones that decide whether the benchmark measures
anything at all: a case without a negative control is rejected, a control that
expects `executed` is rejected, and a run that never tested anything is never
reported as a clean negative.
"""

import datetime
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock
from types import SimpleNamespace

TESTS_DIR = Path(__file__).resolve().parent
# Repo root for `rcekit`, this directory for `test_generator`'s local_target
# helper, and bench/ for the harness itself. Spelled out so the module imports
# the same way under `unittest discover -s tests` and `-m unittest tests....`.
sys.path.insert(0, str(TESTS_DIR.parent))
sys.path.insert(0, str(TESTS_DIR))
sys.path.insert(0, str(TESTS_DIR / "bench"))

import rcekit  # noqa: E402
import runner  # noqa: E402
from test_generator import REPO_ROOT, SCRIPT, local_target, sh_popen  # noqa: E402

BENCH_ROOT = Path(__file__).resolve().parent / "bench"


def minimal_case(**overrides):
    case = {
        "name": "example",
        "rce_class": "OS command injection",
        "target": "Example 1.0",
        # The default target is a port nothing listens on, which is the point for
        # the tests that use it as-is. It is also why the budget flags are here:
        # a closed loopback port answers with a RST on Linux and is silently
        # *dropped* on Windows, where each probe waits out the SYN retry instead
        # -- measured at ~2s per probe on this loopback. Unbounded, a case runs
        # the whole ladder twice, once for the vulnerable half and once for the
        # control, and pays that 2s every time: the unreachable-target case below
        # measured 1800s that way, against 9.1s bounded. Three probes prove
        # "nothing reached the target" exactly as well as forty do.
        #
        # Tests that override `invocation` with a live target are unaffected.
        "invocation": ["--verify-url", "http://127.0.0.1:1/?x=FUZZ", "--methods", "reflected",
                       "--max-payloads", "3", "--verify-timeout", "1"],
        "expect": "executed",
        # A *different* method, which is what makes the `class-attribution`
        # label below honest. The first version of this fixture ran `reflected`
        # in both halves and called the control class attribution anyway -- the
        # same mislabel the validation now refuses, sitting in the fixture 22
        # tests are built on.
        "negative_control": {"invocation": ["--verify-url", "http://127.0.0.1:1/?y=FUZZ",
                                            "--methods", "eval",
                                            "--max-payloads", "3", "--verify-timeout", "1"],
                             "expect": "negative",
                             # Required, like every shipped case declares. The
                             # fixture omitting it is how a kindless control
                             # stayed valid: 22 tests built one and nothing
                             # objected.
                             "kind": "class-attribution"},
    }
    case.update(overrides)
    return case


class ListingTestCase(unittest.TestCase):
    """`--list` printed file stems and loaded nothing.

    That made it useless as the check it looks like: a malformed case appeared in
    the listing exactly as a good one did, so "it shows up in --list" proved only
    that a file exists. The module's own rule is that a benchmark which quietly
    skips a malformed case reports fewer failures than reality, and a listing is
    the first place that shows."""

    def _run(self, cases_dir):
        import io
        from contextlib import redirect_stderr, redirect_stdout
        out, err = io.StringIO(), io.StringIO()
        original = runner.CASES_DIR
        runner.CASES_DIR = cases_dir
        try:
            with redirect_stdout(out), redirect_stderr(err):
                code = runner.main(["--list"])
        finally:
            runner.CASES_DIR = original
        return code, out.getvalue(), err.getvalue()

    def test_a_listing_of_sound_cases_succeeds(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            (path / "good.json").write_text(json.dumps(minimal_case()), encoding="utf-8")
            code, out, _ = self._run(path)
        self.assertEqual(code, 0)
        self.assertIn("good", out)

    def test_a_file_that_is_not_a_case_at_all_is_reported_not_raised(self):
        """`--list` names each unloadable case and carries on, and that promise is
        only as good as `load_case`'s.

        A case file is arbitrary JSON, so `validate_case` meets types nobody
        declared: a `null` root, a control whose `invocation` is a number. Both
        raised `TypeError` out of the listing loop, which catches `CaseError`, so
        one bad file ended the listing and hid every case after it. The shapes
        here are the reported one and a sibling it did not mention -- a class,
        not an instance."""
        shapes = {
            "null-root.json": "null",
            "number-root.json": "3",
            "control-invocation.json": json.dumps(
                minimal_case(negative_control={"invocation": 5, "kind": "class-attribution",
                                               "expect": "negative"})),
        }
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            for name, body in shapes.items():
                (path / name).write_text(body, encoding="utf-8")
            (path / "sound.json").write_text(json.dumps(minimal_case()), encoding="utf-8")
            code, out, err = self._run(path)

        self.assertNotEqual(code, 0)
        for name in shapes:
            with self.subTest(shape=name):
                self.assertIn(name[:-5], err,
                              f"{name} was not named in the listing")
        self.assertIn("sound", out,
                      "a later sound case was hidden by an earlier bad one")

    def test_a_path_that_cannot_be_opened_is_reported_too(self):
        """The contract covers the read, not only the parse.

        `load_case` guarded `validate_case` and left `open()` outside it, so a
        broken symlink, an unreadable file or one that vanished between discovery
        and loading raised `OSError` straight out of the listing loop -- the same
        defect as the shapes above, in the same function, one line earlier. The
        invariant belongs to the function, not to a block inside it."""
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            (path / "vanished.json")  # never created
            (path / "a-directory.json").mkdir()
            for name in ("vanished.json", "a-directory.json"):
                with self.subTest(path=name):
                    with self.assertRaises(runner.CaseError):
                        runner.load_case(path / name)

    def test_a_listing_carries_on_past_a_path_it_cannot_open(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            (path / "a-directory.json").mkdir()
            (path / "sound.json").write_text(json.dumps(minimal_case()), encoding="utf-8")
            code, out, err = self._run(path)
        self.assertNotEqual(code, 0)
        self.assertIn("a-directory", err)
        self.assertIn("sound", out, "a sound case was hidden by an unreadable one")

    def test_load_case_raises_only_case_errors(self):
        """The contract the listing rests on, stated where it is kept."""
        with tempfile.TemporaryDirectory() as directory:
            for body in ("null", "3", "[1, 2]", '"text"'):
                path = Path(directory) / "x.json"
                path.write_text(body, encoding="utf-8")
                with self.subTest(root=body):
                    with self.assertRaises(runner.CaseError):
                        runner.load_case(path)

    def test_a_malformed_case_is_named_in_the_listing_and_fails_it(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            broken = minimal_case()
            broken["negative_control"]["kind"] = "vibes"
            (path / "broken.json").write_text(json.dumps(broken), encoding="utf-8")
            code, out, err = self._run(path)
        self.assertNotEqual(code, 0, "a listing that includes a case it cannot "
                                     "load must not report success")
        self.assertIn("broken", out + err)
        self.assertIn("kind", err)


class CaseValidationTestCase(unittest.TestCase):
    """A malformed case must fail loudly. A benchmark that quietly skips cases
    reports fewer failures than reality — the one thing it must never do."""

    def test_a_control_with_no_kind_at_all_is_rejected(self):
        """Absent is outside the taxonomy too.

        The first version of this check read `kind is not None and kind not in
        CONTROL_KINDS`, which is a decision -- "a control may say nothing about
        what it proves" -- that appears in no prose and no test. The shipped
        cases all declare one, so the repository-wide check stayed green while
        `minimal_case` itself, the fixture 22 tests build on, had none."""
        case = minimal_case()
        case["negative_control"].pop("kind", None)
        with self.assertRaises(runner.CaseError) as raised:
            runner.validate_case(case)
        self.assertIn("kind", str(raised.exception))

    def test_a_control_kind_outside_the_taxonomy_is_rejected(self):
        """`kind` said what a control proves and nothing checked it, so it drifted:
        the `file` case called its control `class-attribution` while its own notes
        called it channel isolation. A label nothing validates is a label that
        describes the wrong thing to whatever reads it."""
        case = minimal_case()
        case["negative_control"]["kind"] = "vibes"
        with self.assertRaises(runner.CaseError) as raised:
            runner.validate_case(case)
        self.assertIn("kind", str(raised.exception))
        self.assertIn("vibes", str(raised.exception))

    def test_every_documented_kind_validates(self):
        """Membership is the whole check: a kind from the table is accepted.

        That it *describes* the control is the author's claim and a reviewer's
        job -- see the note in tests/bench/README.md."""
        for kind in runner.CONTROL_KINDS:
            with self.subTest(kind=kind):
                case = minimal_case()
                case["negative_control"]["kind"] = kind
                self.assertEqual(runner.validate_case(case)["name"], "example")

    def test_the_taxonomy_matches_the_one_the_bench_readme_documents(self):
        """The table readers trust and the tuple the runner enforces are the same
        set, or one of them is lying. Read from the table rather than repeated
        here, so a kind added to either has to reach the other."""
        table = (runner.BENCH_ROOT / "README.md").read_text(encoding="utf-8")

        def kinds_in(heading):
            start = table.index(heading)
            block = table[start:table.index("\n\n", start)]
            return sorted(re.findall(r"^\| `([a-z-]+)` \|", block, re.M))

        self.assertEqual(
            kinds_in("| Kind | What it proves |"), sorted(runner.CONTROL_KINDS),
            "the control kinds the harness accepts and the ones its README "
            "documents have drifted apart")

    def test_every_shipped_case_declares_a_kind_in_the_taxonomy(self):
        for path in runner.discover_cases():
            case = json.loads(path.read_text(encoding="utf-8"))
            with self.subTest(case=path.name):
                self.assertIn(case["negative_control"].get("kind"),
                              runner.CONTROL_KINDS)

    def test_a_well_formed_case_validates(self):
        self.assertEqual(runner.validate_case(minimal_case())["name"], "example")

    def test_every_required_key_is_enforced(self):
        for key in runner.REQUIRED_KEYS:
            case = minimal_case()
            del case[key]
            with self.assertRaises(runner.CaseError, msg=f"missing {key} must be rejected") as ctx:
                runner.validate_case(case)
            self.assertIn(key, str(ctx.exception))

    def test_a_case_without_a_negative_control_is_rejected(self):
        case = minimal_case()
        del case["negative_control"]
        with self.assertRaises(runner.CaseError):
            runner.validate_case(case)

    def test_a_control_that_reuses_the_vulnerable_invocation_is_rejected(self):
        # A "control" that runs the identical command against the identical
        # target measures nothing; it just doubles the runtime.
        case = minimal_case(negative_control={"kind": "class-attribution", "expect": "negative"})
        with self.assertRaises(runner.CaseError) as ctx:
            runner.validate_case(case)
        self.assertIn("measures nothing", str(ctx.exception))

    def test_an_explicitly_copied_control_invocation_is_rejected_too(self):
        # Key presence is not the test — what the control would actually run is.
        # Spelling the vulnerable invocation out again is the same non-control as
        # omitting it, and this case expects `needs-review`, where a duplicated
        # control would otherwise pass and prove nothing.
        case = minimal_case(
            expect="needs-review",
            negative_control={"invocation": list(minimal_case()["invocation"]),
                              "kind": "class-attribution",
                              "expect": "timing-sink"})
        with self.assertRaises(runner.CaseError) as ctx:
            runner.validate_case(case)
        self.assertIn("measures nothing", str(ctx.exception))

    def test_the_same_invocation_against_a_different_build_is_a_valid_control(self):
        # The patched-build control: identical command, different target. That is
        # the strongest control there is, so the duplication check must not
        # mistake it for a duplicate.
        case = minimal_case(vulhub_path="webmin/CVE-2019-15107",
                            negative_control={"vulhub_path": "webmin/patched",
                                              "kind": "patched-build",
                                              "expect": "negative"})
        self.assertEqual(runner.validate_case(case)["name"], "example")

    def test_a_control_may_not_expect_an_outcome_that_never_reached_the_target(self):
        # `error` and `nothing-tested` mean nothing was exercised, so such a
        # control would stay green with the detection engine entirely broken.
        for expectation in ("error", "nothing-tested"):
            case = minimal_case(negative_control={"invocation": ["--bogus"],
                                                  "kind": "class-attribution",
                                                  "expect": expectation})
            with self.assertRaises(runner.CaseError, msg=expectation) as ctx:
                runner.validate_case(case)
            self.assertIn("never exercised", str(ctx.exception))

    def test_a_control_may_expect_any_exercised_outcome(self):
        for expectation in runner.CONTROL_EXPECTATIONS:
            case = minimal_case(negative_control={"invocation": ["--other"],
                                                  "kind": "class-attribution",
                                                  "expect": expectation})
            self.assertEqual(runner.validate_case(case)["name"], "example", expectation)

    def test_the_vulnerable_half_may_still_expect_error(self):
        # Narrowing control expectations must not narrow the case's own: "an
        # unreachable target reports error, not negative" is worth pinning.
        self.assertEqual(runner.validate_case(minimal_case(expect="error"))["name"], "example")

    def test_validation_and_execution_read_the_same_control_plan(self):
        # The duplication the validator rejects must be the duplication the
        # runner would have run, so both go through control_plan.
        case = minimal_case(compose=["docker", "compose", "up", "-d"],
                            negative_control={"invocation": ["--other"], "kind": "class-attribution", "expect": "negative"})
        invocation, setup = runner.control_plan(case)
        self.assertEqual(invocation, ["--other"])
        self.assertEqual(runner.target_setup(setup), runner.target_setup(case))

    def test_a_control_expecting_the_execution_tier_is_rejected(self):
        case = minimal_case(negative_control={
            "invocation": ["--x"], "kind": "class-attribution",
            "expect": rcekit.EXECUTION_TIER})
        with self.assertRaises(runner.CaseError) as ctx:
            runner.validate_case(case)
        self.assertIn("contradiction", str(ctx.exception))

    def test_an_unknown_expectation_is_rejected(self):
        with self.assertRaises(runner.CaseError):
            runner.validate_case(minimal_case(expect="vulnerable"))

    def test_shipped_cases_all_validate(self):
        paths = runner.discover_cases(BENCH_ROOT / "cases")
        self.assertTrue(paths, "no bench cases found")
        for path in paths:
            runner.load_case(path)

    def test_shipped_cases_reference_files_that_exist(self):
        # A case pointing at a missing captured request fails only once someone
        # has waited for a container to boot. Catch it here instead.
        for path in runner.discover_cases(BENCH_ROOT / "cases"):
            case = runner.load_case(path)
            invocations = [case["invocation"], case["negative_control"].get("invocation", [])]
            for invocation in invocations:
                for arg in runner.expand_paths(invocation):
                    if arg.startswith(str(BENCH_ROOT)):
                        self.assertTrue(Path(arg).exists(), f"{path.name} references {arg}")


class ReportCheckingTestCase(unittest.TestCase):
    """Turning one RCEKit run into pass/fail."""

    def test_matching_verdict_passes(self):
        ok, detail = runner.check_report({"verdict": "executed", "counts": {"executed": 2}},
                                         "executed")
        self.assertTrue(ok)
        self.assertIn("executed", detail)

    def test_mismatched_verdict_fails_with_the_counts(self):
        ok, detail = runner.check_report(
            {"verdict": "negative", "counts": {"negative": 9}}, "executed")
        self.assertFalse(ok)
        self.assertIn("expected executed, got negative", detail)
        self.assertIn("negative=9", detail)

    def test_nothing_tested_is_not_a_negative(self):
        # The distinction the whole harness rests on: a run that built no probes
        # tested nothing, and must not satisfy a case expecting `negative`.
        ok, _ = runner.check_report({"verdict": "nothing-tested", "counts": {}}, "negative")
        self.assertFalse(ok)

    def test_expect_method_pins_the_method_that_proved_it(self):
        report = {"verdict": "executed", "counts": {"executed": 1},
                  "probes": [{"verdict": "executed", "method": "eval",
                              "environment": "unix", "context": "raw"}]}
        self.assertTrue(runner.check_report(report, "executed", "eval")[0])
        self.assertTrue(runner.check_report(report, "executed", "eval/unix/raw")[0])
        ok, detail = runner.check_report(report, "executed", "reflected")
        self.assertFalse(ok, "a confirmation from the wrong method must not satisfy the case")
        self.assertIn("not 'reflected'", detail)


class MarkdownTableTestCase(unittest.TestCase):
    def test_table_shows_verdict_control_and_result(self):
        table = runner.render_markdown([
            {"name": "a", "rce_class": "OS command injection", "target": "Webmin 1.910",
             "verdict": "executed", "control_verdict": "timing-sink",
             "methods": ["reflected", "reflected/unix/raw"], "passed": True},
            {"name": "b", "rce_class": "Expression injection", "target": "Struts2",
             "verdict": "negative", "control_verdict": "negative",
             "methods": [], "passed": False},
        ])
        self.assertIn("| Webmin 1.910 | `reflected` | **`executed`** | `timing-sink` | pass |",
                      table)
        self.assertIn("**FAIL**", table)
        # The composite signature is detail for a failure message, not for the
        # README table.
        self.assertNotIn("reflected/unix/raw", table)


class CaseTimeoutTestCase(unittest.TestCase):
    """A case may buy itself more clock, because the methods do not cost alike.

    The Webmin tier-ceiling control fires a timing regression and every probe in
    it is a real sleep: measured at 1174s against the live target, against a
    900s default. Cut short, the run reports `error` — so the case failed as
    though the tool had broken rather than as though the clock had run out, and
    the benchmark said nothing true about the thing it exists to check."""

    def _captured(self, case):
        """The timeout each half would be given, without running anything."""
        seen = []

        def fake_run_rcekit(invocation, python=None, timeout=900.0, run_in=None):
            seen.append(timeout)
            return {"verdict": "negative", "counts": {"negative": 1}, "probes": []}

        original = runner.run_rcekit
        runner.run_rcekit = fake_run_rcekit
        try:
            runner.run_case(case)
        finally:
            runner.run_rcekit = original
        return seen

    def test_without_a_timeout_both_halves_get_the_default(self):
        self.assertEqual(self._captured(minimal_case()), [900.0, 900.0])

    def test_a_case_timeout_covers_both_halves(self):
        self.assertEqual(self._captured(minimal_case(timeout=1500)), [1500, 1500])

    def test_an_explicit_zero_is_honoured_rather_than_defaulted_away(self):
        # `timeout or 900.0` replaced an explicit 0 with the fifteen-minute
        # default, so a case deliberately bounded to no time at all ran far
        # longer than it asked for. Validation does not reject zero and
        # run_rcekit already handles the expiry, so zero has to mean zero.
        self.assertEqual(self._captured(minimal_case(timeout=0)), [0, 0])

    def test_the_control_may_raise_its_own(self):
        # The common shape: the control is the slower half, because the method
        # that must NOT be promoted is usually the expensive one.
        case = minimal_case()
        case["negative_control"]["timeout"] = 2400
        self.assertEqual(self._captured(case), [900.0, 2400])

    def test_a_control_timeout_wins_over_the_case_one(self):
        case = minimal_case(timeout=1200)
        case["negative_control"]["timeout"] = 2400
        self.assertEqual(self._captured(case), [1200, 2400])

    def test_the_shipped_webmin_control_carries_one(self):
        # Without it this case cannot pass on any machine: the measured run is
        # longer than the default allows.
        case = runner.load_case(BENCH_ROOT / "cases" / "webmin-cve-2019-15107.json")
        self.assertGreater(case["negative_control"]["timeout"], 1174,
                           "the control's budget must exceed its measured runtime")


class ContainerisedRunTestCase(unittest.TestCase):
    """`run_in` puts the run inside the target's own network.

    A callback method needs the target's resolver to reach RCEKit's listener,
    and a resolver asks UDP 53. Rather than demand that port on the host, the
    run happens where it is free.
    """

    RUN_IN = {"image": "python:3.11-slim", "network": "bench_net", "ip": "172.28.0.10"}

    def _command(self, invocation, run_in=None, observe=None):
        """The argv run_rcekit would execute, without executing it."""
        seen = {}

        class _FakeSubprocess:
            @staticmethod
            def run(argv, capture_output=False, text=False, timeout=None, cwd=None):
                seen["argv"] = list(argv)
                if observe:
                    observe(argv, seen)
                return SimpleNamespace(returncode=0, stdout="", stderr="")

        original = runner.subprocess
        runner.subprocess = _FakeSubprocess
        try:
            runner.run_rcekit(invocation, run_in=run_in)
        finally:
            runner.subprocess = original
        return seen["argv"]

    def test_without_run_in_the_tool_runs_on_the_host_as_before(self):
        argv = self._command(["--verify-url", "http://x/?a=FUZZ"])
        self.assertNotIn("docker", argv)
        self.assertIn(str(runner.RCEKIT), argv)

    def test_the_container_joins_the_named_network_at_the_named_address(self):
        argv = self._command(["--verify-url", "http://solr:8983/?a=FUZZ"], self.RUN_IN)
        self.assertEqual(argv[:3], ["docker", "run", "--rm"])
        self.assertIn("--network", argv)
        self.assertEqual(argv[argv.index("--network") + 1], "bench_net")
        self.assertEqual(argv[argv.index("--ip") + 1], "172.28.0.10")
        self.assertIn(self.RUN_IN["image"], argv)

    def test_the_repository_is_mounted_read_only(self):
        # The container runs the tool; it has no business changing it.
        argv = self._command(["--verify-url", "http://solr:8983/?a=FUZZ"], self.RUN_IN)
        mounts = [argv[i + 1] for i, arg in enumerate(argv) if arg == "-v"]
        repo = [m for m in mounts if m.endswith(f"{runner.CONTAINER_REPO}:ro")]
        self.assertTrue(repo, f"the repository is not mounted read-only: {mounts}")

    def test_path_tokens_resolve_to_the_mount_point_not_the_host(self):
        # A host path is meaningless inside the container. This is the whole
        # reason cases name files with tokens rather than paths.
        argv = self._command(["-r", "{bench}/requests/webmin.txt"], self.RUN_IN)
        self.assertIn(f"{runner.CONTAINER_REPO}/tests/bench/requests/webmin.txt",
                      [arg.replace("\\", "/") for arg in argv])
        self.assertNotIn(str(runner.BENCH_ROOT), argv)

    def test_the_results_file_exists_before_the_container_starts(self):
        """The container writes the results, and it is not this process.

        With Docker's user-namespace remapping, container root is a
        subordinate host UID, so a 0700 directory owned by the runner is not
        writable from inside. The file never appeared, `run_rcekit` found no
        JSON, and the case reported `nothing-tested` -- detection found
        nothing, rather than the channel having been shut. Naming the wrong
        cause is the failure this harness exists to avoid.

        Pre-creating the file is what makes it writable without granting the
        directory away, so this pins the file being there when the container
        is launched rather than the mode bits, which Windows does not keep.
        """
        landed = {}

        def observe(argv, seen):
            out = argv[argv.index("--detect-json") + 1]
            # rsplit, not split: a Windows mount reads `C:\\path:/out`, and
            # splitting on every colon eats the drive letter.
            host_dir = [argv[i + 1].rsplit(":", 1)[0] for i, a in enumerate(argv)
                        if a == "-v" and argv[i + 1].endswith(runner.CONTAINER_OUT)]
            landed["container_path"] = out
            landed["exists"] = os.path.isfile(
                os.path.join(host_dir[0], os.path.basename(out)))

        self._command(["--verify-url", "http://solr:8983/?a=FUZZ"], self.RUN_IN,
                      observe=observe)
        self.assertEqual(landed["container_path"],
                         f"{runner.CONTAINER_OUT}/results.json")
        self.assertTrue(landed["exists"],
                        "the results file was not created before the container ran")

    def test_run_in_needs_an_image_and_a_network(self):
        for missing in ("image", "network"):
            run_in = {key: value for key, value in self.RUN_IN.items() if key != missing}
            with self.subTest(missing=missing):
                with self.assertRaises(runner.CaseError) as raised:
                    runner.validate_case(minimal_case(run_in=run_in))
                self.assertIn(missing, str(raised.exception))

    def test_run_in_must_be_an_object(self):
        with self.assertRaises(runner.CaseError):
            runner.validate_case(minimal_case(run_in="python:3.11-slim"))

    def test_a_tier_the_engine_can_emit_is_a_tier_a_case_can_expect(self):
        """The whitelists were written out by hand and had drifted.

        Neither `lookup-sink` nor `deserialization-sink` was in either, so a
        case for `lookup` or `deser` could not be loaded, let alone run -- and
        nobody found out until one was written. Both read from
        DETECTION_METHODS now, so this cannot drift again.
        """
        import rcekit
        for name, method in rcekit.DETECTION_METHODS.items():
            with self.subTest(method=name):
                self.assertIn(method.tier, runner.VALID_EXPECTATIONS)
                if method.tier != rcekit.EXECUTION_TIER:
                    # A control may expect it: the target was exercised and the
                    # tool did not claim execution, which is what a control
                    # measures.
                    self.assertIn(method.tier, runner.CONTROL_EXPECTATIONS)
        self.assertNotIn(rcekit.EXECUTION_TIER, runner.CONTROL_EXPECTATIONS)


class SharedTargetTestCase(unittest.TestCase):
    """Bringing the container up twice is the largest fixed cost in a case, and
    both halves usually hit the same one.

    It is not free to skip. The teardown between the halves is `down -v`, so
    the control has always met a *fresh* target; a case whose vulnerable half
    writes a file or plants a shell would otherwise hand its control a target
    it had already altered, and a control measured against a contaminated
    target measures nothing. So the saving is opt-in, the default is the old
    behaviour, and a case may only opt in when its halves really do resolve to
    the same target.
    """

    class _FakeSubprocess:
        """Stands in for the runner's `subprocess`, recording compose argv."""

        def __init__(self, returncode=0, stderr=""):
            self.calls = []
            self.returncode = returncode
            self.stderr = stderr

        def run(self, argv, cwd=None, capture_output=False, text=False):
            self.calls.append(list(argv))
            return SimpleNamespace(returncode=self.returncode, stdout="",
                                   stderr=self.stderr)

    def _compose_calls(self, case, returncode=0, stderr=""):
        """Which compose commands a case would run, without running anything."""
        fake = self._FakeSubprocess(returncode, stderr)

        def fake_run_rcekit(invocation, python=None, timeout=900.0, run_in=None):
            return {"verdict": "negative", "counts": {"negative": 1}, "probes": []}

        original_sub, original_run = runner.subprocess, runner.run_rcekit
        runner.subprocess, runner.run_rcekit = fake, fake_run_rcekit
        try:
            outcome = runner.run_case(case)
        finally:
            runner.subprocess, runner.run_rcekit = original_sub, original_run
        return [call[-1] for call in fake.calls], outcome

    @staticmethod
    def _composed(**overrides):
        """A case that manages containers, so compose commands are observable."""
        return minimal_case(compose=["docker", "compose", "up", "-d"],
                            compose_down=["docker", "compose", "down", "-v"],
                            **overrides)

    def test_by_default_each_half_gets_a_fresh_target(self):
        # The property the default protects: the control never inherits
        # whatever the vulnerable half did to the target.
        calls, _ = self._compose_calls(self._composed())
        self.assertEqual(calls, ["-d", "-v", "-d", "-v"])

    def test_a_case_may_share_one_target_across_both_halves(self):
        calls, outcome = self._compose_calls(self._composed(share_target=True))
        self.assertEqual(calls, ["-d", "-v"])
        # Both halves still ran and were judged -- the saving is the container,
        # not a skipped control.
        self.assertIn("vulnerable_ok", outcome)
        self.assertIn("control_ok", outcome)
        self.assertIn("control_verdict", outcome)

    def test_a_failed_shared_up_does_not_swallow_the_reason(self):
        # Proceeding with a target that never came up would leave both halves
        # waiting out a readiness timeout and reporting that instead, which
        # names the wrong failure. Each half manages its own and says so.
        reason = "Bind for 0.0.0.0:8080 failed: port is already allocated"
        calls, outcome = self._compose_calls(self._composed(share_target=True),
                                             returncode=1, stderr=reason)
        # The reason compose gave reaches both halves. This used to assert the
        # bare string `compose up failed`, which is the message that swallowed
        # it -- the test pinned the defect its own name describes.
        self.assertIn(reason, outcome["vulnerable_detail"])
        self.assertIn(reason, outcome["control_detail"])
        self.assertIn("compose up failed", outcome["vulnerable_detail"])
        self.assertFalse(outcome["passed"])
        # Nothing was torn down, because nothing came up.
        self.assertNotIn("-v", calls)

    def test_keep_up_still_leaves_a_shared_target_running(self):
        fake = self._FakeSubprocess()

        def fake_run_rcekit(invocation, python=None, timeout=900.0, run_in=None):
            return {"verdict": "negative", "counts": {"negative": 1}, "probes": []}

        original_sub, original_run = runner.subprocess, runner.run_rcekit
        runner.subprocess, runner.run_rcekit = fake, fake_run_rcekit
        try:
            runner.run_case(self._composed(share_target=True), keep_up=True)
        finally:
            runner.subprocess, runner.run_rcekit = original_sub, original_run
        self.assertEqual([call[-1] for call in fake.calls], ["-d"])

    def test_keep_up_does_not_cost_an_unshared_case_its_teardown(self):
        """`--keep-up` is about what survives the run, not about what the
        control is measured against.

        A case that does not set `share_target` is saying its halves cannot meet
        the same container -- `tomcat-cve-2017-12615` is the first here to mean
        it, because both halves write files into the web root. Skipping the
        teardown between the halves under `--keep-up` handed the control the
        container the vulnerable half had just written to, and compose reused it
        rather than starting a fresh one: the sequence was up, up. The control
        was then measured against a contaminated target while the case still
        claimed it never could be.

        The teardown between the halves stays. The one after the last half is
        the one the flag is for, and it is still skipped."""
        fake = self._FakeSubprocess()

        def fake_run_rcekit(invocation, python=None, timeout=900.0, run_in=None):
            return {"verdict": "negative", "counts": {"negative": 1}, "probes": []}

        original_sub, original_run = runner.subprocess, runner.run_rcekit
        runner.subprocess, runner.run_rcekit = fake, fake_run_rcekit
        try:
            runner.run_case(self._composed(), keep_up=True)
        finally:
            runner.subprocess, runner.run_rcekit = original_sub, original_run
        self.assertEqual(
            [call[-1] for call in fake.calls], ["-d", "-v", "-d"],
            "the halves of an unshared case must not meet the same container, "
            "and the last one is the only target --keep-up leaves running")

    def test_a_control_overriding_only_its_teardown_still_shares_the_container(self):
        """Target identity is what *starts* the target, not what stops it.

        A control may override `compose_down` alone -- to keep its volumes, say --
        while inheriting the `vulhub_path` and `compose` that bring the target up.
        Both halves then land on the same container, so the teardown between them
        is mandatory. Comparing the whole setup called them different targets and
        skipped it, which put back the contamination the comparison exists to
        prevent: measured as up, up, with the control reusing the container the
        vulnerable half had written to."""
        case = self._composed()
        # Same `compose`, so the same container comes up for both halves.
        case["negative_control"]["compose_down"] = ["docker", "compose", "down"]
        fake = self._FakeSubprocess()

        def fake_run_rcekit(invocation, python=None, timeout=900.0, run_in=None):
            return {"verdict": "negative", "counts": {"negative": 1}, "probes": []}

        original_sub, original_run = runner.subprocess, runner.run_rcekit
        runner.subprocess, runner.run_rcekit = fake, fake_run_rcekit
        try:
            runner.run_case(case, keep_up=True)
        finally:
            runner.subprocess, runner.run_rcekit = original_sub, original_run
        self.assertEqual(
            [call[-1] for call in fake.calls], ["-d", "-v", "-d"],
            "a control that overrides only its teardown still meets the "
            "container the vulnerable half brought up")

    def test_keep_up_spares_a_control_that_brings_up_its_own_target(self):
        """The teardown between the halves answers contamination, so it applies
        where contamination is possible and not everywhere.

        A patched-build control brings up a different target. Nothing of the
        vulnerable half can reach it, and tearing that half down anyway would
        destroy the environment an operator passing `--keep-up` after a failure
        most wants to look at. Both stay up here; only a shared resolution
        forces the teardown."""
        case = self._composed()
        case["negative_control"]["compose"] = [
            "docker", "compose", "-p", "patched", "up", "-d"]
        case["negative_control"]["compose_down"] = [
            "docker", "compose", "-p", "patched", "down", "-v"]
        fake = self._FakeSubprocess()

        def fake_run_rcekit(invocation, python=None, timeout=900.0, run_in=None):
            return {"verdict": "negative", "counts": {"negative": 1}, "probes": []}

        original_sub, original_run = runner.subprocess, runner.run_rcekit
        runner.subprocess, runner.run_rcekit = fake, fake_run_rcekit
        try:
            runner.run_case(case, keep_up=True)
        finally:
            runner.subprocess, runner.run_rcekit = original_sub, original_run
        self.assertEqual(
            [call[-1] for call in fake.calls], ["-d", "-d"],
            "a control with its own target cannot contaminate anything, so "
            "--keep-up should leave the vulnerable half up too")

    def test_sharing_a_target_the_halves_do_not_share_is_rejected(self):
        # A patched-build control brings up its own container, so there is
        # nothing to share. Left set, the key would read as though the two
        # halves met the same target when they never could.
        case = self._composed(share_target=True)
        case["negative_control"]["vulhub_path"] = "struts2/s2-001"
        with self.assertRaises(runner.CaseError) as raised:
            runner.validate_case(case)
        self.assertIn("share_target", str(raised.exception))

    def test_share_target_must_be_a_boolean(self):
        with self.assertRaises(runner.CaseError):
            runner.validate_case(self._composed(share_target="yes"))

    def test_a_case_that_does_not_share_still_validates(self):
        runner.validate_case(self._composed(share_target=False))
        runner.validate_case(self._composed())


class TeardownTestCase(unittest.TestCase):
    """A case that brings a container up gets it taken down again.

    This is the harness's own version of the bug it was built to catch: a
    claim about something nobody checked. `compose_command` read the down
    command as ``case.get("compose_down", [])``, `take_down` reads an empty
    command as "no containers here", and so a case that spelled out its
    `compose` without spelling out its `compose_down` reported `pass` and left
    its container running. Four of the eighteen cases were written that way,
    all four only to add ``--build`` to the up.

    What it cost, measured on the 3.19.0 sweep: `gitlist-cve-2018-1000533-argv`
    passed and kept :8080 for the next hour, and seven later cases that publish
    that port failed in turn on `port is already allocated`. Every one of the
    seven re-ran green on a free port. A harness that turns one leak into eight
    red rows is worse than no harness, because the rows look like findings.
    """

    _FakeSubprocess = SharedTargetTestCase._FakeSubprocess
    _compose_calls = SharedTargetTestCase._compose_calls

    def test_spelling_out_the_up_does_not_withdraw_the_teardown(self):
        # No `compose_down`: the standard one, in the directory the up ran in.
        case = minimal_case(compose=["docker", "compose", "up", "-d", "--build"])
        calls, _ = self._compose_calls(case)
        self.assertEqual(calls, ["--build", "-v", "--build", "-v"])

    def test_an_empty_compose_down_is_the_one_way_to_keep_a_container(self):
        # Still possible, but now only on purpose rather than by omission.
        case = minimal_case(compose=["docker", "compose", "up", "-d"], compose_down=[])
        calls, _ = self._compose_calls(case)
        self.assertEqual(calls, ["-d", "-d"])

    def test_an_explicit_compose_down_is_untouched(self):
        case = minimal_case(compose=["docker", "compose", "up", "-d"],
                            compose_down=["docker", "compose", "down"])
        calls, _ = self._compose_calls(case)
        self.assertEqual(calls, ["-d", "down", "-d", "down"])

    def test_a_case_with_no_containers_still_runs_no_compose(self):
        self.assertIsNone(runner.compose_command(minimal_case(), "up"))
        self.assertIsNone(runner.compose_command(minimal_case(), "down"))

    def test_every_real_case_that_comes_up_also_goes_down(self):
        """The regression test, over the shipped cases rather than a fixture.

        A fixture proves the function; this proves the corpus. Both halves of
        every case are checked, because a control brings up its own target
        wherever it does not share one.
        """
        for path in runner.discover_cases(BENCH_ROOT / "cases"):
            case = runner.load_case(path)
            _control_invocation, control_case = runner.control_plan(case)
            for label, half in (("case", case), ("control", control_case)):
                with self.subTest(case=path.stem, half=label):
                    if runner.compose_command(half, "up") is None:
                        continue  # targets something already running
                    self.assertIsNotNone(
                        runner.compose_command(half, "down"),
                        f"{path.stem} ({label}) brings a container up and "
                        f"leaves it running")


class HarnessEndToEndTestCase(unittest.TestCase):
    """The run-and-judge path against a real socket, with no Docker involved.

    A case with no `compose` key targets something already running, which is
    what makes this possible — and is also a real mode for anyone benchmarking
    a target they started by hand."""

    def _case(self, base, **overrides):
        return minimal_case(
            invocation=["--verify-url", f"{base}/?host=FUZZ", "--methods", "reflected"],
            negative_control={"invocation": ["--verify-url", f"{base}/safe?host=FUZZ",
                                             "--methods", "reflected"],
                              "expect": "negative"},
            **overrides)

    def test_a_vulnerable_target_with_a_clean_control_passes(self):
        import os

        def route(method, path, params, headers, body):
            if path.startswith("/safe"):
                return 200, "<html>nothing executes here</html>"
            pipe = sh_popen("echo " + params.get("host", "") + " 2>&1")
            out = pipe.read()
            pipe.close()
            return 200, out

        with local_target(route) as base:
            outcome = runner.run_case(self._case(base))
        self.assertTrue(outcome["vulnerable_ok"], outcome["vulnerable_detail"])
        self.assertTrue(outcome["control_ok"], outcome["control_detail"])
        self.assertTrue(outcome["passed"])
        self.assertEqual(outcome["verdict"], "executed")
        self.assertIn("reflected", outcome["methods"])

    def test_a_control_that_starts_confirming_fails_the_case(self):
        # The failure mode negative controls exist to catch: if the "clean"
        # endpoint also confirms, the case must fail even though the vulnerable
        # half is perfect.
        import os

        def route(method, path, params, headers, body):
            pipe = sh_popen("echo " + params.get("host", "") + " 2>&1")
            out = pipe.read()
            pipe.close()
            return 200, out

        with local_target(route) as base:
            outcome = runner.run_case(self._case(base))
        self.assertTrue(outcome["vulnerable_ok"], outcome["vulnerable_detail"])
        self.assertFalse(outcome["control_ok"])
        self.assertFalse(outcome["passed"], "a confirming control must fail the case")

    def test_a_patched_target_fails_the_vulnerable_half(self):
        with local_target(lambda *a: (200, "<html>patched</html>")) as base:
            outcome = runner.run_case(self._case(base))
        self.assertFalse(outcome["vulnerable_ok"])
        self.assertTrue(outcome["control_ok"])
        self.assertFalse(outcome["passed"])

    def test_an_unreachable_target_is_an_error_not_a_negative(self):
        # Reporting a dead target as `negative` would read as "not vulnerable",
        # which is the misreport this whole project exists to avoid.
        case = minimal_case(
            # Bounded for the same reason minimal_case's default is: this proves
            # a dead target reports `error`, and three probes prove it as well as
            # the whole ladder does. On Windows, where a closed port is dropped
            # rather than refused, this test measured 1800s unbounded and 9.1s
            # bounded -- on its own, longer than the other 534 tests together.
            invocation=["--verify-url", "http://127.0.0.1:9/?x=FUZZ", "--methods", "reflected",
                        "--max-payloads", "3", "--verify-timeout", "1"],
            expect="error")
        outcome = runner.run_case(case)
        self.assertEqual(outcome["verdict"], "error")
        self.assertTrue(outcome["vulnerable_ok"], outcome["vulnerable_detail"])


class RunnerCLITestCase(unittest.TestCase):
    def test_list_prints_the_shipped_cases(self):
        import contextlib
        import io
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            code = runner.main(["--list", "--cases-dir", str(BENCH_ROOT / "cases")])
        self.assertEqual(code, 0)
        self.assertIn("webmin-cve-2019-15107", buffer.getvalue())

    def test_an_unknown_case_name_is_an_error(self):
        import contextlib
        import io
        with contextlib.redirect_stderr(io.StringIO()):
            code = runner.main(["--case", "no-such-case", "--cases-dir",
                                str(BENCH_ROOT / "cases")])
        self.assertEqual(code, 2)

    def test_no_selection_is_refused(self):
        import contextlib
        import io
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            runner.main(["--cases-dir", str(BENCH_ROOT / "cases")])


class DetectJsonTestCase(unittest.TestCase):
    """--detect-json is the channel the harness reads. Its contract is tested
    here rather than in the harness, because the harness only trusts it."""

    def test_overall_verdict_prefers_the_finding_over_the_majority(self):
        import rcekit
        many_negatives = [{"verdict": "negative"}] * 99
        self.assertEqual(
            rcekit.overall_detection_verdict(many_negatives + [{"verdict": "executed"}]),
            "executed")
        self.assertEqual(
            rcekit.overall_detection_verdict(many_negatives + [{"verdict": "timing-sink"}]),
            "timing-sink")

    def test_no_probes_is_nothing_tested_not_negative(self):
        import rcekit
        self.assertEqual(rcekit.overall_detection_verdict([]), "nothing-tested")

    def test_error_only_when_nothing_reached_the_target(self):
        import rcekit
        self.assertEqual(rcekit.overall_detection_verdict([{"verdict": "error"}] * 3), "error")
        # Some probes errored but others landed and came back clean: that is a
        # real negative, not an untested run.
        self.assertEqual(
            rcekit.overall_detection_verdict([{"verdict": "error"}, {"verdict": "negative"}]),
            "negative")

    def test_written_file_carries_the_verdict_counts_and_probes(self):
        import rcekit
        probes = [{"verdict": "executed", "method": "reflected", "environment": "unix",
                   "context": "raw", "payload": "; id", "detail": "computed"},
                  {"verdict": "negative", "method": "reflected", "environment": "unix",
                   "context": "raw", "payload": "| id", "detail": ""}]
        with tempfile.TemporaryDirectory() as tmp:
            path = str(Path(tmp) / "out.json")
            rcekit.write_detection_json(path, probes, "http://t/FUZZ", ["reflected"],
                                        rcekit.new_run_id())
            with open(path, encoding="utf-8") as handle:
                written = json.load(handle)
        self.assertEqual(written["verdict"], "executed")
        self.assertEqual(written["counts"], {"executed": 1, "negative": 1})
        self.assertEqual(written["target"], "http://t/FUZZ")
        self.assertEqual(written["methods"], ["reflected"])
        self.assertEqual(len(written["probes"]), 2)
        self.assertEqual(written["rcekit_version"], rcekit.__version__)

    def test_a_payload_containing_a_newline_survives_the_round_trip(self):
        # The reason this channel exists: line-oriented parsing of the text
        # report splits such a payload in half.
        import rcekit
        payload = "\necho RKABCDE$((1+2))RKFGHIJ"
        with tempfile.TemporaryDirectory() as tmp:
            path = str(Path(tmp) / "out.json")
            rcekit.write_detection_json(
                path, [{"verdict": "executed", "method": "reflected", "environment": "unix",
                        "context": "raw", "payload": payload, "detail": ""}],
                "http://t", ["reflected"], rcekit.new_run_id())
            with open(path, encoding="utf-8") as handle:
                written = json.load(handle)
        self.assertEqual(written["probes"][0]["payload"], payload)


class ReportIdentityTestCase(unittest.TestCase):
    """A report has to say which invocation wrote it.

    A run that refuses to start exits non-zero *before* the writer is reached,
    so the report the previous run left stays on disk byte for byte. Measured
    against 3.19.0: a clean run wrote a report, a second invocation to the same
    path with an unknown `--methods` name exited 1, and the earlier report was
    byte-identical -- with nothing in the file and nothing in the schema to tell
    it from a fresh one. The exit status already answers whether the run started;
    these fields answer whether this file came from it.
    """

    ROW = [{"verdict": "negative", "method": "reflected", "environment": "unix",
            "context": "raw", "payload": "; id", "detail": ""}]

    def _write(self, path, run_id=None, results=None):
        rcekit.write_detection_json(
            path, self.ROW if results is None else results,
            "http://t/FUZZ", ["reflected"], run_id or rcekit.new_run_id())
        with open(path, encoding="utf-8") as handle:
            return json.load(handle)

    def test_the_report_carries_the_run_id_it_was_given(self):
        # Passed in rather than minted inside the writer, because the caller has
        # to print the same value: an id only the file knows is not a correlation.
        with tempfile.TemporaryDirectory() as tmp:
            written = self._write(str(Path(tmp) / "out.json"), run_id="abc123")
        self.assertEqual(written["run_id"], "abc123")

    def test_two_invocations_get_different_ids(self):
        self.assertNotEqual(rcekit.new_run_id(), rcekit.new_run_id())

    def test_the_id_is_not_derived_from_the_run(self):
        """Two runs against the same target with the same flags are exactly the
        pair a caller needs to tell apart, so nothing deterministic can decide
        the id."""
        with tempfile.TemporaryDirectory() as tmp:
            first = self._write(str(Path(tmp) / "a.json"))
            second = self._write(str(Path(tmp) / "b.json"))
        self.assertEqual(first["target"], second["target"])
        self.assertEqual(first["methods"], second["methods"])
        self.assertNotEqual(first["run_id"], second["run_id"])

    def test_generated_at_is_a_tz_aware_utc_stamp(self):
        with tempfile.TemporaryDirectory() as tmp:
            written = self._write(str(Path(tmp) / "out.json"))
        stamp = datetime.datetime.fromisoformat(written["generated_at"])
        self.assertIsNotNone(stamp.tzinfo,
                             "a naive stamp cannot be compared across hosts")
        self.assertEqual(stamp.utcoffset(), datetime.timedelta(0))

    def test_generated_at_dates_this_run(self):
        before = datetime.datetime.now(datetime.timezone.utc)
        with tempfile.TemporaryDirectory() as tmp:
            written = self._write(str(Path(tmp) / "out.json"))
        after = datetime.datetime.now(datetime.timezone.utc)
        stamp = datetime.datetime.fromisoformat(written["generated_at"])
        self.assertLessEqual(before, stamp)
        self.assertLessEqual(stamp, after)

    def test_the_existing_fields_are_untouched(self):
        """Additive, so a caller reading the old six keeps reading them."""
        with tempfile.TemporaryDirectory() as tmp:
            written = self._write(str(Path(tmp) / "out.json"))
        for key in ("rcekit_version", "target", "methods", "verdict", "counts",
                    "probes"):
            self.assertIn(key, written)

    def test_a_failed_write_leaves_the_previous_report_intact(self):
        """A plain truncating open destroyed the previous report as well as the
        new one, and a truncated document is worse than a stale one: a stale
        report is answered by comparing the run id, while a truncated one fails
        to parse at all."""
        with tempfile.TemporaryDirectory() as tmp:
            path = str(Path(tmp) / "out.json")
            first = self._write(path, run_id="keepme")
            with open(path, "rb") as handle:
                before = handle.read()
            with self.assertRaises(TypeError):
                rcekit.write_detection_json(
                    path, [{"verdict": "negative", "detail": object()}],
                    "http://t/FUZZ", ["reflected"], rcekit.new_run_id())
            with open(path, "rb") as handle:
                self.assertEqual(handle.read(), before)
            with open(path, encoding="utf-8") as handle:
                self.assertEqual(json.load(handle)["run_id"], first["run_id"])

    def test_a_failed_write_leaves_no_staging_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = str(Path(tmp) / "out.json")
            with self.assertRaises(TypeError):
                rcekit.write_detection_json(
                    path, [{"verdict": "negative", "detail": object()}],
                    "http://t/FUZZ", ["reflected"], rcekit.new_run_id())
            self.assertEqual(sorted(os.listdir(tmp)), [],
                             "a staged write left debris beside the target")


class ReportIdentityCLITestCase(unittest.TestCase):
    """The correlation at the level a caller actually uses it.

    The unit tests above pin the fields. These two are the pair that would have
    caught the original defect: the id the run announces, and what a path reused
    after a refusal to run still holds.
    """

    RUN_RE = re.compile(r"results written to .* \(run ([0-9a-f]+)\)")

    def _run(self, *args):
        return subprocess.run(
            [sys.executable, str(SCRIPT), "--acknowledge-consent", *args],
            cwd=str(REPO_ROOT), capture_output=True, text=True, timeout=180,
        )

    def test_the_announced_id_is_the_id_in_the_file(self):
        """A dead port on purpose: the report is written regardless of outcome,
        and the correlation is what is under test rather than any verdict."""
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "out.json"
            result = self._run("--verify-url", "http://127.0.0.1:1/?q=FUZZ",
                               "--methods", "reflected", "--max-payloads", "1",
                               "--detect-json", str(path))
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            match = self.RUN_RE.search(result.stdout)
            self.assertIsNotNone(match, result.stdout)
            with open(path, encoding="utf-8") as handle:
                written = json.load(handle)
        self.assertEqual(written["run_id"], match.group(1))

    def test_a_refusal_to_run_leaves_the_previous_report_recognisable(self):
        """The measured defect. The stale report is still there -- deliberately,
        because overwriting it would destroy the evidence the previous run left
        -- and it is now recognisable as the previous one."""
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "out.json"
            rcekit.write_detection_json(
                str(path), [{"verdict": "executed", "method": "reflected",
                             "environment": "unix", "context": "raw",
                             "payload": "; id", "detail": "computed"}],
                "http://t/FUZZ", ["reflected"], "theearlierrun")
            refused = self._run("--verify-url", "http://127.0.0.1:1/?q=FUZZ",
                                "--methods", "nosuchmethod",
                                "--detect-json", str(path))
            self.assertEqual(refused.returncode, 1, refused.stdout)
            self.assertIsNone(self.RUN_RE.search(refused.stdout),
                              "a run that never started announced a report")
            with open(path, encoding="utf-8") as handle:
                written = json.load(handle)
        # Preserved, and distinguishable: the caller compares the id it was given
        # against the id in the file and finds it is not its own.
        self.assertEqual(written["run_id"], "theearlierrun")
        self.assertEqual(written["verdict"], "executed")


# A directory whose mode this process is actually subject to. Root bypasses
# the check, and Windows keeps no mode bits worth setting, so neither can
# host the classes below.
MODE_BITS_BIND = (os.name != "nt"
                  and getattr(os, "geteuid", lambda: 0)() != 0)


@unittest.skipUnless(MODE_BITS_BIND,
                     "needs a POSIX host and a non-root user for mode bits to bind")
class ReportDirectoryPermissionTestCase(unittest.TestCase):
    """A report has to be published where only the report itself is writable.

    An atomic replace creates a sibling and renames it, and both need write
    permission on the **directory**. :func:`runner.run_rcekit` deliberately
    withholds it: the report is pre-created at mode `0666` inside a directory at
    `0711`, so a container under Docker user-namespace remapping can write that
    one file and create nothing beside it -- "nobody else can create, replace or
    unlink entries here", as the harness puts it. A writer that only ever staged
    raised `PermissionError` there, published nothing, and every bench case read
    `nothing-tested`, which is the one false clean that harness exists to
    prevent.

    The harness case turns on the container being a different UID, which a test
    cannot arrange. A directory this process itself cannot create in is the
    faithful stand-in, and it exercises the same branch.
    """

    ROW = [{"verdict": "negative", "method": "reflected", "environment": "unix",
            "context": "raw", "payload": "; id", "detail": ""}]

    def _write(self, path, run_id):
        rcekit.write_detection_json(path, self.ROW, "http://t/FUZZ", ["reflected"],
                                    run_id)

    def test_a_directory_that_forbids_creating_a_sibling_still_publishes(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = str(Path(tmp) / "results.json")
            self._write(path, "thefirstrun")
            os.chmod(tmp, 0o500)          # read and traverse, create nothing
            try:
                self._write(path, "thesecondrun")
                with open(path, encoding="utf-8") as handle:
                    written = json.load(handle)
                left = sorted(os.listdir(tmp))
            finally:
                os.chmod(tmp, 0o700)      # so the directory can be cleaned up
        self.assertEqual(written["run_id"], "thesecondrun",
                         "the report was not published on the fallback path")
        self.assertEqual(left, ["results.json"],
                         "the fallback left staging debris behind")

    def test_the_report_is_still_valid_json_on_that_path(self):
        """The fallback writes in place, so a half-written document here would
        be the failure mode the staged write exists to prevent. Serialising
        before anything is opened is what keeps the two independent."""
        with tempfile.TemporaryDirectory() as tmp:
            path = str(Path(tmp) / "results.json")
            self._write(path, "first")
            os.chmod(tmp, 0o500)
            try:
                with self.assertRaises(TypeError):
                    rcekit.write_detection_json(
                        path, [{"verdict": "negative", "detail": object()}],
                        "http://t/FUZZ", ["reflected"], "second")
                with open(path, encoding="utf-8") as handle:
                    written = json.load(handle)
            finally:
                os.chmod(tmp, 0o700)
        self.assertEqual(written["run_id"], "first",
                         "an unencodable value truncated the previous report")


@unittest.skipUnless(MODE_BITS_BIND,
                     "needs a POSIX host and a non-root user for mode bits to bind")
class ReportModePreservedTestCase(unittest.TestCase):
    """A restrictive mode on an existing report survives its replacement.

    The staging file is created under the current umask, so replacing a report an
    operator had set to `0600` published it at `0644`. The truncating write this
    replaced did not have that regression, because it kept the inode and with it
    the mode. The report carries the target URL and every probe's evidence, so
    this is access to engagement data rather than a tidiness point.
    """

    ROW = [{"verdict": "negative", "method": "reflected", "environment": "unix",
            "context": "raw", "payload": "; id", "detail": ""}]

    def _write(self, path, run_id):
        rcekit.write_detection_json(path, self.ROW, "http://t/FUZZ", ["reflected"],
                                    run_id)

    def _mode(self, path):
        return stat.S_IMODE(os.stat(path).st_mode)

    def test_an_existing_restrictive_mode_survives_the_replacement(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = str(Path(tmp) / "results.json")
            self._write(path, "first")
            os.chmod(path, 0o600)
            self._write(path, "second")
            mode = self._mode(path)
            with open(path, encoding="utf-8") as handle:
                written = json.load(handle)
        self.assertEqual(mode, 0o600, "the replacement was published under the umask")
        self.assertEqual(written["run_id"], "second", "the report was not replaced")

    def test_a_mode_wider_than_the_umask_survives_too(self):
        """Preserved, not tightened. The harness pre-creates its report at `0666`
        precisely so a container can write it, and a writer that silently
        narrowed that would break the case it was meant to keep working."""
        with tempfile.TemporaryDirectory() as tmp:
            path = str(Path(tmp) / "results.json")
            self._write(path, "first")
            os.chmod(path, 0o666)
            self._write(path, "second")
            mode = self._mode(path)
        self.assertEqual(mode, 0o666)

    def test_a_report_that_did_not_exist_gets_no_mode_it_never_had(self):
        """Only ever *preserved*. A first report is created under the umask
        exactly as before, which is why this compares against a plain open in
        the same directory rather than against a literal."""
        with tempfile.TemporaryDirectory() as tmp:
            reference = str(Path(tmp) / "reference.json")
            with open(reference, "w", encoding="utf-8") as handle:
                handle.write("{}")
            path = str(Path(tmp) / "results.json")
            self._write(path, "first")
            self.assertEqual(self._mode(path), self._mode(reference))


class ReportFallbackTestCase(unittest.TestCase):
    """The fallback branch itself, on every platform.

    `ReportDirectoryPermissionTestCase` reproduces the harness case faithfully and
    so can only run where mode bits bind. This one refuses the rename directly, to
    keep the branch covered on a host where that one skips -- and because the two
    halves of an atomic replace can fail independently: a directory may allow
    creating a sibling and still refuse to rename over the target.
    """

    ROW = [{"verdict": "negative", "method": "reflected", "environment": "unix",
            "context": "raw", "payload": "; id", "detail": ""}]

    def test_a_refused_rename_still_publishes_the_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = str(Path(tmp) / "results.json")
            rcekit.write_detection_json(path, self.ROW, "http://t/FUZZ",
                                        ["reflected"], "thefirstrun")
            with mock.patch.object(rcekit.os, "replace",
                                   side_effect=OSError("no directory write")):
                rcekit.write_detection_json(path, self.ROW, "http://t/FUZZ",
                                            ["reflected"], "thesecondrun")
            with open(path, encoding="utf-8") as handle:
                written = json.load(handle)
            left = sorted(os.listdir(tmp))
        self.assertEqual(written["run_id"], "thesecondrun")
        self.assertEqual(left, ["results.json"],
                         "the fallback left staging debris behind")

    def test_the_fallback_is_not_taken_when_the_rename_works(self):
        """Guards the guard: a passing fallback test means nothing if the staged
        path stopped being the one normally taken."""
        with tempfile.TemporaryDirectory() as tmp:
            path = str(Path(tmp) / "results.json")
            with mock.patch.object(rcekit.os, "replace",
                                   wraps=rcekit.os.replace) as replace:
                rcekit.write_detection_json(path, self.ROW, "http://t/FUZZ",
                                            ["reflected"], "staged")
            self.assertEqual(replace.call_count, 1)
            with open(path, encoding="utf-8") as handle:
                self.assertEqual(json.load(handle)["run_id"], "staged")


class ReportStagingModeTestCase(unittest.TestCase):
    """The staging file is narrowed before any evidence goes into it.

    Preserving the published mode is worth less than it reads if the report sits
    at the umask's mode while it is being written. `open` creates the staging
    file under the umask, so setting the final mode afterwards left the whole
    document on disk at 0644 on a default POSIX host until the change landed,
    and a local user with access to the directory who opened it inside that
    window keeps the descriptor across the change.

    Measured against the ordering this replaced: 443 bytes of report were
    already written when the mode was first set. These tests watch the mode
    changes rather than the file, because the window is an ordering and not a
    state -- which also makes them run everywhere, including where the POSIX
    mode tests above skip.
    """

    ROW = [{"verdict": "negative", "method": "reflected", "environment": "unix",
            "context": "raw", "payload": "; id", "detail": ""}]

    def _watch_staging_chmod(self, path, run_id):
        """Every mode change to the staging file, as (bytes on disk, mode)."""
        seen = []
        real_chmod = os.chmod

        def spy(target, mode, *args, **kwargs):
            if str(target).endswith(".part"):
                seen.append((os.path.getsize(target), mode))
            return real_chmod(target, mode, *args, **kwargs)

        with mock.patch.object(rcekit.os, "chmod", spy):
            rcekit.write_detection_json(path, self.ROW, "http://t/FUZZ",
                                        ["reflected"], run_id)
        return seen

    def test_the_staging_file_is_narrowed_before_any_evidence_goes_in(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = str(Path(tmp) / "out.json")
            seen = self._watch_staging_chmod(path, "firstrun")
            with open(path, encoding="utf-8") as handle:
                self.assertEqual(json.load(handle)["run_id"], "firstrun")
        self.assertTrue(seen, "the staging file mode was never set at all")
        self.assertEqual(seen[0][0], 0,
                         "the report was written before the mode was narrowed")

    def test_the_narrowing_is_owner_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            seen = self._watch_staging_chmod(str(Path(tmp) / "out.json"), "run")
        self.assertEqual(seen[0][1], 0o600,
                         [oct(mode) for _size, mode in seen])

    def test_the_mode_widens_only_once_the_document_is_written(self):
        """The narrowing is not the published mode. An existing report's mode is
        still carried on, and that happens after the write rather than instead
        of the narrowing."""
        with tempfile.TemporaryDirectory() as tmp:
            path = str(Path(tmp) / "out.json")
            rcekit.write_detection_json(path, self.ROW, "http://t/FUZZ",
                                        ["reflected"], "before")
            keep = stat.S_IMODE(os.stat(path).st_mode)
            seen = self._watch_staging_chmod(path, "after")
            with open(path, encoding="utf-8") as handle:
                self.assertEqual(json.load(handle)["run_id"], "after")
        self.assertGreaterEqual(
            len(seen), 2, "the published mode was never set on the staging file")
        self.assertEqual(seen[0], (0, 0o600))
        self.assertGreater(seen[-1][0], 0, "the mode widened before the write")
        self.assertEqual(seen[-1][1], keep)


class ComposeFailureDetailTestCase(unittest.TestCase):
    """A target that would not start has to say which way it would not start.

    `bring_up` captured compose's output and read only the return code off it,
    so every failure arrived as the same four words: `compose up failed`. Three
    runs failed that way during the HugeGraph work -- a leftover network
    holding the case's subnet, and a container from an earlier measurement
    holding port 5005 -- and each had to be reproduced by hand to learn which
    one it was. Both messages were sitting in the captured output.

    These drive `bring_up` with a `compose` that fails the way compose fails,
    rather than asserting on a format string, because the defect was that a
    real message existed and did not reach the caller.
    """

    POOL = "Error response from daemon: Pool overlaps with other one on this address space"
    PORT = "Bind for 0.0.0.0:5005 failed: port is already allocated"

    def _case(self, *, code=1, out="", err=""):
        """A case whose compose `up` prints what we ask and exits `code`."""
        script = (
            "import sys\n"
            f"sys.stdout.write({out!r})\n"
            f"sys.stderr.write({err!r})\n"
            f"sys.exit({code})\n"
        )
        return {"compose": [sys.executable, "-c", script]}

    def test_a_failed_compose_carries_what_it_printed(self):
        started, problem = runner.bring_up(
            self._case(err="Creating network\n" + self.POOL + "\n"), None)
        self.assertFalse(started)
        self.assertIn(self.POOL, problem,
                      "the reason compose gave did not reach the caller")

    def test_the_problem_still_says_which_step_failed(self):
        """The detail is added to the old message, not swapped for it. A reader
        skimming a long run still needs to see that it was the bring-up."""
        _started, problem = runner.bring_up(self._case(err=self.POOL), None)
        self.assertIn("compose up failed", problem)
        self.assertIn("exit 1", problem)

    def test_stdout_is_read_when_stderr_is_silent(self):
        """Compose splits itself across both streams and which one carries the
        reason depends on the failure. The port clash arrives on stdout."""
        _started, problem = runner.bring_up(self._case(out=self.PORT), None)
        self.assertIn(self.PORT, problem)

    def test_two_different_failures_do_not_read_alike(self):
        """The property the whole change exists for, stated directly."""
        _s, pool = runner.bring_up(self._case(err=self.POOL), None)
        _s, port = runner.bring_up(self._case(out=self.PORT), None)
        self.assertNotEqual(pool, port)

    def test_a_compose_that_succeeds_reports_no_problem(self):
        started, problem = runner.bring_up(self._case(code=0, out="done\n"), None)
        self.assertTrue(started)
        self.assertIsNone(problem)

    def test_a_case_that_manages_no_containers_is_unchanged(self):
        started, problem = runner.bring_up({}, None)
        self.assertFalse(started)
        self.assertIsNone(problem, "a case with no compose has nothing to report")

    def test_a_silent_failure_still_names_itself(self):
        """A command that fails printing nothing must not produce a dangling
        colon or an empty reason."""
        _started, problem = runner.bring_up(self._case(code=2), None)
        self.assertIn("compose up failed", problem)
        self.assertFalse(problem.rstrip().endswith(":"), problem)

    # Captured from a real port clash: two compose projects for
    # `struts2-s2-001` brought up against the same 8080. Kept verbatim so the
    # trimming is measured against what compose actually prints rather than
    # against a tidied-up idea of it.
    REAL_PORT_CLASH = (
        " Network rcekit-clash_default  Creating\n"
        " Network rcekit-clash_default  Created\n"
        " Container rcekit-clash-struts2-1  Creating\n"
        " Container rcekit-clash-struts2-1  Created\n"
        " Container rcekit-clash-struts2-1  Starting\n"
        "Error response from daemon: failed to set up container networking: driver"
        " failed programming external connectivity on endpoint"
        " rcekit-clash-struts2-1 (12b85bf9f1234b6f4d3831f9c04780236ca2a069cea0ac05"
        "f82cecbf9c2c8c66): Bind for 0.0.0.0:8080 failed: port is already allocated\n"
    )

    def test_the_real_port_clash_ends_on_the_reason(self):
        """The real sample, asserted on what has to be true rather than on how
        tidy it looks.

        This used to require that the progress lines be *absent* -- another
        preference held as a requirement, and the reason a content rule was in
        here at all. Dropping lines on what they say is what lost the reason
        when a trailing `warning: ERROR_LOG ...` matched and the actual failure
        did not. The reason is last in a container-runtime failure, so that is
        what gets pinned."""
        completed = subprocess.CompletedProcess(
            ["docker", "compose", "up", "-d"], 1, stdout="", stderr=self.REAL_PORT_CLASH)
        detail = runner.failure_detail(completed)
        self.assertTrue(detail.endswith("port is already allocated"),
                        f"the reason is not what the detail ends on: ...{detail[-80:]}")

    def test_no_line_in_the_kept_window_is_dropped_for_what_it_says(self):
        """The structural guard, and the one that would have caught this.

        Two reductions remain and both are positional: the last N lines, the
        last N characters. Nothing may look at a line's content to decide
        whether it survives -- a rule that does can always be wrong about text
        from a `compose` entry that is any argv a case gives, and being wrong
        meant discarding the reason.

        Stated without naming any marker, so it holds against the next marker
        somebody reaches for."""
        for marker in ("error", "ERROR_LOG", "Error response", "errno", "no error here"):
            with self.subTest(marker=marker):
                lines = ["first line", f"middle mentioning {marker}", "last line"]
                detail = runner.diagnostic_tail("\n".join(lines))
                for line in lines:
                    self.assertIn(
                        line, detail,
                        f"{line!r} was dropped because another line said "
                        f"{marker!r}: {detail}")

    def test_a_failure_that_never_says_error_keeps_its_whole_tail(self):
        """Nothing is read for meaning, so a failure that announces itself in
        words nobody anticipated is carried like any other."""
        completed = subprocess.CompletedProcess(
            ["docker"], 1, stdout="", stderr="killed\nout of memory\nexiting\n")
        detail = runner.failure_detail(completed)
        for line in ("killed", "out of memory", "exiting"):
            self.assertIn(line, detail)

    def test_a_flood_of_output_is_trimmed_to_its_tail(self):
        """Compose prints a line per layer. The reason is at the end, and a
        problem string that carries all of it is one nobody reads."""
        noise = "".join(f"Pulling layer {n}\n" for n in range(400))
        _started, problem = runner.bring_up(
            self._case(err=noise + self.POOL), None)
        self.assertIn(self.POOL, problem)
        self.assertLess(len(problem), 1000, "the tail was not trimmed")


    # --- the promise, not the implementation --------------------------------
    #
    # The tests above this point were written from what the code did, and that
    # is how two defects got through. `test_stdout_is_read_when_stderr_is_silent`
    # pins the *condition the implementation happened to use* -- stderr empty --
    # while the docstring promised something wider: that the reason is found
    # whichever stream carries it. A warning on stderr was enough to break the
    # promise while leaving that test green.
    #
    # These are written from the promise. Each one fails on the code as it
    # stood when the review arrived.

    def test_the_reason_is_found_whichever_stream_carries_it(self):
        """The promise, stated directly: the reason reaches the report from
        whichever stream carries it, whatever the other one holds.

        A deprecation warning on stderr used to be enough to hide this -- the
        same swallowing the whole helper exists to stop, one level in."""
        _started, problem = runner.bring_up(
            self._case(err='time="..." level=warning msg="deprecated option"',
                       out="Error response from daemon: " + self.PORT),
            None)
        self.assertIn(self.PORT, problem,
                      "a warning on stderr hid the reason on stdout")

    def test_a_long_single_line_keeps_the_leaf_cause(self):
        """Container-runtime errors read outside-in and the actionable part is
        last: `failed to set up networking: driver failed ...: Bind for
        0.0.0.0:8080 failed: port is already allocated`.

        A real clash measured 273 characters with the leaf starting at 218,
        which fits the budget; three services failing in one `up` comes to
        about 825, and the budget used to cut from the left -- throwing away
        exactly the part that names the port. The next target in the plan has
        four services."""
        padding = "x" * (runner.PROBLEM_OUTPUT_CHARS + 100)
        line = (f"Error response from daemon: failed to set up container "
                f"networking: {padding}: {self.PORT}")
        detail = runner.diagnostic_tail(line)
        self.assertTrue(detail.endswith(self.PORT),
                        f"the leaf cause was truncated away: ...{detail[-80:]}")
        self.assertLessEqual(len(detail), runner.PROBLEM_OUTPUT_CHARS + 3)

    def test_a_reason_that_never_says_error_still_arrives(self):
        """Compose does not always use the word. `Bind for ... failed: port is
        already allocated` names no error at all, which is why every rule that
        looked for one eventually dropped it."""
        _started, problem = runner.bring_up(
            self._case(err="warning: deprecated option", out=self.PORT), None)
        self.assertIn(self.PORT, problem)
        self.assertIn("warning: deprecated option", problem)

    def test_no_stream_is_dropped_whatever_the_other_one_says(self):
        """The guarantee, and it replaces a test that traded it away.

        Its predecessor required that a stream announcing an error be reported
        *alone*, so the common compose failure would read cleanly. That is a
        preference, and holding it as a requirement is what put a heuristic in
        front of the guarantee: with selection in place, `warning: ERROR_LOG
        variable is not set` on one stream was enough to discard `Bind for ...:
        port is already allocated` on the other, because the reason contains no
        such word.

        Measured on a real clash, the chatter that test was protecting against
        is about 60 characters and the reason still comes first. So the rule is
        now that nothing is dropped, and this asserts it from the side that
        bites: the incidental match."""
        _started, problem = runner.bring_up(
            self._case(err="warning: ERROR_LOG variable is not set",
                       out=self.PORT),
            None)
        self.assertIn(self.PORT, problem,
                      "an incidental `error` substring discarded the reason")
        self.assertIn("ERROR_LOG", problem, "the other stream was dropped")

    def test_the_real_compose_shape_still_leads_with_the_reason(self):
        """Build progress on stdout, the reason on stderr -- the shape measured
        against a live port clash. Both are kept now, and the readable property
        that survives is that the reason comes first and whole."""
        _started, problem = runner.bring_up(
            self._case(out="#10 resolving provenance for metadata file\n#10 DONE 0.0s",
                       err=f"Container c Starting\nError response from daemon: {self.PORT}"),
            None)
        self.assertIn(self.PORT, problem)
        self.assertLess(problem.index(self.PORT), problem.index("resolving provenance"),
                        f"the build chatter came before the reason: {problem}")

    def test_two_streams_are_labelled_so_the_reader_knows_which_said_what(self):
        """Two services failing for different reasons, one message on each
        stream. Nothing here can rank them, and nothing tries to."""
        _started, problem = runner.bring_up(
            self._case(err="Error response from daemon: " + self.POOL,
                       out="Error response from daemon: " + self.PORT), None)
        self.assertIn(self.POOL, problem)
        self.assertIn(self.PORT, problem)
        self.assertIn("stderr:", problem)
        self.assertIn("stdout:", problem)


class DurationReportingTestCase(unittest.TestCase):
    """The runner prints how long it took.

    The README quotes a figure for the suite and the runner printed none, so it
    had to be measured from outside the tool -- a file's timestamps -- and typed
    into the document by hand. A figure a document states about a program should
    come from the program.
    """

    def test_the_two_figures_the_readme_quotes_round_trip(self):
        # Not arbitrary examples: these are the numbers in README.md and
        # tests/bench/README.md, so a change to the format shows up as a change
        # to documents that quote it.
        self.assertEqual(runner.format_duration(3350), "55m50s")
        self.assertEqual(runner.format_duration(5808), "1h36m48s")

    def test_a_fast_case_keeps_its_tenths(self):
        # `struts2-s2-001` is quoted at 33.8s and 22.9s in tests/bench/README.md;
        # rounding those to whole minutes would lose what they are comparing.
        self.assertEqual(runner.format_duration(33.84), "33.8s")
        self.assertEqual(runner.format_duration(22.91), "22.9s")

    def test_the_boundaries_do_not_wrap(self):
        self.assertEqual(runner.format_duration(59.9), "59.9s")
        self.assertEqual(runner.format_duration(60), "1m00s")
        self.assertEqual(runner.format_duration(3600), "1h00m00s")

    def test_the_seam_between_the_units_does_not_print_sixty_seconds(self):
        """Either side of a boundary is not the boundary.

        This checked 59.9 and 60 and passed while everything between 59.95 and
        60 printed `60.0s`: the unit was chosen off the raw value and the
        sub-minute branch then rounded to one decimal. `time.monotonic()` lands
        in that window as readily as anywhere else, and the near neighbour is
        where a boundary check breaks -- not at an obvious stranger."""
        self.assertEqual(runner.format_duration(59.949), "59.9s")
        self.assertEqual(runner.format_duration(59.95), "1m00s")
        self.assertEqual(runner.format_duration(59.99), "1m00s")
        # The same seam an hour up.
        self.assertEqual(runner.format_duration(3599.95), "1h00m00s")

    def test_a_negative_or_zero_elapsed_is_not_rendered_as_a_countdown(self):
        self.assertEqual(runner.format_duration(0), "0.0s")
        self.assertEqual(runner.format_duration(-1), "0.0s")


class LineBufferingTestCase(unittest.TestCase):
    """A run this long has to look different from a hung one.

    A case takes minutes and the suite the better part of an hour. Redirected
    to a file -- which is how anyone watches a run that long -- block buffering
    holds every line until the buffer fills, so progress is invisible. The
    workaround was remembering `python -u` at the call site, which is a thing to
    remember rather than a property of the program.
    """

    def test_a_text_stream_comes_back_line_buffered(self):
        import io
        stream = io.TextIOWrapper(io.BytesIO(), line_buffering=False)
        self.assertFalse(stream.line_buffering)
        runner.line_buffer_stdout(stream)
        self.assertTrue(stream.line_buffering)

    def test_a_stream_that_cannot_be_reconfigured_is_left_alone(self):
        """Under `unittest`, stdout is often a StringIO with no `reconfigure`.
        Setting up output must not be the thing that fails a run."""
        import io
        runner.line_buffer_stdout(io.StringIO())  # must not raise


if __name__ == "__main__":
    unittest.main()
