"""The lab helpers under dev/: the lab targets and the Moto lab."""

import argparse
import importlib.util
import os
import pathlib
import re
import socket
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import squawk

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ENTRY = os.path.join(ROOT, "squawk.py")


class TestLabTargets:
    """lab-targets.py: targets with the answer written
    beside them, and a check that says SKIP, never PASS, when the scanner that
    would have answered did not run — I1 one layer up."""

    @staticmethod
    def _mod():
        import importlib.util
        spec = importlib.util.spec_from_file_location(
            "lab_targets", os.path.join(os.path.dirname(ENTRY), "dev", "lab-targets.py"))
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod

    def test_build_writes_each_corpus_as_its_own_checkout_that_says_what_it_is(self, tmp_path):
        lab = self._mod()
        written = lab.build(str(tmp_path))
        assert len(written) == sum(len(f) for f in lab.CORPORA.values())
        for rel in lab.CORPORA:
            d = str(tmp_path / "corpora" / rel)
            assert os.path.isdir(os.path.join(d, ".git")), rel
            # a repo-scope service stops here, not at the checkout holding the lab
            assert squawk.resolve_repo(d) == d
        for path in written:   # every file says what it is for, up front —
            # except the lockfile, which has no field for it; the package.json
            # beside it carries the note
            if os.path.basename(path) == "package-lock.json":
                path = os.path.join(os.path.dirname(path), "package.json")
            with open(path, encoding="utf-8") as fh:
                assert "lab corpus" in fh.read(400), path

    def test_every_target_names_a_real_service_its_flag_and_its_tools(self):
        lab = self._mod()
        for t in lab.TARGETS:
            svc = squawk.SERVICES[t["service"]]
            tools = {squawk.STAGES[s].tool for s in svc.stages}
            for scanner in (list(t["must"]) + list(t["must_not"])
                            + list(t.get("must_each", {}))):
                assert scanner in tools, (t["name"], scanner, sorted(tools))
            assert t["why"], t["name"]
            if svc.scope == "aws":
                # A cloud run takes no target: the account is the profile's.
                assert t.get("cloud") and t["flag"] is None, t["name"]
                continue
            assert t["flag"] == ("--repo" if svc.scope == "repo" else "--target"), t["name"]
            assert t.get("corpus") in lab.CORPORA or t.get("target"), t["name"]

    # -- the cloud lab ------------------------------------------------------ #

    LAB_DIR = os.path.join(os.path.dirname(ENTRY), "dev", "cloud-lab")
    ACCOUNT = "123456789012"
    LAB = "squawk-lab-1a2b3c"

    def _cloud(self):
        lab = self._mod()
        return lab, [t for t in lab.TARGETS if t.get("cloud")]

    def test_a_cloud_target_accounts_for_every_stage_of_its_service(self):
        """A stage left off the list is a stage nobody ever asks to be
        validated, and it would ship on silence."""
        _lab, targets = self._cloud()
        assert targets
        for t in targets:
            svc = squawk.SERVICES[t["service"]]
            assert set(t["stages"]) == {squawk.STAGES[s].tool for s in svc.stages}, t["name"]

    def test_every_expected_answer_is_a_rule_the_code_has(self):
        """`domain:rule` is written by hand here and by the normalizers there.
        A typo would read as Squawk failing to find something in the test
        account, which is the most expensive place to find a typo."""
        _lab, targets = self._cloud()
        here = os.path.dirname(ENTRY)
        analysis = open(os.path.join(here, "squawk", "analysis.py"), encoding="utf-8").read()
        scanners = open(os.path.join(here, "squawk", "scanners.py"), encoding="utf-8").read()
        rules = set(re.findall(r'"key":\s*"([a-z0-9-]+)"', analysis))
        for t in targets:
            answers = {**t.get("must_each", {}), **t["must_not"]}
            for tool, ids in answers.items():
                body = scanners.split("def norm_%s(" % tool, 1)[1].split("\ndef ", 1)[0]
                for ident in ids:
                    assert ident.endswith(":"), "a prefix, or it never matches: %s" % ident
                    domain, rule = ident.rstrip(":").split(":", 1)
                    assert rule in rules, (tool, ident)
                    assert ('cloud_identity("%s", ' % domain in body
                            or '"%s:%%s:%%s"' % domain in body), (tool, ident)

    def test_the_lab_plants_every_name_the_validator_looks_for(self):
        """The validator and the Terraform are two descriptions of one lab.
        This is the join between them, so a resource renamed in one place
        fails here rather than as a stage that "did not read the lab"."""
        _lab, targets = self._cloud()
        tf = "".join(open(os.path.join(self.LAB_DIR, n), encoding="utf-8").read()
                     for n in sorted(os.listdir(self.LAB_DIR)) if n.endswith(".tf"))
        planted = set(re.findall(r'"\$\{local\.name\}(-[a-z0-9-]+)"', tf))
        for t in targets:
            for tool, names in t["stages"].items():
                for name in names:
                    assert name in planted, (tool, name, sorted(planted))
            for ids in t.get("must_each", {}).values():
                for ident in ids:
                    assert ident.rstrip(":") in tf, \
                        "no resource in the lab says it plants %s" % ident

    def test_the_lab_refuses_every_account_but_the_named_one(self):
        """The rail the lab rests on, as text: it is in the provider block, it
        is the variable, and the variable has no default."""
        versions = open(os.path.join(self.LAB_DIR, "versions.tf"), encoding="utf-8").read()
        variables = open(os.path.join(self.LAB_DIR, "variables.tf"), encoding="utf-8").read()
        assert "allowed_account_ids = [var.account_id]" in versions
        for name in ("account_id", "deploy_profile"):
            block = variables.split('variable "%s"' % name, 1)[1].split("\n}", 1)[0]
            assert not re.search(r"^\s*default\s*=", block, re.M), name

    def test_without_an_account_the_cloud_check_skips_and_reads_nothing(
            self, tmp_path, monkeypatch, capsys):
        lab, targets = self._cloud()
        ran = []
        monkeypatch.setattr(lab, "_run", lambda *a, **k: ran.append(a) or (0, ""))
        lab.PASS = lab.FAIL = lab.SKIP = 0
        lab.CLOUD_RESULTS[:] = []
        lab.check_cloud_target(targets[0], str(tmp_path), None)
        out = capsys.readouterr().out
        assert (lab.SKIP, lab.PASS, lab.FAIL) == (1, 0, 0), out
        assert "--aws-profile" in out and not ran
        assert {r[1] for r in lab.CLOUD_RESULTS} == {"not run"}

    def test_a_profile_in_another_account_stops_the_whole_check(
            self, monkeypatch, capsys):
        """Before anything runs. The lab is weak on purpose and the validator
        reads as whoever the profile is, so reading somewhere it was not
        pointed is the one thing it must never do."""
        lab = self._mod()
        ran = []
        monkeypatch.setattr(lab, "aws_account_of", lambda p: ("999988887777", ""))
        monkeypatch.setattr(lab, "_run", lambda *a, **k: ran.append(a) or (0, ""))
        rc = lab.main(["check", "--only", "cloud", "--aws-profile", "lab-auditor",
                       "--aws-account", self.ACCOUNT, "--aws-lab", self.LAB])
        out = capsys.readouterr().out
        assert rc == 2 and not ran, out
        assert "Nothing was run" in out
        assert "999988887777" not in out and "********7777" in out, "the account is masked"

    def test_a_profile_that_does_not_resolve_stops_it_too(self, monkeypatch, capsys):
        lab = self._mod()
        ran = []
        monkeypatch.setattr(lab, "aws_account_of", lambda p: (None, "the SSO session expired"))
        monkeypatch.setattr(lab, "_run", lambda *a, **k: ran.append(a) or (0, ""))
        rc = lab.main(["check", "--only", "cloud", "--aws-profile", "lab-auditor",
                       "--aws-account", self.ACCOUNT, "--aws-lab", self.LAB])
        assert rc == 2 and not ran
        assert "the SSO session expired" in capsys.readouterr().out

    @pytest.mark.parametrize("argv", [
        ["check", "--aws-profile", "p"],
        ["check", "--aws-profile", "p", "--aws-account", "123456789012"],
        ["check", "--aws-account", "123456789012", "--aws-lab", "squawk-lab-1a2b3c"],
        ["up", "--aws-profile", "p", "--aws-account", "123456789012", "--aws-lab", "squawk-lab-1a"],
        ["check", "--aws-profile", "p", "--aws-account", "12345", "--aws-lab", "squawk-lab-1a"],
        ["check", "--aws-profile", "p q", "--aws-account", "123456789012", "--aws-lab", "x-1a2"],
    ])
    def test_the_cloud_flags_come_together_and_only_on_check(self, argv, capsys):
        """Two of three would read as a profile with no account to hold it to,
        or name an account and read as whatever the default chain is."""
        lab = self._mod()
        with pytest.raises(SystemExit) as exit_info:
            lab.main(argv)
        assert exit_info.value.code == 2

    def test_the_run_reads_as_the_named_profile_and_nothing_else(self, monkeypatch):
        """Keys in the environment outrank a profile in the CLI's chain, so one
        left over from another task would quietly read another account."""
        lab = self._mod()
        for k in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN",
                  "AWS_DEFAULT_PROFILE"):
            monkeypatch.setenv(k, "x")
        monkeypatch.setenv("AWS_PROFILE", "somewhere-else")
        env = lab.cloud_env("lab-auditor")
        assert env["AWS_PROFILE"] == "lab-auditor" and env["SQUAWK_CLOUD_ACK"] == "1"
        for k in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN",
                  "AWS_DEFAULT_PROFILE"):
            assert k not in env, k

    def _fake_cloud_run(self, lab, monkeypatch, tmp_path, ledger, raw, finds):
        d = tmp_path / "run"
        (d / "raw").mkdir(parents=True)
        for tool, text in raw.items():
            (d / "raw" / ("%s.json" % tool)).write_text(text, encoding="utf-8")
        for row in ledger:
            row.setdefault("evidence", "raw/%s.json" % row["tool"])
        seen = {}
        def _run(service, flag, target, ev, env=None):
            seen.update(env or {})
            return 0, ""
        monkeypatch.setattr(lab, "_run", _run)
        monkeypatch.setattr(lab, "_newest_run",
                            lambda _ev: (str(d), {"ledger": ledger}, finds))
        lab.PASS = lab.FAIL = lab.SKIP = 0
        lab.FAILURES[:] = []
        lab.CLOUD_RESULTS[:] = []
        return seen

    def _one_stage_target(self):
        return {"name": "one", "service": "cloudinventory", "cloud": True, "why": "w",
                "stages": {"cloudstore": ["-open", "-held"], "cloudenable": []},
                "must_each": {"cloudstore": ["storage:bucket-public:",
                                             "storage:bucket-public-policy-blocked:"]},
                "must": {}, "must_not": {}, "min_findings": 1}

    def test_a_stage_that_read_the_lab_and_named_it_is_validated(
            self, tmp_path, monkeypatch, capsys):
        lab = self._mod()
        L = self.LAB
        env = self._fake_cloud_run(
            lab, monkeypatch, tmp_path,
            [{"tool": "cloudstore", "status": "ok"}, {"tool": "cloudenable", "status": "ok"}],
            {"cloudstore": '{"buckets": ["%s-open", "%s-held"]}' % (L, L), "cloudenable": "{}"},
            [{"scanner": "cloudstore", "identity": "storage:bucket-public:%s-open" % L},
             {"scanner": "cloudstore",
              "identity": "storage:bucket-public-policy-blocked:%s-held" % L}])
        lab.check_cloud_target(self._one_stage_target(), str(tmp_path),
                               {"profile": "p", "account": self.ACCOUNT, "lab": L})
        out = capsys.readouterr().out
        assert lab.FAIL == 0 and lab.SKIP == 0, out
        assert dict((t, r) for t, r, _d in lab.CLOUD_RESULTS) == {
            "cloudstore": "validated", "cloudenable": "validated"}
        assert env["AWS_PROFILE"] == "p" and env["SQUAWK_CLOUD_ACK"] == "1"

    def test_a_stage_the_account_could_not_exercise_is_a_skip_not_a_pass(
            self, tmp_path, monkeypatch, capsys):
        """The case step 4 exists for: on a Free-plan account some services are
        simply unavailable. That is a SKIP naming why, and the stage is held
        back -- never `validated` on a read that did not happen."""
        lab = self._mod()
        self._fake_cloud_run(
            lab, monkeypatch, tmp_path,
            [{"tool": "cloudstore", "status": "gap",
              "detail": "SubscriptionRequiredException"},
             {"tool": "cloudenable", "status": "ok"}],
            {"cloudstore": "", "cloudenable": "{}"}, [])
        lab.check_cloud_target(self._one_stage_target(), str(tmp_path),
                               {"profile": "p", "account": self.ACCOUNT, "lab": self.LAB})
        out = capsys.readouterr().out
        results = dict((t, (r, d)) for t, r, d in lab.CLOUD_RESULTS)
        assert results["cloudstore"][0] == "not exercised", results
        assert "SubscriptionRequiredException" in results["cloudstore"][1]
        assert lab.SKIP >= 1 and "holds it back" in out
        assert not any("storage:bucket-public" in f for f in lab.FAILURES), \
            "a stage that could not look is not then failed for what it did not find"

    def test_evidence_that_never_names_the_lab_fails(self, tmp_path, monkeypatch, capsys):
        """A stage can be `ok` and have read a different account, a different
        region, or nothing the lab planted. Naming the planted resources is
        the proof it read THIS lab."""
        lab = self._mod()
        self._fake_cloud_run(
            lab, monkeypatch, tmp_path,
            [{"tool": "cloudstore", "status": "ok"}, {"tool": "cloudenable", "status": "ok"}],
            {"cloudstore": '{"buckets": ["somebody-elses-bucket"]}', "cloudenable": "{}"},
            # Every expected answer IS present, so the only thing that can fail
            # this stage is the evidence not naming the lab. The first version
            # left one answer out and passed for that reason instead.
            [{"scanner": "cloudstore", "identity": "storage:bucket-public:somebody-elses-bucket"},
             {"scanner": "cloudstore",
              "identity": "storage:bucket-public-policy-blocked:somebody-elses-other"}])
        lab.check_cloud_target(self._one_stage_target(), str(tmp_path),
                               {"profile": "p", "account": self.ACCOUNT, "lab": self.LAB})
        results = dict((t, (r, d)) for t, r, d in lab.CLOUD_RESULTS)
        assert results["cloudstore"][0] == "failed" and lab.FAIL >= 1
        assert "evidence does not name" in results["cloudstore"][1], results

    def test_a_planted_weakness_left_unnamed_fails_the_stage(
            self, tmp_path, monkeypatch, capsys):
        lab = self._mod()
        L = self.LAB
        self._fake_cloud_run(
            lab, monkeypatch, tmp_path,
            [{"tool": "cloudstore", "status": "ok"}, {"tool": "cloudenable", "status": "ok"}],
            {"cloudstore": '["%s-open", "%s-held"]' % (L, L), "cloudenable": "{}"},
            [{"scanner": "cloudstore", "identity": "storage:bucket-public:%s-open" % L}])
        lab.check_cloud_target(self._one_stage_target(), str(tmp_path),
                               {"profile": "p", "account": self.ACCOUNT, "lab": L})
        results = [(t, r) for t, r, _d in lab.CLOUD_RESULTS]
        assert ("cloudstore", "failed") in results
        assert ("cloudstore", "validated") not in results
        assert any("bucket-public-policy-blocked" in f for f in lab.FAILURES)

    def test_the_report_names_every_stage_and_masks_the_account(self, tmp_path):
        lab = self._mod()
        lab.CLOUD_RESULTS[:] = [("cloudstore", "validated", "ok"),
                                ("awscli", "not exercised", "gap: Security Hub is off | x")]
        path = tmp_path / "VALIDATION.md"
        lab.write_cloud_report(str(path), self.ACCOUNT)
        text = path.read_text(encoding="utf-8")
        assert "| cloudstore | validated |" in text
        assert "| awscli | not exercised | gap: Security Hub is off / x |" in text
        assert self.ACCOUNT not in text and "********9012" in text

    def test_a_run_against_an_endpoint_that_is_not_aws_is_never_called_validated(
            self, tmp_path, monkeypatch, capsys):
        """An emulator answers in AWS's shape, and that is all it proves. A
        release ships on `validated`, so a run sent anywhere but AWS must not
        write that word, in a row or in the record's header."""
        lab = self._mod()
        L = self.LAB
        self._fake_cloud_run(
            lab, monkeypatch, tmp_path,
            [{"tool": "cloudstore", "status": "ok"}, {"tool": "cloudenable", "status": "ok"}],
            {"cloudstore": '{"buckets": ["%s-open", "%s-held"]}' % (L, L), "cloudenable": "{}"},
            [{"scanner": "cloudstore", "identity": "storage:bucket-public:%s-open" % L},
             {"scanner": "cloudstore",
              "identity": "storage:bucket-public-policy-blocked:%s-held" % L}])
        lab.check_cloud_target(self._one_stage_target(), str(tmp_path),
                               {"profile": "p", "account": self.ACCOUNT, "lab": L,
                                "endpoint": "http://127.0.0.1:5000"})
        assert lab.FAIL == 0, capsys.readouterr().out
        assert {r for _t, r, _d in lab.CLOUD_RESULTS} == {"validated off AWS"}
        path = tmp_path / "VALIDATION.md"
        lab.write_cloud_report(str(path), self.ACCOUNT, "http://127.0.0.1:5000")
        text = path.read_text(encoding="utf-8")
        assert "http://127.0.0.1:5000, which is not AWS" in text
        assert "Nothing ships on this report" in text
        assert "| validated |" not in text and "A stage ships only if" not in text

    def test_the_endpoint_override_is_read_from_the_environment(self, monkeypatch):
        """The CLI's own override variables, the general one and a per-service
        one. With neither, the profile is asked; the suite's `aws` answers
        nothing, so that is AWS."""
        lab = self._mod()
        for k in [k for k in os.environ if k.startswith("AWS_ENDPOINT_URL")]:
            monkeypatch.delenv(k)
        assert lab.aws_endpoint_of("lab-auditor") == ""
        monkeypatch.setenv("AWS_ENDPOINT_URL_S3", "http://127.0.0.1:4566")
        assert lab.aws_endpoint_of("lab-auditor") == "http://127.0.0.1:4566"
        monkeypatch.setenv("AWS_ENDPOINT_URL", "http://127.0.0.1:5000")
        assert lab.aws_endpoint_of("lab-auditor") == "http://127.0.0.1:5000"

    def test_the_check_says_so_when_the_profile_calls_somewhere_else(
            self, tmp_path, monkeypatch, capsys):
        lab = self._mod()
        monkeypatch.setattr(lab, "aws_account_of", lambda p: (self.ACCOUNT, ""))
        monkeypatch.setattr(lab, "aws_endpoint_of", lambda p: "http://127.0.0.1:5000")
        seen = []
        monkeypatch.setattr(lab, "check_cloud_target", lambda t, ev, aws: seen.append(aws))
        report = tmp_path / "VALIDATION.md"
        lab.main(["check", "--only", "cloud", "--aws-profile", "lab-auditor",
                  "--aws-account", self.ACCOUNT, "--aws-lab", self.LAB,
                  "--evidence", str(tmp_path / "ev"), "--report", str(report)])
        out = capsys.readouterr().out
        assert seen and all(a["endpoint"] == "http://127.0.0.1:5000" for a in seen)
        assert "calls http://127.0.0.1:5000, not AWS" in out
        assert "which is not AWS" in report.read_text(encoding="utf-8")


    def test_ids_match_as_segments_not_substrings(self):
        lab = self._mod()
        assert lab._hit({"CKV_DOCKER_3:Dockerfile"}, ["CKV_DOCKER_3"])
        assert not lab._hit({"CKV_DOCKER_30:Dockerfile"}, ["CKV_DOCKER_3"])
        assert lab._hit({"3000:/"}, ["3000:/"])
        assert not lab._hit({"3000:/dvwa/"}, ["3000:/"])
        assert lab._hit({"CVE-2020-8203:lodash:4.17.15"}, ["CVE-"])
        assert lab._hit({"10036:x"}, [""])
        assert not lab._hit(set(), [""])

    @staticmethod
    def _fake_run(lab, monkeypatch, ledger, findings):
        monkeypatch.setattr(lab, "_run", lambda *_a: (0, ""))
        man = {"ledger": ledger, "differential": []}
        monkeypatch.setattr(lab, "_newest_run", lambda _ev: ("run", man, findings))
        lab.PASS = lab.FAIL = lab.SKIP = 0
        lab.FAILURES[:] = []

    def test_a_scanner_that_could_not_look_makes_a_skip_never_a_pass(
            self, tmp_path, monkeypatch, capsys):
        lab = self._mod()
        t = next(x for x in lab.TARGETS if x["corpus"] == "dockerfiles/bad")
        (tmp_path / "corpora" / "dockerfiles" / "bad").mkdir(parents=True)
        gap = "%s is not installed — this stage could not run"
        self._fake_run(lab, monkeypatch,
                       [{"tool": "checkov", "status": "gap", "detail": gap % "checkov"},
                        {"tool": "trivy", "status": "gap", "detail": gap % "trivy"},
                        {"tool": "hadolint", "status": "gap", "detail": gap % "hadolint"}],
                       [])
        lab.check_target(t, str(tmp_path), str(tmp_path))
        out = capsys.readouterr().out
        assert lab.FAIL == 0 and lab.SKIP == 4, out   # the three scanners, and the floor
        assert lab.PASS == 1, out                     # only "runs and writes a manifest"
        assert "could not look" in out

    def test_the_answer_holds_and_a_banned_id_fails(self, tmp_path, monkeypatch, capsys):
        lab = self._mod()
        good = next(x for x in lab.TARGETS if x["corpus"] == "dockerfiles/good")
        (tmp_path / "corpora" / "dockerfiles" / "good").mkdir(parents=True)
        ledger = [{"tool": "checkov", "status": "ok", "detail": ""},
                  {"tool": "trivy", "status": "ok", "detail": ""},
                  {"tool": "hadolint", "status": "ok", "detail": ""}]
        self._fake_run(lab, monkeypatch, ledger, [])
        lab.check_target(good, str(tmp_path), str(tmp_path))
        assert (lab.FAIL, lab.SKIP, lab.PASS) == (0, 0, 4), capsys.readouterr().out
        self._fake_run(lab, monkeypatch, ledger,
                       [{"scanner": "checkov", "identity": "CKV_DOCKER_3:Dockerfile"}])
        lab.check_target(good, str(tmp_path), str(tmp_path))
        out = capsys.readouterr().out
        assert lab.FAIL == 1 and "found CKV_DOCKER_3:Dockerfile" in out, out
        assert lab.FAILURES and lab.FAILURES[0].startswith("checkov names none of")

    def test_the_lab_publishes_on_loopback_only(self):
        lab = self._mod()
        for c in lab.CONTAINERS:
            argv = lab.run_args(c)
            assert argv[:3] == ["docker", "run", "-d"]
            assert argv[argv.index("-p") + 1].startswith("127.0.0.1:"), argv

    # -- targets on another machine ---------------------------------------- #
    # `up --bind` publishes them there; `check --host` looks for them there.

    # A value handed to the code under test, never bound by the test itself.
    ALL_INTERFACES = "0.0.0.0"  # noqa: S104

    def test_bind_publishes_where_it_is_told_and_nowhere_by_default(self):
        lab = self._mod()
        c = lab.CONTAINERS[0]
        port_arg = lambda argv: argv[argv.index("-p") + 1]   # noqa: E731
        assert port_arg(lab.run_args(c)) == "127.0.0.1:3000:3000"
        assert port_arg(lab.run_args(c, self.ALL_INTERFACES)) == "0.0.0.0:3000:3000"

    @pytest.mark.parametrize("value", [
        "localhost",                 # a name docker would resolve, not an address
        "0.0.0.0:3000",              # a port riding along inside the address
        "0.0.0.0 -p 9:9",            # a second flag smuggled into one argv element
        "::",                        # IPv6: -p would need brackets; IPv4 only
        "300.1.1.1",
    ])
    def test_bind_refuses_anything_but_an_ipv4_address(self, value):
        lab = self._mod()
        with pytest.raises(argparse.ArgumentTypeError):
            lab.parse_bind(value)

    @pytest.mark.parametrize("value", [
        "http://10.0.0.18",         # a scheme
        "10.0.0.18/admin",          # a path
        "10.0.0.18:3000",           # a port — the target supplies its own
        "evil.example/x?",
        "a b",
        "",
    ])
    def test_host_refuses_anything_that_would_change_the_url_around_it(self, value):
        lab = self._mod()
        with pytest.raises(argparse.ArgumentTypeError):
            lab.parse_host(value)

    def test_host_accepts_an_address_or_a_name(self):
        lab = self._mod()
        assert lab.parse_host("10.0.0.18") == "10.0.0.18"
        assert lab.parse_host("lab-target") == "lab-target"
        assert lab.parse_host("::1") == "::1"

    def test_only_the_url_targets_move_to_the_host(self):
        lab = self._mod()
        by_name = {t["name"]: t for t in lab.TARGETS}
        juice = by_name["Juice Shop, discovered"]
        assert lab.target_url(juice, "10.0.0.18") == "http://10.0.0.18:3000"
        assert lab.target_url(juice, "::1") == "http://[::1]:3000"
        # an image reference is not a place on the network; rewriting it
        # would silently change what was scanned
        image = by_name["a vulnerable image"]
        assert lab.target_url(image, "10.0.0.18") == "bkimminich/juice-shop:latest"
        for t in lab.TARGETS:
            if t.get("corpus"):
                assert lab.target_url(t, "10.0.0.18") == (t.get("target") or "")

    def test_check_hands_squawk_the_remote_target_and_probes_the_remote_port(
            self, tmp_path, monkeypatch, capsys):
        """The point of --host: the scanner is aimed at the other box, and the
        is-it-up probe asks the other box. Either one left on loopback would
        report on whatever happens to be listening locally."""
        lab = self._mod()
        juice = next(t for t in lab.TARGETS if t["name"] == "Juice Shop, discovered")
        probed, handed = [], []
        monkeypatch.setattr(lab, "_port_open",
                            lambda port, host="127.0.0.1": probed.append((host, port)) or True)
        monkeypatch.setattr(lab, "_run",
                            lambda svc, flag, target, ev: handed.append(target) or (1, ""))
        monkeypatch.setattr(lab, "_newest_run", lambda _ev: (None, None, None))
        lab.PASS = lab.FAIL = lab.SKIP = 0
        lab.FAILURES[:] = []
        lab.check_target(juice, str(tmp_path), str(tmp_path), "10.0.0.18")
        assert probed == [("10.0.0.18", 3000)]
        assert handed == ["http://10.0.0.18:3000"]

    def test_a_remote_target_that_is_down_skips_and_names_the_box(
            self, tmp_path, monkeypatch, capsys):
        lab = self._mod()
        juice = next(t for t in lab.TARGETS if t["name"] == "Juice Shop, discovered")
        monkeypatch.setattr(lab, "_port_open", lambda port, host="127.0.0.1": False)
        ran = []
        monkeypatch.setattr(lab, "_run", lambda *a: ran.append(a) or (0, ""))
        lab.PASS = lab.FAIL = lab.SKIP = 0
        lab.check_target(juice, str(tmp_path), str(tmp_path), "10.0.0.18")
        out = capsys.readouterr().out
        assert (lab.SKIP, lab.PASS, lab.FAIL) == (1, 0, 0), out
        assert "10.0.0.18:3000" in out and "--bind" in out, out
        assert not ran, "a target that is not up must not be scanned"

    def test_a_real_listener_is_found_on_the_host_it_is_on(self):
        lab = self._mod()
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]
        try:
            assert lab._port_open(port, "127.0.0.1")
        finally:
            srv.close()
        assert not lab._port_open(port, "127.0.0.1")

    def test_up_publishes_on_the_bind_address_and_says_so(self, monkeypatch, capsys):
        lab = self._mod()
        calls, waited = [], []
        monkeypatch.setattr(lab, "docker_problem", lambda: None)
        monkeypatch.setattr(lab, "container_names", lambda everything=False: set())
        monkeypatch.setattr(lab, "_docker", lambda *a: calls.append(a) or (0, ""))
        monkeypatch.setattr(lab, "wait_http",
                            lambda name, port, host="127.0.0.1", tries=30:
                            waited.append(host) or True)
        assert lab.cmd_up(bind=self.ALL_INTERFACES) == 0
        published = [a[a.index("-p") + 1] for a in calls if "-p" in a]
        assert published == ["0.0.0.0:3000:3000", "0.0.0.0:8080:80", "0.0.0.0:5000:5000"]
        # 0.0.0.0 includes loopback, so `up` confirms each target there
        assert waited == ["127.0.0.1"] * 3
        assert "deliberately vulnerable" in capsys.readouterr().out

    def test_fresh_republishes_existing_targets_on_the_bind_address(self, monkeypatch):
        """`fresh` is what the warning tells you to run when targets created on
        loopback need to move, so it is the path that most needs --bind to hold.
        Containers that already exist are removed and recreated, not restarted
        with the address they were born with."""
        lab = self._mod()
        names = {c[0] for c in lab.CONTAINERS}
        calls = []
        monkeypatch.setattr(lab, "docker_problem", lambda: None)
        monkeypatch.setattr(lab, "container_names", lambda everything=False: set(names))
        monkeypatch.setattr(lab, "_docker", lambda *a: calls.append(a) or (0, ""))
        monkeypatch.setattr(lab, "wait_http", lambda *a, **k: True)
        assert lab.cmd_up(fresh=True, bind=self.ALL_INTERFACES) == 0
        assert [a for a in calls if a[0] == "rm"] == [("rm", "-f", n)
                                                      for n, *_ in lab.CONTAINERS]
        published = [a[a.index("-p") + 1] for a in calls if "-p" in a]
        assert published == ["0.0.0.0:3000:3000", "0.0.0.0:8080:80", "0.0.0.0:5000:5000"]
        assert not [a for a in calls if a[0] == "start"]

    def test_up_on_loopback_says_nothing_about_exposure(self, monkeypatch, capsys):
        lab = self._mod()
        monkeypatch.setattr(lab, "docker_problem", lambda: None)
        monkeypatch.setattr(lab, "container_names", lambda everything=False: set())
        monkeypatch.setattr(lab, "_docker", lambda *a: (0, ""))
        monkeypatch.setattr(lab, "wait_http", lambda *a, **k: True)
        assert lab.cmd_up() == 0
        assert "deliberately vulnerable" not in capsys.readouterr().out

    @pytest.mark.parametrize("argv", [
        ["check", "--bind", "10.0.0.18"],    # would quietly look at loopback
        ["status", "--bind", "10.0.0.18"],
        ["up", "--host", "10.0.0.18"],       # would quietly publish on loopback
        ["fresh", "--host", "10.0.0.18"],
        ["down", "--host", "10.0.0.18"],
    ])
    def test_a_flag_on_the_wrong_verb_is_refused_not_ignored(self, argv, capsys):
        lab = self._mod()
        with pytest.raises(SystemExit) as exit_info:
            lab.main(argv)
        assert exit_info.value.code == 2
        assert "use --" in capsys.readouterr().err

    def test_check_with_a_host_reaches_cmd_check_with_it(self, monkeypatch):
        lab = self._mod()
        seen = []
        monkeypatch.setattr(lab, "cmd_check", lambda args: seen.append(args.host) or 0)
        monkeypatch.setattr(lab, "cmd_status", lambda host: seen.append(("status", host)) or 0)
        assert lab.main(["check", "--host", "10.0.0.18"]) == 0
        assert lab.main(["check"]) == 0
        assert lab.main(["status", "--host", "10.0.0.18"]) == 0
        assert seen == ["10.0.0.18", "127.0.0.1", ("status", "10.0.0.18")]

    def test_the_corpora_carry_no_secret_shapes(self):
        lab = self._mod()
        shapes = re.compile(r"AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}"
                            r"|BEGIN (?:RSA |EC )?PRIVATE KEY|sk-[A-Za-z0-9]{20,}")
        for rel, files in lab.CORPORA.items():
            for name, body in files.items():
                assert not shapes.search(body), (rel, name)

    def test_no_instruction_points_at_a_script_that_is_not_there(self):
        """SETUP.md said `./lab-targets.sh` after the script became `.py`. A
        doc that names a file that does not exist is stale by definition.

        A record keeps its history, so a document whose own first heading says
        it is a log is skipped — by that property rather than by filename,
        because the set of logs differs between this tree and the published
        one and a filename list would be wrong in whichever it was not written
        for."""
        here = pathlib.Path(os.path.dirname(ENTRY))
        for path in sorted(here.rglob("*.md")):
            head = path.read_text(encoding="utf-8").split("\n", 1)[0].lower()
            if head.startswith("#") and head.rstrip().endswith(("log", "changelog")):
                continue
            for m in re.finditer(r"`\./((?:[\w-]+/)*[\w-]+\.(?:py|sh))\b",
                                 path.read_text(encoding="utf-8")):
                # `./x` is relative to the document that says it, which is not
                # always the root now that the checks live in `dev/`.
                named = m.group(1)
                assert (path.parent / named).exists() or (here / named).exists(), \
                    (path.name, named)


class TestMotoLab:
    """dev/moto-lab: the cloud lab planted in a local emulator. The estate is
    weak on purpose, so the rails are tested here, against real sockets and
    the suite's own `aws`; the plant itself is proven by the run recorded in
    dev/moto-lab/VALIDATION.md."""

    PATH = os.path.join(os.path.dirname(ENTRY), "dev", "moto-lab", "moto-lab.py")

    @classmethod
    def _mod(cls):
        spec = importlib.util.spec_from_file_location("moto_lab", cls.PATH)
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod

    @staticmethod
    def _serve(body: bytes, ctype: str):
        """A real HTTP server on a loopback port that answers every GET with
        `body`. Returns (url, stop)."""
        import http.server
        import threading

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_a):
                pass

        srv = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=srv.serve_forever, args=(0.02,), daemon=True).start()
        def stop():
            srv.shutdown()
            srv.server_close()
        return "http://127.0.0.1:%d" % srv.server_address[1], stop

    @staticmethod
    def _closed_port() -> int:
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        return port

    @pytest.mark.parametrize("url", [
        "http://127.0.0.1:5000", "http://127.0.0.1:5000/", "http://localhost:5000",
        "http://[::1]:5000", "http://127.0.0.2:5000"])
    def test_a_loopback_endpoint_with_a_port_is_accepted(self, url):
        assert self._mod().endpoint_ok(url)[0], url

    @pytest.mark.parametrize("url", [
        "https://127.0.0.1:5000",            # https is likelier AWS than Moto
        "http://127.0.0.1",                  # no port
        "http://10.0.0.5:5000",              # private is not this machine
        "http://169.254.169.254:80",         # the metadata address
        "http://moto.example:5000",          # a name is not resolved
        "http://127.0.0.1.nip.io:5000",      # nor one that would resolve to loopback
        "http://127.0.0.1:5000/s3",          # a path
        "http://u:p@127.0.0.1:5000",         # credentials in the URL
        "http://127.0.0.1:port",             # a port that is not a number
        "127.0.0.1:5000", ""])
    def test_anything_else_is_refused(self, url):
        ok, why = self._mod().endpoint_ok(url)
        assert not ok and why, url

    def test_is_moto_believes_only_an_answer_shaped_like_moto(self):
        m = self._mod()
        url, stop = self._serve(b'{"progression": "immediate"}', "application/json")
        try:
            assert m.is_moto(url)[0]
        finally:
            stop()
        for body, ctype in ((b"<html>a web app</html>", "text/html"),
                            (b'{"Account": "123456789012"}', "application/json"),
                            (b'["progression"]', "application/json")):
            url, stop = self._serve(body, ctype)
            try:
                ok, why = m.is_moto(url)
                assert not ok and "not as Moto" in why, body
            finally:
                stop()
        ok, why = m.is_moto("http://127.0.0.1:%d" % self._closed_port(), timeout=2)
        assert not ok and "did not answer" in why

    def test_the_aws_environment_carries_nothing_from_the_caller(self):
        """A leftover key, profile, credential file or endpoint override would
        point a plant somewhere real. Every AWS_* goes; only the emulator's
        own configuration comes back."""
        m = self._mod()
        base = {"PATH": "/usr/bin", "AWS_ACCESS_KEY_ID": "x", "AWS_SECRET_ACCESS_KEY": "x",
                "AWS_SESSION_TOKEN": "x", "AWS_PROFILE": "prod", "AWS_DEFAULT_PROFILE": "prod",
                "AWS_ENDPOINT_URL_S3": "https://s3.example", "AWS_CONFIG_FILE": "/home/x/.aws/c",
                "AWS_SHARED_CREDENTIALS_FILE": "/home/x/.aws/credentials",
                "AWS_IGNORE_CONFIGURED_ENDPOINT_URLS": "true"}
        env = m.aws_env("/s/aws-config", "http://127.0.0.1:5000", base)
        assert {k for k in env if k.startswith("AWS_")} == {
            "AWS_CONFIG_FILE", "AWS_SHARED_CREDENTIALS_FILE", "AWS_ENDPOINT_URL",
            "AWS_EC2_METADATA_DISABLED", "AWS_PAGER"}
        assert env["AWS_CONFIG_FILE"] == "/s/aws-config"
        assert env["AWS_SHARED_CREDENTIALS_FILE"] == os.devnull
        assert env["AWS_ENDPOINT_URL"] == "http://127.0.0.1:5000"
        assert env["PATH"] == "/usr/bin"

    def test_the_configuration_names_the_emulator_and_the_lab_auditor_only(self, tmp_path):
        m = self._mod()
        before = m.config_text("http://127.0.0.1:5000", None)
        assert "[profile %s]" % m.DEPLOY in before and m.AUDITOR not in before
        path = tmp_path / "st" / "aws-config"
        m.write_config(str(path), "http://127.0.0.1:5000", "squawk-moto-1a2b3c")
        text = path.read_text(encoding="utf-8")
        assert oct(path.stat().st_mode & 0o777) == oct(0o600)
        assert text.count("endpoint_url = http://127.0.0.1:5000") == 2
        assert "role_arn = arn:aws:iam::%s:role/squawk-moto-1a2b3c-auditor" % m.ACCOUNT in text
        keys = re.findall(r"^aws_\w+_key\w* = (.*)$", text, re.M)
        assert keys == [m.FAKE_KEY, m.FAKE_KEY]

    def test_plant_refuses_before_any_aws_call(self, tmp_path, capsys):
        """Both rails stop the plant before the CLI runs at all: a remote
        endpoint, and a loopback port that is not Moto."""
        m = self._mod()
        log = os.environ["SQUAWK_TEST_AWS_LOG"]
        before = os.path.getsize(log) if os.path.exists(log) else 0
        rc = m.main(["--endpoint", "http://10.0.0.5:5000", "--state", str(tmp_path), "plant"])
        assert rc == 2 and "not a loopback address" in capsys.readouterr().out
        url, stop = self._serve(b"<html>not moto</html>", "text/html")
        try:
            rc = m.main(["--endpoint", url, "--state", str(tmp_path), "plant"])
        finally:
            stop()
        assert rc == 2 and "not as Moto" in capsys.readouterr().out
        after = os.path.getsize(log) if os.path.exists(log) else 0
        assert after == before, "an aws call ran before the rails"
        assert not os.listdir(str(tmp_path)), "nothing is written before the rails"

    def test_the_seed_plants_every_name_the_check_looks_for(self):
        """lab-targets.py holds each cloud stage to names from the lab. The
        seed is a second copy of the lab, so a name the check expects and the
        seed never plants would fail the stage for the seed's sake."""
        lab = TestLabTargets._mod()
        # The calls only: a progress line naming a plant is not a plant.
        src = "\n".join(line for line in open(self.PATH, encoding="utf-8")
                        if "did(" not in line)
        wanted = {n for t in lab.TARGETS if t.get("cloud")
                  for names in t["stages"].values() for n in names}
        assert wanted
        planted = set(re.findall(r'n \+ "(-[a-z-]+)"', src)) | set(
            re.findall(r'\("(-[a-z]+)", "SquawkLab', src))
        # The analyzer is the one plant Moto cannot hold; the seed says so.
        missing = wanted - planted - {"-analyzer"}
        assert not missing, missing
        assert "-analyzer (analyzer.tf): Moto does not emulate" in src

    def test_the_image_is_pinned_by_digest_and_published_on_loopback(self):
        m = self._mod()
        assert re.fullmatch(r"motoserver/moto@sha256:[0-9a-f]{64}", m.IMAGE)
        src = open(self.PATH, encoding="utf-8").read()
        assert '"-p", "%s:%d:5000"' in src and 'bind = "127.0.0.1"' in src
