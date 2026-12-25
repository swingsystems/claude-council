#!/usr/bin/env python3
"""Offline tests. No network, no API keys, no real Keychain access."""
import json, os, subprocess, sys, tempfile, unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "council.py"


def run(args, home, stdin=None):
    """Run the CLI against a throwaway COUNCIL_HOME.

    Clearing the env vars is not enough: key resolution falls through to the
    macOS Keychain, so a developer with a real key configured would have the
    suite make live API calls -- slow, billable, and dependent on someone
    else's uptime. Point keychain_service at a name that cannot exist so the
    lookup always misses.
    """
    env = {**os.environ, "COUNCIL_HOME": str(home)}
    env.pop("NVIDIA_API_KEY", None)
    env.pop("OPENAI_API_KEY", None)
    cfg = Path(home) / "config.json"
    if cfg.exists():
        c = json.loads(cfg.read_text())
        changed = False
        for prov in c.get("providers", {}).values():
            if prov.get("keychain_service") != "council-test-no-such-service":
                prov["keychain_service"] = "council-test-no-such-service"
                changed = True
        if changed:
            cfg.write_text(json.dumps(c, indent=2) + "\n")
    return subprocess.run([sys.executable, str(SCRIPT), *args], input=stdin,
                          capture_output=True, text=True, env=env, timeout=60)


class CouncilTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name) / "council"

    def tearDown(self):
        self.tmp.cleanup()

    def test_seeds_config_on_first_run(self):
        r = run(["--show"], self.home)
        self.assertTrue((self.home / "config.json").exists())
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_rejects_non_object_panelist(self):
        run(["--show"], self.home)
        r = run(["--configure"], self.home, stdin='{"panelists":["nope"]}')
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("must be a JSON object", r.stdout + r.stderr)

    def test_rejects_unknown_provider_and_role(self):
        run(["--show"], self.home)
        spec = '{"panelists":[{"name":"a","provider":"zzz","model":"m","role":"qqq"}]}'
        r = run(["--configure"], self.home, stdin=spec)
        self.assertNotEqual(r.returncode, 0)
        out = r.stdout + r.stderr
        self.assertIn("unknown provider", out)
        self.assertIn("unknown role", out)

    def test_rejects_duplicate_names(self):
        run(["--show"], self.home)
        spec = ('{"panelists":[{"name":"a","provider":"nvidia","model":"m","role":"security"},'
                '{"name":"a","provider":"nvidia","model":"n","role":"security"}]}')
        r = run(["--configure"], self.home, stdin=spec)
        self.assertIn("duplicate", (r.stdout + r.stderr).lower())

    def test_missing_prompt_file_exits_cleanly(self):
        run(["--show"], self.home)
        r = run(["--prompt-file", "/definitely/not/here.txt"], self.home)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("Cannot read prompt file", r.stdout + r.stderr)
        self.assertNotIn("Traceback", r.stderr)

    def test_set_key_rejects_whitespace(self):
        run(["--show"], self.home)
        r = run(["--set-key", "nvidia"], self.home, stdin="key with spaces\n")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("whitespace", (r.stdout + r.stderr).lower())

    def test_set_key_stores_0600_and_hides_key(self):
        run(["--show"], self.home)
        secret = "nvapi-" + "x" * 64
        r = run(["--set-key", "nvidia"], self.home, stdin=secret + "\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        creds = self.home / "credentials.json"
        self.assertEqual(oct(creds.stat().st_mode)[-3:], "600")
        self.assertNotIn(secret, r.stdout + r.stderr)      # never echoed
        self.assertIn("fingerprint", r.stdout)
        self.assertEqual(json.loads(creds.read_text())["NVIDIA_API_KEY"], secret)

    def test_extra_body_cannot_override_reserved_fields(self):
        run(["--show"], self.home)
        spec = ('{"panelists":[{"name":"x","provider":"nvidia","model":"m",'
                '"role":"security","extra_body":{"messages":[]}}]}')
        self.assertEqual(run(["--configure"], self.home, stdin=spec).returncode, 0)
        run(["--set-key", "nvidia"], self.home, stdin="nvapi-" + "y" * 64 + "\n")
        r = run(["--check"], self.home)
        self.assertIn("may not override", r.stdout + r.stderr)

    def test_no_key_reports_cleanly(self):
        run(["--show"], self.home)
        r = run(["--check"], self.home)
        self.assertIn("no key", r.stdout + r.stderr)
        self.assertNotIn("Traceback", r.stderr)

    def test_roles_fall_back_to_bundled_defaults(self):
        r = run(["--list-roles"], self.home)
        self.assertEqual(r.returncode, 0, r.stderr)
        for role in ("correctness", "security", "regression"):
            self.assertIn(role, r.stdout)


class SecretPreflightTests(unittest.TestCase):
    """Fan-out multiplies the blast radius of a leaked credential.

    One diff goes to N providers, each with its own retention policy and
    jurisdiction, and unlike a git commit there is no way to un-send it. The
    scanner is deliberately biased toward false positives: a spurious warning
    costs one flag, a missed credential costs a rotation across every vendor --
    assuming you even notice.
    """

    def setUp(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("council", SCRIPT)
        self.m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.m)

    def test_catches_common_credential_shapes(self):
        cases = {
            "AKIAIOSFODNN7EXAMPLE": "AWS access key",
            "sk-proj-AbCdEf0123456789XyZaBcDe": "OpenAI key",
            "nvapi-AbCdEf0123456789XyZaBcDeFg": "NVIDIA key",
            "ghp_AbCdEf0123456789XyZaBcDeFgHi": "GitHub token",
            "-----BEGIN RSA PRIVATE KEY-----": "private key",
            "postgres://admin:hunter2@db:5432/x": "connection string with password",
            'password = "correcthorsebattery"': "assigned secret",
        }
        for text, label in cases.items():
            found = self.m.scan_for_secrets(text)
            self.assertTrue(found, f"missed: {label} in {text[:30]}")
            self.assertEqual(found[0][1], label, f"mislabelled {text[:30]}")

    def test_reports_the_line_number(self):
        text = "clean\nalso clean\nAKIAIOSFODNN7EXAMPLE\n"
        self.assertEqual(self.m.scan_for_secrets(text)[0][0], 3)

    def test_never_echoes_the_secret_in_full(self):
        secret = "AKIAIOSFODNN7EXAMPLE"
        _, _, shown = self.m.scan_for_secrets(secret)[0]
        self.assertNotIn(secret, shown)
        self.assertLess(len(shown), len(secret))

    def test_catches_pii_not_just_credentials(self):
        """A review tool meets card numbers and SSNs in test fixtures and sample
        rows. They are not credentials, but they are equally unrecallable once
        fanned out to five providers."""
        self.assertEqual(self.m.scan_for_secrets("4111 1111 1111 1111")[0][1],
                         "payment card number")
        self.assertEqual(self.m.scan_for_secrets("SSN 123-45-6789")[0][1],
                         "US SSN")
        self.assertEqual(
            self.m.scan_for_secrets("Bearer abcdefghijklmnopqrstuvwxyz123456")[0][1],
            "bearer token")

    def test_luhn_keeps_long_digit_runs_from_tripping_the_card_rule(self):
        """Without Luhn, every order id, timestamp and account number is a card
        number and the scan becomes noise people disable."""
        for benign in ("order_id = 1234567890123456",
                       "timestamp 20260826120000123",
                       "seq 9999999999999999"):
            self.assertEqual(self.m.scan_for_secrets(benign), [],
                             f"false positive: {benign}")

    def test_ordinary_code_is_not_flagged(self):
        code = ("def add(a, b):\n    return a + b\n"
                "# token = the auth token is validated upstream\n"
                "api_key = os.environ['API_KEY']\n"
                "self.assertEqual(status, 200)\n")
        self.assertEqual(self.m.scan_for_secrets(code), [],
                         "false positive on ordinary code")

    def test_dispatch_is_refused_when_a_secret_is_present(self):
        import tempfile, os
        home = Path(tempfile.mkdtemp()) / "council"
        run(["--show"], home)
        p = Path(tempfile.mktemp(suffix=".txt"))
        p.write_text("review this\nAKIAIOSFODNN7EXAMPLE\n")
        r = run(["--prompt-file", str(p)], home)
        self.assertEqual(r.returncode, 2)
        self.assertIn("REFUSED", r.stdout + r.stderr)
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", r.stdout + r.stderr)


class LineageTests(unittest.TestCase):
    """A panel's value is decorrelated blind spots, not headcount. Same-lineage
    panelists miss the same bug the same way and then agree, which naive
    majority logic promotes -- so the panel is most confidently wrong exactly
    where it is least informative."""

    def setUp(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("council", SCRIPT)
        self.m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.m)

    def test_lineage_comes_from_the_vendor_prefix(self):
        self.assertEqual(
            self.m.lineage_of({"model": "openai/gpt-oss-120b"}), "openai")
        self.assertEqual(
            self.m.lineage_of({"model": "deepseek-ai/deepseek-v4-pro"}), "deepseek-ai")

    def test_a_direct_model_falls_back_to_its_provider(self):
        self.assertEqual(
            self.m.lineage_of({"model": "gpt-5.2", "provider": "openai"}), "openai")

    def test_an_explicit_lineage_overrides_the_prefix(self):
        """Vendor prefix is a proxy. A operator who knows two models share a
        base must be able to say so."""
        self.assertEqual(
            self.m.lineage_of({"model": "someco/llama-derived", "lineage": "meta"}),
            "meta")

    def test_two_openai_models_collapse_to_one_vote(self):
        """The exact flaw that shipped in the default panel: gpt-5.2 and
        gpt-oss-120b are both OpenAI lineage, so six seats were five
        perspectives."""
        panel = [
            {"name": "gpt", "model": "gpt-5.2", "provider": "openai"},
            {"name": "gptoss", "model": "openai/gpt-oss-120b", "provider": "nvidia"},
            {"name": "kimi", "model": "moonshotai/kimi-k3", "provider": "nvidia"},
        ]
        self.assertEqual(self.m.collapsed_vote_count(panel), 2)
        self.assertEqual(sorted(self.m.lineage_groups(panel)["openai"]),
                         ["gpt", "gptoss"])

    def test_a_fully_diverse_panel_collapses_to_nothing(self):
        panel = [{"name": n, "model": f"{v}/m", "provider": "nvidia"}
                 for n, v in [("a", "deepseek-ai"), ("b", "moonshotai"),
                              ("c", "nvidia"), ("d", "minimaxai")]]
        self.assertEqual(self.m.collapsed_vote_count(panel), 4)


class PolicyHookTests(unittest.TestCase):
    """The regex scan catches credential shapes. It cannot recognise a
    proprietary algorithm or an unreleased strategy, and that class of exposure
    is invisible to pattern matching by definition. The hook exists so the tool
    does not have to grow a worse detector than the ones security teams already
    run."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name) / "council"
        run(["--show"], self.home)
        self.hook = Path(self.tmp.name) / "hook.sh"

    def tearDown(self):
        self.tmp.cleanup()

    def _set_hook(self, body, timeout=30):
        self.hook.write_text("#!/bin/bash\n" + body + "\n")
        self.hook.chmod(0o755)
        cfg = self.home / "config.json"
        c = json.loads(cfg.read_text())
        c["policy_hook"] = {"command": [str(self.hook)], "timeout": timeout}
        cfg.write_text(json.dumps(c, indent=2) + "\n")

    def _prompt(self, text="review this\n"):
        p = Path(self.tmp.name) / "p.txt"
        p.write_text(text)
        return str(p)

    def test_a_refusing_hook_blocks_dispatch_and_gives_the_reason(self):
        self._set_hook('echo "unreleased strategy may not leave the building"; exit 1')
        r = run(["--prompt-file", self._prompt()], self.home)
        self.assertEqual(r.returncode, 3)
        self.assertIn("unreleased strategy", r.stdout + r.stderr)

    def test_the_hook_receives_the_exact_prompt_on_stdin(self):
        marker = "CANARY-8fd21"
        out = Path(self.tmp.name) / "seen.txt"
        self._set_hook(f'cat > {out}; exit 1')
        run(["--prompt-file", self._prompt(f"review {marker}\n")], self.home)
        self.assertIn(marker, out.read_text())

    def test_a_missing_hook_fails_closed(self):
        """A configured backend that is not there is a broken control, not an
        absent one. Failing open here would ship the data the hook exists to
        withhold."""
        cfg = self.home / "config.json"
        c = json.loads(cfg.read_text())
        c["policy_hook"] = {"command": ["/nonexistent/guard-binary"]}
        cfg.write_text(json.dumps(c, indent=2) + "\n")
        r = run(["--prompt-file", self._prompt()], self.home)
        self.assertEqual(r.returncode, 3)
        self.assertIn("not found", r.stdout + r.stderr)

    def test_a_hanging_hook_fails_closed(self):
        self._set_hook("sleep 30", timeout=1)
        r = run(["--prompt-file", self._prompt()], self.home)
        self.assertEqual(r.returncode, 3)
        self.assertIn("timed out", r.stdout + r.stderr)

    def test_no_hook_configured_is_not_an_error(self):
        r = run(["--prompt-file", self._prompt()], self.home)
        self.assertNotEqual(r.returncode, 3, "absent hook must not block")


class ValidatorContractTests(unittest.TestCase):
    """validate_panelists runs inside HTTP handler threads, so it must be pure:
    return problems, write nothing, never call sys.exit. A previous refactor
    left the write-and-exit tail inside it, which killed the web UI's
    connection instead of returning an error. The CLI tests all still passed,
    so this contract needs its own test."""

    def setUp(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("council", SCRIPT)
        self.m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.m)
        self.cfg = {"providers": {"nvidia": {"base_url": "x", "api_key_env": "K"}},
                    "panelists": [{"name": "keep", "provider": "nvidia",
                                   "model": "m", "role": "security"}]}
        self.roles = {"roles": {"security": {"label": "s", "lens": "l"}}}

    def test_returns_errors_without_exiting(self):
        bad = [{"name": "a", "provider": "ghost", "model": "m", "role": "ghost"}]
        errs = self.m.validate_panelists(self.cfg, self.roles, bad)   # must not raise
        self.assertEqual(len(errs), 2)

    def test_does_not_mutate_config(self):
        good = [{"name": "new", "provider": "nvidia", "model": "m2",
                 "role": "security"}]
        self.assertEqual(self.m.validate_panelists(self.cfg, self.roles, good), [])
        self.assertEqual(self.cfg["panelists"][0]["name"], "keep")   # untouched

    def test_valid_panel_returns_empty_list(self):
        good = [{"name": "a", "provider": "nvidia", "model": "m", "role": "security"}]
        self.assertEqual(self.m.validate_panelists(self.cfg, self.roles, good), [])


if __name__ == "__main__":
    unittest.main(verbosity=2)


class TestFreeTierAndDynamicPanel(unittest.TestCase):
    """Added 2026-09-10 after the shipped default panel rotted.

    Four of six configured models were gone: gpt-oss-120b EOL 09-03,
    minimax-m3 EOL 09-09, and three more 404 or refuse connections. A council
    that seats models by hand goes stale the moment a vendor retires one, and
    the failure is silent — you get one panelist and a review that looks like it
    happened.
    """

    def setUp(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("council", SCRIPT)
        self.m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.m)

    # ── free-tier handling ────────────────────────────────────────────────
    def test_free_models_are_recognised(self):
        self.assertTrue(self.m.is_free("google/gemma-4-31b-it:free"))
        self.assertFalse(self.m.is_free("gpt-5.2"))
        self.assertFalse(self.m.is_free("nvidia/nemotron-3-super-120b-a12b"))

    def test_free_models_get_a_bigger_token_budget(self):
        """Measured on OpenRouter: four free models returned EMPTY content at
        700 tokens while spending 2,100-2,400 on hidden reasoning, and answered
        properly at 3,000. A budget sized for the visible answer buys none."""
        self.assertGreater(self.m.budget_for_model("x/y:free", 700), 700)
        self.assertEqual(self.m.budget_for_model("gpt-5.2", 700), 700)

    # ── the probe must be realistic ───────────────────────────────────────
    def test_the_probe_prompt_is_not_one_line(self):
        """`probe = "Reply with: ok"` is why kimi-k3 looked healthy and then
        could not answer a real prompt. A short probe measures the wrong thing:
        of 58 NIM models that passed a one-liner, 2 could handle a full prompt."""
        # 400 is a floor against a ONE-LINER, not a target length. The failure
        # being guarded is "Reply with: ok" (14 chars), not "slightly short".
        self.assertGreater(len(self.m.PROBE_PROMPT), 400)
        self.assertIn("\n", self.m.PROBE_PROMPT)

    # ── provider preference ───────────────────────────────────────────────
    def test_provider_preference_defaults_to_nvidia_then_openrouter(self):
        order = self.m.provider_order({"providers": {"openrouter": {}, "nvidia": {}}})
        self.assertEqual(order[0], "nvidia")
        self.assertIn("openrouter", order)

    def test_an_explicit_preference_is_honoured(self):
        cfg = {"provider_preference": ["openrouter", "nvidia"],
               "providers": {"openrouter": {}, "nvidia": {}}}
        self.assertEqual(self.m.provider_order(cfg)[0], "openrouter")

    def test_a_preference_naming_an_unconfigured_provider_is_skipped(self):
        cfg = {"provider_preference": ["ghost", "nvidia"], "providers": {"nvidia": {}}}
        self.assertEqual(self.m.provider_order(cfg), ["nvidia"])

    # ── candidate selection ───────────────────────────────────────────────
    def test_openrouter_candidates_are_free_only(self):
        """A paid OpenRouter model would bill silently. The whole point of that
        provider here is the zero-cost tier."""
        cat = [{"id": "a/paid-model"}, {"id": "b/good:free"}, {"id": "c/embed:free"}]
        got = self.m.candidate_models(cat, "openrouter", dead=set(), in_use=set())
        self.assertIn("b/good:free", got)
        self.assertNotIn("a/paid-model", got)

    def test_non_chat_models_are_excluded(self):
        cat = [{"id": "x/embed-v2:free"}, {"id": "x/rerank:free"}, {"id": "x/chat:free"}]
        got = self.m.candidate_models(cat, "openrouter", dead=set(), in_use=set())
        self.assertEqual(got, ["x/chat:free"])

    def test_image_models_are_not_seated_as_reviewers(self):
        """--autopanel seated google/diffusiongemma-26b-a4b-it as the security
        reviewer on its first run. It answered the probe — an image generator
        emits text happily — so responding is not evidence of being a chat
        model."""
        cat = [{"id": "google/diffusiongemma-26b-a4b-it"}, {"id": "x/chat:free"}]
        got = self.m.candidate_models(cat, "nvidia", dead=set(), in_use=set())
        self.assertNotIn("google/diffusiongemma-26b-a4b-it", got)

    def test_known_dead_models_are_not_reprobed(self):
        cat = [{"id": "x/dead:free"}, {"id": "x/live:free"}]
        got = self.m.candidate_models(cat, "openrouter", dead={"x/dead:free"},
                                      in_use=set())
        self.assertEqual(got, ["x/live:free"])

    def test_nvidia_candidates_are_not_filtered_to_free(self):
        """NVIDIA's catalog carries no :free suffix — the whole key is free."""
        cat = [{"id": "nvidia/nemotron-3-super-120b-a12b"}]
        got = self.m.candidate_models(cat, "nvidia", dead=set(), in_use=set())
        self.assertEqual(got, ["nvidia/nemotron-3-super-120b-a12b"])

    # ── seating ───────────────────────────────────────────────────────────
    def test_seating_prefers_distinct_lineages(self):
        """One vendor wearing five hats is one opinion. Lineage diversity is the
        entire premise of a cross-vendor council."""
        probed = [{"model": "acme/fast-a:free", "elapsed": 1.0, "ok": True},
                  {"model": "acme/fast-b:free", "elapsed": 1.1, "ok": True},
                  {"model": "other/slower:free", "elapsed": 9.0, "ok": True}]
        seats = self.m.seat_from_probes(probed, roles=["r1", "r2"])
        vendors = {s["model"].split("/")[0] for s in seats}
        self.assertEqual(len(vendors), 2, f"expected 2 lineages, got {seats}")

    def test_only_models_that_answered_are_seated(self):
        probed = [{"model": "a/ok:free", "elapsed": 2.0, "ok": True},
                  {"model": "b/dead:free", "elapsed": 30.0, "ok": False}]
        seats = self.m.seat_from_probes(probed, roles=["r1", "r2"])
        self.assertEqual([s["model"] for s in seats], ["a/ok:free"])

    def test_no_survivors_seats_nobody_rather_than_guessing(self):
        seats = self.m.seat_from_probes(
            [{"model": "a/x:free", "elapsed": 30.0, "ok": False}], roles=["r1"])
        self.assertEqual(seats, [])


class TestStrategyRolesAndPerRunOverride(unittest.TestCase):
    """Added 2026-10-02. The nine shipped roles are all CODE-review lenses —
    correctness, security, regression, performance, data-integrity. They were
    being used for TRADING STRATEGY questions: should the wheel roll puts, is
    the MA20 trail giving back too much, how should stranded cash be sized.

    A "security engineer" lens has nothing to say about covered-call strike
    selection, so the model silently abandons the role and answers as a
    generalist. The observable cost: on an exit-rule review all four panelists
    converged on "loosen the engage gate", and measurement showed that would
    have HALVED the strategy. Four generalists agreeing is far weaker evidence
    than four genuinely different perspectives agreeing.

    These roles are built to DISAGREE with each other by construction, which is
    the only thing that makes consensus informative.
    """

    def setUp(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("council", SCRIPT)
        self.m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.m)
        import json, pathlib
        self.roles = json.loads(
            (pathlib.Path(SCRIPT).parent.parent / "defaults" / "roles.json").read_text())

    STRATEGY = ("status-quo-defender", "overfitting-sceptic", "evidence-auditor",
                "risk-of-ruin", "execution-realist")

    def test_the_strategy_roles_exist(self):
        for r in self.STRATEGY:
            self.assertIn(r, self.roles["roles"], f"missing role: {r}")

    def test_every_role_has_a_label_and_a_lens(self):
        for key, role in self.roles["roles"].items():
            self.assertTrue(role.get("label"), key)
            self.assertGreater(len(role.get("lens", "")), 120, key)

    def test_the_code_roles_are_untouched(self):
        """Adding strategy roles must not disturb code review."""
        for r in ("correctness", "security", "regression", "performance",
                  "data-integrity", "architecture", "simplicity", "product",
                  "generalist"):
            self.assertIn(r, self.roles["roles"])

    def test_the_defender_is_told_to_argue_FOR_the_status_quo(self):
        """Every other seat is free to propose change. Without one seat whose
        job is to defend doing nothing, 'change something' wins by default."""
        lens = self.roles["roles"]["status-quo-defender"]["lens"].lower()
        self.assertTrue(any(w in lens for w in ("do nothing", "unchanged",
                                                "status quo", "not change")))

    def test_the_sceptic_is_told_about_sample_size(self):
        lens = self.roles["roles"]["overfitting-sceptic"]["lens"].lower()
        self.assertTrue(any(w in lens for w in ("sample", "noise", "overfit")))

    def test_the_auditor_separates_measured_from_assumed(self):
        lens = self.roles["roles"]["evidence-auditor"]["lens"].lower()
        self.assertTrue(any(w in lens for w in ("measured", "assumed", "evidence")))

    # ── per-run override ─────────────────────────────────────────────────
    def test_roles_can_be_overridden_per_run(self):
        panel = [{"name": "a", "role": "correctness"},
                 {"name": "b", "role": "security"}]
        out = self.m.apply_role_override(panel, "risk-of-ruin,evidence-auditor")
        self.assertEqual([p["role"] for p in out],
                         ["risk-of-ruin", "evidence-auditor"])

    def test_an_override_shorter_than_the_panel_cycles(self):
        """Three panelists, two roles: the third reuses the first rather than
        falling back to its code-review lens, which would be the wrong domain."""
        panel = [{"name": n, "role": "correctness"} for n in "abc"]
        out = self.m.apply_role_override(panel, "risk-of-ruin,evidence-auditor")
        self.assertEqual([p["role"] for p in out],
                         ["risk-of-ruin", "evidence-auditor", "risk-of-ruin"])

    def test_no_override_leaves_the_panel_alone(self):
        panel = [{"name": "a", "role": "correctness"}]
        self.assertEqual(self.m.apply_role_override(panel, None)[0]["role"],
                         "correctness")

    def test_an_unknown_role_in_the_override_is_rejected_loudly(self):
        """Silently falling back would run a review that LOOKS role-diverse."""
        panel = [{"name": "a", "role": "correctness"}]
        with self.assertRaises(SystemExit):
            self.m.apply_role_override(panel, "no-such-role", roles=self.roles)

    def test_the_override_does_not_mutate_the_caller_list(self):
        panel = [{"name": "a", "role": "correctness"}]
        self.m.apply_role_override(panel, "risk-of-ruin")
        self.assertEqual(panel[0]["role"], "correctness")


class AutoReplaceTests(unittest.TestCase):
    """Dead panelists get replaced; busy or mis-keyed ones never do."""

    def setUp(self):
        import importlib.util
        self.tmp = tempfile.TemporaryDirectory()
        os.environ["COUNCIL_HOME"] = str(Path(self.tmp.name) / "council")
        spec = importlib.util.spec_from_file_location("council_ar", SCRIPT)
        self.m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.m)
        self.m.ensure_home()
        os.environ.pop("COUNCIL_HOME", None)

    def tearDown(self):
        self.tmp.cleanup()

    def _cfg(self):
        return {"providers": {"nvidia": {"base_url": "http://x", "api_key_env": "X"}},
                "panelists": [
                    {"name": "gpt", "provider": "nvidia", "model": "openai/gpt-x",
                     "role": "correctness", "enabled": True},
                    {"name": "mistral", "provider": "nvidia",
                     "model": "mistralai/old", "role": "product", "enabled": True,
                     "extra_body": {"reasoning_effort": "high"}, "timeout": 300}]}

    def _fail(self, name, err, n=1):
        for _ in range(n):
            self.m.record_outcomes([{"name": name, "ok": False, "error": err}])

    # -- the crash that started this
    def test_http_detail_survives_an_error_without_a_stream(self):
        import urllib.error
        exc = urllib.error.HTTPError("u", 400, "DEGRADED function cannot be invoked",
                                     {}, None)
        self.assertIn("DEGRADED", self.m._http_detail(exc))

    def test_ask_does_not_raise_on_a_rebuilt_400(self):
        import urllib.error
        def boom(*a, **k):
            raise urllib.error.HTTPError("u", 400, "DEGRADED function", {}, None)
        self.m._post_chat = boom
        self.m.resolve_key = lambda p, c: "k"
        r = self.m.ask(self._cfg(), {"roles": {}}, {},
                       {"name": "p", "provider": "nvidia", "model": "a/b",
                        "lens": "x"}, "hi", 5)
        self.assertFalse(r["ok"])
        self.assertIn("DEGRADED", r["error"])

    # -- classification
    def test_new_failure_kinds(self):
        c = self.m.classify_error
        self.assertEqual(c("HTTP 400: DEGRADED function cannot be invoked"), "degraded")
        self.assertEqual(c("RemoteDisconnected: Remote end closed"), "unreachable")
        self.assertEqual(c("HTTP 410: end of life"), "retired")
        self.assertEqual(c("HTTP 503: This model is currently experiencing high demand"),
                         "overloaded")
        self.assertEqual(c("HTTP 429: You exceeded your current quota"), "rate_limited")
        self.assertEqual(c('HTTP 402: {"message":"You need a subscription to access '
                           'this API."}'), "billing")

    def test_quota_and_demand_errors_never_trigger_replacement(self):
        for err in ("HTTP 429: You exceeded your current quota",
                    "HTTP 503: experiencing high demand"):
            self._fail("g", err, 10)
            self.assertIsNone(self.m.needs_replacement(
                self.m.load_health()["panelists"]["g"]), err)

    # -- when to replace
    def test_retired_is_replaced_on_the_first_failure(self):
        self._fail("mistral", "HTTP 410: reached its end of life")
        e = self.m.load_health()["panelists"]["mistral"]
        self.assertEqual(self.m.needs_replacement(e), "retired")

    def test_not_found_needs_a_streak(self):
        self._fail("k", "HTTP 404: Not Found", 2)
        e = self.m.load_health()["panelists"]["k"]
        self.assertIsNone(self.m.needs_replacement(e))
        self._fail("k", "HTTP 404: Not Found")
        e = self.m.load_health()["panelists"]["k"]
        self.assertIn("3 runs in a row", self.m.needs_replacement(e))

    def test_a_success_resets_the_streak(self):
        self._fail("k", "HTTP 404: Not Found", 2)
        self.m.record_outcomes([{"name": "k", "ok": True, "elapsed": 1.0}])
        self._fail("k", "HTTP 404: Not Found", 2)
        e = self.m.load_health()["panelists"]["k"]
        self.assertEqual(e["streak"], 2)
        self.assertIsNone(self.m.needs_replacement(e))

    def test_busy_or_miskeyed_models_are_never_auto_replaced(self):
        for err in ("HTTP 529 overloaded", "timed out", "HTTP 401: bad key"):
            name = err[:6]
            self._fail(name, err, 10)
            e = self.m.load_health()["panelists"][name]
            self.assertIsNone(self.m.needs_replacement(e), err)

    def test_legacy_entry_without_streak_uses_lifetime_record(self):
        e = {"attempts": 49, "ok": 21, "errors": {"not_found": 15, "other": 10},
             "last_error": "HTTP 404"}
        self.assertIn("mostly not_found", self.m.needs_replacement(e))
        e2 = {"attempts": 49, "ok": 21, "errors": {"overloaded": 28}}
        self.assertIsNone(self.m.needs_replacement(e2))

    # -- what replacement does
    def test_auto_replace_rewrites_the_seat_and_logs_it(self):
        cfg = self._cfg()
        self.m.save_json(self.m.CONFIG_PATH, cfg)
        self._fail("mistral", "HTTP 410: end of life")
        finder = lambda *a, **k: ({"model": "qwen/qwen3-new", "elapsed": 9.0, "ok": True}, [])
        done = self.m.auto_replace(cfg, {}, 5, log=lambda m: None, finder=finder)
        self.assertEqual(len(done), 1)
        seat = next(p for p in cfg["panelists"] if p["model"] == "qwen/qwen3-new")
        self.assertEqual(seat["role"], "product")          # role kept
        self.assertEqual(seat["timeout"], 300)             # settings kept
        self.assertNotIn("extra_body", seat)               # model-specific, dropped
        self.assertNotEqual(seat["name"], "mistral")       # fresh health history
        h = self.m.load_health()
        self.assertEqual(h["replacements"][0]["old_model"], "mistralai/old")
        self.assertIn("mistralai/old", h["unavailable"])
        on_disk = json.loads(self.m.CONFIG_PATH.read_text())
        self.assertIn("qwen/qwen3-new", [p["model"] for p in on_disk["panelists"]])

    def test_no_working_candidate_leaves_the_panel_alone(self):
        cfg = self._cfg()
        before = json.dumps(cfg, sort_keys=True)
        self._fail("mistral", "HTTP 410: end of life")
        done = self.m.auto_replace(cfg, {}, 5, log=lambda m: None,
                                   finder=lambda *a, **k: (None, []))
        self.assertEqual(done, [])
        self.assertEqual(json.dumps(cfg, sort_keys=True), before)

    def test_healthy_panel_probes_nothing(self):
        called = []
        self.m.auto_replace(self._cfg(), {}, 5, log=lambda m: None,
                            finder=lambda *a, **k: called.append(1) or (None, []))
        self.assertEqual(called, [])

    def test_one_bad_probe_does_not_sink_the_search(self):
        m = self.m
        m.resolve_key = lambda p, c: "k"
        m._request = lambda *a, **k: {"data": [{"id": "deepseek-ai/deepseek-v9"},
                                               {"id": "qwen/qwen3-big"}]}
        def fake_ask(cfg, roles, creds, p, *a, **k):
            if p["model"].startswith("deepseek"):
                raise KeyError("file")
            return {"name": p["model"], "ok": True, "elapsed": 3.0}
        m.ask = fake_ask
        best, results = m.find_replacement(self._cfg(), {}, self._cfg()["panelists"][1],
                                           5, log=lambda s: None)
        self.assertEqual(best["model"], "qwen/qwen3-big")
        self.assertEqual(len(results), 2)

    def test_a_new_vendor_beats_a_faster_seated_one(self):
        m = self.m
        m.resolve_key = lambda p, c: "k"
        m._request = lambda *a, **k: {"data": [{"id": "openai/gpt-oss-fast"},
                                               {"id": "qwen/qwen3-slow"}]}
        m.ask = lambda cfg, roles, creds, p, *a, **k: {
            "name": p["model"], "ok": True,
            "elapsed": 1.0 if "fast" in p["model"] else 20.0}
        best, _ = m.find_replacement(self._cfg(), {}, self._cfg()["panelists"][1],
                                     5, log=lambda s: None)
        self.assertEqual(best["model"], "qwen/qwen3-slow")

    def test_small_models_are_recognised(self):
        small = self.m.looks_small
        for mid in ("poolside/laguna-xs-2.1", "thinkingmachines/inkling-2-mini",
                    "meta/llama-3.1-8b-instruct", "x/nano-9"):
            self.assertTrue(small(mid), mid)
        for mid in ("nvidia/nemotron-3-ultra-550b-a55b", "qwen/qwen3-235b-a22b",
                    "deepseek-ai/deepseek-v3.2", "openai/gpt-5.2",
                    "minimaxai/minimax-m3.1-flash"):
            self.assertFalse(small(mid), mid)

    def test_a_big_seated_vendor_beats_a_tiny_new_one(self):
        m = self.m
        m.resolve_key = lambda p, c: "k"
        m._request = lambda *a, **k: {"data": [{"id": "poolside/laguna-xs-2.1"},
                                               {"id": "openai/gpt-oss-120b"}]}
        m.ask = lambda cfg, roles, creds, p, *a, **k: {
            "name": p["model"], "ok": True,
            "elapsed": 1.0 if "laguna" in p["model"] else 30.0}
        best, _ = m.find_replacement(self._cfg(), {}, self._cfg()["panelists"][1],
                                     5, log=lambda s: None)
        self.assertEqual(best["model"], "openai/gpt-oss-120b")

    # -- searching beyond the target's own provider
    def _multi_cfg(self):
        cfg = self._cfg()
        cfg["providers"].update({
            "groq": {"base_url": "http://groq", "api_key_env": "G", "free": True},
            "openai": {"base_url": "http://openai", "api_key_env": "O"},
            "cerebras": {"base_url": "http://cerebras", "api_key_env": "C",
                         "free": True},
        })
        return cfg

    def test_other_free_providers_are_searched_and_paid_ones_are_not(self):
        m = self.m
        fetched = []
        catalogs = {"http://x": [{"id": "nvidia/dead-one"}],
                    "http://groq": [{"id": "qwen/qwen3-32b"}],
                    "http://openai": [{"id": "gpt-9"}],
                    "http://cerebras": []}
        def req(url, *a, **k):
            base = url.rsplit("/models", 1)[0]
            fetched.append(base)
            return {"data": catalogs[base]}
        m._request = req
        m.resolve_key = lambda p, c: "k"
        m.ask = lambda cfg, roles, creds, p, *a, **k: {
            "name": p["model"], "ok": p["model"] != "nvidia/dead-one",
            "elapsed": 2.0, "error": "HTTP 404: Not Found"}
        best, results = m.find_replacement(self._multi_cfg(), {},
                                           self._cfg()["panelists"][1], 5,
                                           log=lambda s: None)
        self.assertEqual(best["model"], "qwen/qwen3-32b")
        self.assertEqual(best["provider"], "groq")
        self.assertNotIn("http://openai", fetched)   # paid: never probed blind
        self.assertIn("http://x", fetched)           # own provider still first

    def test_a_provider_without_a_key_is_skipped(self):
        m = self.m
        m.resolve_key = lambda p, c: None if p["api_key_env"] == "G" else "k"
        m._request = lambda url, *a, **k: {"data": [{"id": "qwen/qwen3-big"}]
                                           if "cerebras" in url else []}
        m.ask = lambda cfg, roles, creds, p, *a, **k: {
            "name": p["model"], "ok": True, "elapsed": 1.0}
        best, _ = m.find_replacement(self._multi_cfg(), {},
                                     self._cfg()["panelists"][1], 5, log=lambda s: None)
        self.assertEqual(best["provider"], "cerebras")

    def test_the_probe_goes_to_the_candidate_provider_without_extra_body(self):
        m = self.m
        seen = []
        m.resolve_key = lambda p, c: "k"
        m._request = lambda url, *a, **k: {"data": [{"id": "gemini-x-pro"}]
                                           if "groq" in url else []}
        def ask(cfg, roles, creds, p, *a, **k):
            seen.append(p)
            return {"name": p["model"], "ok": True, "elapsed": 1.0}
        m.ask = ask
        m.find_replacement(self._multi_cfg(), {}, self._cfg()["panelists"][1], 5,
                           log=lambda s: None)
        self.assertEqual(seen[0]["provider"], "groq")
        self.assertNotIn("extra_body", seen[0])

    def test_auto_replace_can_move_a_seat_to_another_provider(self):
        cfg = self._multi_cfg()
        self.m.save_json(self.m.CONFIG_PATH, cfg)
        self._fail("mistral", "HTTP 410: end of life")
        finder = lambda *a, **k: ({"model": "gemini-x-pro", "provider": "groq",
                                   "elapsed": 4.0, "ok": True}, [])
        self.m.auto_replace(cfg, {}, 5, log=lambda m: None, finder=finder)
        seat = next(p for p in cfg["panelists"] if p["model"] == "gemini-x-pro")
        self.assertEqual(seat["provider"], "groq")
        self.assertEqual(self.m.load_health()["replacements"][0]["new_provider"], "groq")

    def test_openrouter_paid_models_are_never_probed(self):
        m = self.m
        cfg = {"providers": {"openrouter": {"base_url": "http://or",
                                            "api_key_env": "R"}},
               "panelists": [{"name": "a", "provider": "openrouter",
                              "model": "x/old:free", "role": "r"}]}
        probed = []
        m.resolve_key = lambda p, c: "k"
        m._request = lambda *a, **k: {"data": [{"id": "x/paid-big"},
                                               {"id": "y/new:free"}]}
        m.ask = lambda cfg, roles, creds, p, *a, **k: probed.append(p["model"]) or {
            "name": p["model"], "ok": True, "elapsed": 1.0}
        m.find_replacement(cfg, {}, cfg["panelists"][0], 5, log=lambda s: None)
        self.assertEqual(probed, ["y/new:free"])

    def test_a_model_dead_on_one_gateway_is_still_probed_on_another(self):
        m = self.m
        dead = {"openai/gpt-oss-120b"}                 # recorded dead on NVIDIA
        cat = [{"id": "openai/gpt-oss-120b"}]
        self.assertEqual(m.candidate_models(cat, "nvidia", dead=dead, in_use=set()), [])
        self.assertEqual(m.candidate_models(cat, "groq", dead=dead, in_use=set()),
                         ["openai/gpt-oss-120b"])
        self.assertEqual(m.candidate_models(cat, "groq", in_use=set(),
                                            dead={"groq:openai/gpt-oss-120b"}), [])

    def test_lineage_is_inferred_for_ids_without_a_vendor_prefix(self):
        L = lambda model, provider: self.m.lineage_of({"model": model,
                                                       "provider": provider})
        self.assertEqual(L("llama-4-scout-17b", "cerebras"), "meta")
        self.assertEqual(L("meta-llama/llama-4-maverick", "groq"), "meta")
        self.assertEqual(L("meta/llama-3.3-70b", "nvidia"), "meta")
        self.assertEqual(L("gemini-3-pro", "google"), "google")
        self.assertEqual(L("mistral-large-latest", "mistral"), "mistral")
        self.assertEqual(L("mistralai/mistral-large-4", "nvidia"), "mistral")
        self.assertEqual(L("gpt-oss-120b", "cerebras"), "openai")
        self.assertEqual(L("openai/gpt-oss-120b", "groq"), "openai")
        self.assertEqual(L("qwen-3-235b", "cerebras"), "qwen")
        self.assertEqual(L("gpt-5.2", "openai"), "openai")
        self.assertEqual(L("something-new", "acme"), "acme")

    def test_gemini_catalog_ids_lose_their_models_prefix(self):
        cat = [{"id": "models/gemini-3-flash"}, {"id": "models/text-embedding-005"},
               {"id": "models/gemini-3-flash-tts"}, {"id": "models/veo-4"},
               {"id": "models/imagen-5"}]
        self.assertEqual(self.m.candidate_models(cat, "google", dead=set(),
                                                 in_use=set()), ["gemini-3-flash"])
        self.assertEqual(self.m.lineage_of({"model": "models/gemini-3-flash",
                                            "provider": "google"}), "google")

    def test_speech_and_agent_systems_are_not_chat_models(self):
        cat = [{"id": "whisper-large-v3"}, {"id": "groq/compound"},
               {"id": "mistral-moderation-latest"}, {"id": "voxtral-small"},
               {"id": "openai/gpt-oss-120b"}]
        self.assertEqual(self.m.candidate_models(cat, "groq", dead=set(),
                                                 in_use=set()), ["openai/gpt-oss-120b"])

    def test_direct_free_tiers_come_before_openrouter_and_openai_last(self):
        cfg = {"providers": {n: {} for n in
                             ("openai", "openrouter", "groq", "google", "nvidia")}}
        self.assertEqual(self.m.provider_order(cfg),
                         ["nvidia", "google", "groq", "openrouter", "openai"])

    def test_names_do_not_end_in_punctuation(self):
        self.assertEqual(self.m._short_name("poolside/laguna-xs-2.1", set()), "laguna-xs-2")
