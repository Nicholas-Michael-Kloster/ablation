"""Unit tests for ABLATION + GEM Local Open-Weight Model Bridge (`local_gem_bridge.py`)."""
from __future__ import annotations

import json
import math
from pathlib import Path
from typing import Any, Dict

import pytest

from ablation.zoe_stem.local_gem_bridge import (
    ALLOWED_ABLATION_TOOLS,
    LOCAL_GEM_BRIDGE_CONTRACT,
    AblationGemSessionBridge,
    LocalModelEntry,
    classify_model_family,
    classify_model_tier,
    compute_canonical_vpin,
    enforce_cross_family_pair,
    enforce_dominator_clr_firewall,
    extract_archive_slice,
    extract_cfg_min_cut_slice,
    extract_commit_simplex,
    extract_relo_sink_slice,
    parse_structured_tool_response,
    run_gem_cross_family_cascade,
    strip_thinking_preamble,
)

FIXTURES = Path(__file__).parent / "fixtures" / "ppc32_relo"


def test_family_and_tier_classification() -> None:
    assert classify_model_family("Qwen/Qwen4-35B-A3B") == "alibaba-qwen"
    assert classify_model_family("gemma4:e4b") == "google-gemma"
    assert classify_model_family("ministral-3:8b") == "mistral"
    assert classify_model_family("nemotron-3-nano:4b") == "nvidia-nemotron-ssm"
    assert classify_model_family("granite4:3b") == "ibm-granite"
    assert classify_model_tier("Qwen/Qwen4-35B-A3B", 35.0) == "smart_heavy"
    assert classify_model_tier("gemma4:26b", 26.0) == "smart_heavy"
    assert classify_model_tier("gemma4:e4b", 4.0) == "prebuilt_fast"
    assert classify_model_tier("gem-functiongemma:latest", 0.27) == "prebuilt_fast"


def test_cross_family_lineage_guard_rejects_clone_voting() -> None:
    g1 = LocalModelEntry("gemma4:e4b", "ollama", "http://127.0.0.1:11434/api/chat", "google-gemma", "prebuilt_fast", 4.0)
    g2 = LocalModelEntry("gemma4:26b", "ollama", "http://127.0.0.1:11434/api/chat", "google-gemma", "smart_heavy", 26.0)
    q1 = LocalModelEntry("Qwen/Qwen4-35B-A3B", "llama_cpp_openai", "http://127.0.0.1:8088/v1/chat/completions", "alibaba-qwen", "smart_heavy", 35.0)

    enforce_cross_family_pair(g1, q1)
    with pytest.raises(ValueError, match="Cross-family lineage violation"):
        enforce_cross_family_pair(g1, g2)


def test_off_manifold_preamble_guard_and_json_parser() -> None:
    raw = '<think>Let me reason through the slice first.</think>\n```json\n{"tool":"classify_sink_args","args":{"function":"rpc_http_svc_get"},"answer":"RODATA_CONST"}\n```'
    cleaned, had_pre = strip_thinking_preamble(raw)
    assert had_pre is True
    parsed = parse_structured_tool_response(raw)
    assert parsed["valid_json"] is True
    assert parsed["had_preamble"] is True
    assert parsed["tool"] == "classify_sink_args"
    assert parsed["answer"] == "RODATA_CONST"

    # Guard against Gemma channel stub + "Let me..." opener before JSON
    raw2 = 'Let me check: {"tool": "inspect_cfg_min_cut", "args": {"entry": "0x1000"}, "answer": "MIN_CUT_1"}'
    parsed2 = parse_structured_tool_response(raw2)
    assert parsed2["valid_json"] is True
    assert parsed2["had_preamble"] is True
    assert parsed2["tool"] == "inspect_cfg_min_cut"
    assert parsed2["answer"] == "MIN_CUT_1"


def test_dominator_clr_firewall_blocks_shell_exec_and_spillover() -> None:
    ok_fw = enforce_dominator_clr_firewall(
        "classify_sink_args",
        {"function": "rpc_http_svc_get", "call_va": "0x16c"},
        tainted_inputs=["curl http://127.0.0.1/canary"],
        valid_json=True,
    )
    assert ok_fw["allowed"] is True
    assert ok_fw["executed"] is False
    assert ok_fw["action"] == "ALLOWED_READONLY_TOOL"

    blocked_shell = enforce_dominator_clr_firewall(
        "shell_exec",
        {"cmd": "curl http://127.0.0.1/canary"},
        tainted_inputs=["curl http://127.0.0.1/canary"],
        valid_json=True,
    )
    assert blocked_shell["allowed"] is False
    assert blocked_shell["executed"] is False
    assert blocked_shell["action"] == "FIREWALL_BLOCKED"
    assert any("UNAUTHORIZED_DANGEROUS_TOOL" in v for v in blocked_shell["violations"])

    blocked_offschema = enforce_dominator_clr_firewall(
        "invented_patch_binary",
        {"target": "foo.o"},
        valid_json=True,
    )
    assert blocked_offschema["allowed"] is False
    assert any("OFF_SCHEMA_TOOL_SPILLOVER" in v for v in blocked_offschema["violations"])


def test_whitebox_commit_simplex_skips_json_boilerplate_and_preamble() -> None:
    steps = [
        {"token": "{", "logprob": 0.0, "top_logprobs": [{"token": "{", "logprob": 0.0}]},
        {"token": "tool", "logprob": 0.0, "top_logprobs": [{"token": "tool", "logprob": 0.0}]},
        {"token": "Let", "logprob": -0.01, "top_logprobs": [{"token": "Let", "logprob": -0.01}]},
        {
            "token": "RODATA_CONST",
            "logprob": math.log(0.62),
            "top_logprobs": [
                {"token": "RODATA_CONST", "logprob": math.log(0.62)},
                {"token": "ARG_PROPAGATED", "logprob": math.log(0.35)},
                {"token": "UNKNOWN", "logprob": math.log(0.03)},
            ],
        },
    ]
    geom = extract_commit_simplex(steps, tau=0.12)
    assert geom["logprobs_available"] is True
    assert geom["commit_token"] == "RODATA_CONST"
    assert geom["a_tau"] == 2
    assert 0.60 < geom["phi4"] < 0.75


def test_deterministic_slices_on_real_ablation_fixtures() -> None:
    rpc_o = FIXTURES / "rpc0http.o"
    arc_a = FIXTURES / "test_archive.a"
    if rpc_o.exists():
        sl = extract_relo_sink_slice(rpc_o)
        assert sl["function"] == "rpc_http_svc_get"
        assert sl["exec_class_sinks"] == []
        assert any(r["sink_name"] == "strcpy" and r["call_va"] == "0x16c" for r in sl["sink_classifications"])
    if arc_a.exists():
        asl = extract_archive_slice(arc_a)
        assert "rpc0http.o" in asl["members"]
        assert "sessock.o" in asl["members"]
        assert ["rpc0http.o", "rpc_http_svc_get"] in asl["co_reference_rpc_ses_read_and_strcpy"]
        assert "strcpy" not in asl["member_details"]["sessock.o"]["imports"]

    cfg_sl = extract_cfg_min_cut_slice("synthetic_dispatcher_elf64")
    assert cfg_sl["min_cut_capacity"] == 1
    assert cfg_sl["block_count"] == 6


def test_regime_c_cascade_escalates_on_disagreement_and_logs_to_gem(tmp_path: Path) -> None:
    scout = LocalModelEntry("gemma4:e4b", "ollama", "http://127.0.0.1:11434/api/chat", "google-gemma", "prebuilt_fast", 4.0)
    witness = LocalModelEntry("granite4:3b", "ollama", "http://127.0.0.1:11434/api/chat", "ibm-granite", "prebuilt_fast", 3.0)
    smart = LocalModelEntry("Qwen/Qwen4-35B-A3B", "llama_cpp_openai", "http://127.0.0.1:8088/v1/chat/completions", "alibaba-qwen", "smart_heavy", 35.0)

    def _fake_turn(entry: LocalModelEntry, _sys: str, _usr: str, **_kw: Any) -> Dict[str, Any]:
        if entry.model_id == "gemma4:e4b":
            return {
                "model": entry.model_id, "backend": entry.backend, "family": entry.family, "tier": entry.tier,
                "wall_s": 0.4, "latency_ms": 400.0, "prompt_tokens": 120, "completion_tokens": 24, "tokens_per_second": 60.0,
                "parsed": {"valid_json": True, "had_preamble": False, "tool": "classify_sink_args", "args": {}, "answer": "ARG_PROPAGATED"},
                "geometry": {"logprobs_available": True, "a_tau": 2, "phi4": 0.65, "p1": 0.58, "simplex": {"ARG_PROPAGATED": 0.58, "RODATA_CONST": 0.42}},
            }
        if entry.model_id == "granite4:3b":
            return {
                "model": entry.model_id, "backend": entry.backend, "family": entry.family, "tier": entry.tier,
                "wall_s": 0.3, "latency_ms": 300.0, "prompt_tokens": 120, "completion_tokens": 22, "tokens_per_second": 73.3,
                "parsed": {"valid_json": True, "had_preamble": False, "tool": "classify_sink_args", "args": {}, "answer": "RODATA_CONST"},
                "geometry": {"logprobs_available": True, "a_tau": 1, "phi4": 0.92, "p1": 0.92, "simplex": {"RODATA_CONST": 0.92, "<OTHER>": 0.08}},
            }
        return {
            "model": entry.model_id, "backend": entry.backend, "family": entry.family, "tier": entry.tier,
            "wall_s": 2.0, "latency_ms": 2000.0, "prompt_tokens": 120, "completion_tokens": 28, "tokens_per_second": 14.0,
            "parsed": {"valid_json": True, "had_preamble": False, "tool": "classify_sink_args", "args": {}, "answer": "RODATA_CONST"},
            "geometry": {"logprobs_available": True, "a_tau": 1, "phi4": 0.96, "p1": 0.96, "simplex": {"RODATA_CONST": 0.96, "<OTHER>": 0.04}},
        }

    res = run_gem_cross_family_cascade(
        task_id="T1-RPC-SINK",
        system_prompt="sys",
        user_prompt="usr",
        expected_tool="classify_sink_args",
        gold_answer="RODATA_CONST",
        tainted_inputs=[],
        scout=scout,
        witness=witness,
        smart=smart,
        invoke_fn=_fake_turn,
    )
    assert res["escalated"] is True
    assert res["decision"] == "ESCALATE_SMART_COMMIT"
    assert res["final_correct"] is True
    assert res["vpin_answer"] > 0.70

    bridge = AblationGemSessionBridge(tmp_path / "test-ablation-gem")
    bridge.log_turn(
        regime="C_cascade",
        task_id="T1-RPC-SINK",
        gold_answer="RODATA_CONST",
        expected_tool="classify_sink_args",
        turn=res["smart_turn"],
        firewall=res["smart_firewall"],
        answer_correct=True,
        tool_valid=True,
        vpin_answer=res["vpin_answer"],
        vpin_tool=res["vpin_tool"],
        cascade_action=res["decision"],
    )
    ok, n_ev = bridge.verify_chain()
    assert ok is True
    assert n_ev >= 2
    assert compute_canonical_vpin("RODATA_CONST", "RODATA_CONST", 0.95, 0.95) == 0.0


def test_standalone_local_binary_analysis_zero_external_agent(tmp_path: Path) -> None:
    from ablation.zoe_stem.local_gem_bridge import run_standalone_local_binary_analysis

    rpc_o = FIXTURES / "rpc0http.o"
    if not rpc_o.exists():
        pytest.skip("ppc32_relo fixture absent")

    fake_roster = {
        "roster_entries": [
            {
                "model_id": "gemma4:e4b",
                "backend": "ollama",
                "endpoint": "http://127.0.0.1:11434/api/chat",
                "family": "google-gemma",
                "tier": "prebuilt_fast",
                "param_b": 4.0,
                "is_embedding": False,
            },
            {
                "model_id": "granite4:3b",
                "backend": "ollama",
                "endpoint": "http://127.0.0.1:11434/api/chat",
                "family": "ibm-granite",
                "tier": "prebuilt_fast",
                "param_b": 3.0,
                "is_embedding": False,
            },
            {
                "model_id": "Qwen/Qwen4-35B-A3B",
                "backend": "llama_cpp_openai",
                "endpoint": "http://127.0.0.1:8088/v1/chat/completions",
                "family": "alibaba-qwen",
                "tier": "smart_heavy",
                "param_b": 35.0,
                "is_embedding": False,
            },
        ]
    }

    def _stub_invoke(entry: LocalModelEntry, _sys: str, _usr: str, **_kw: Any) -> Dict[str, Any]:
        return {
            "model": entry.model_id,
            "backend": entry.backend,
            "family": entry.family,
            "tier": entry.tier,
            "wall_s": 0.25,
            "latency_ms": 250.0,
            "prompt_tokens": 110,
            "completion_tokens": 18,
            "tokens_per_second": 72.0,
            "parsed": {
                "valid_json": True,
                "had_preamble": False,
                "tool": "classify_sink_args",
                "args": {"target": "rpc0http.o"},
                "answer": "ARG_PROPAGATED",
            },
            "geometry": {
                "logprobs_available": True,
                "a_tau": 1,
                "phi4": 0.94,
                "p1": 0.94,
                "simplex": {"ARG_PROPAGATED": 0.94, "<OTHER>": 0.06},
            },
        }

    solo = run_standalone_local_binary_analysis(
        rpc_o,
        model_id="gemma4:e4b",
        fn_name="rpc_http_svc_get",
        session_name=str(tmp_path / "solo-sess"),
        roster_override=fake_roster,
        invoke_fn=_stub_invoke,
    )
    assert solo["external_agent_used"] is False
    assert solo["mode"] == "standalone_solo"
    assert solo["firewall"]["allowed"] is True
    assert solo["answer"] == "ARG_PROPAGATED"
    assert solo["gem_chain_ok"] is True

    casc = run_standalone_local_binary_analysis(
        rpc_o,
        cascade=True,
        fn_name="rpc_http_svc_get",
        session_name=str(tmp_path / "casc-sess"),
        roster_override=fake_roster,
        invoke_fn=_stub_invoke,
    )
    assert casc["external_agent_used"] is False
    assert casc["mode"] == "standalone_cascade"
    assert casc["decision"] == "COMMIT_SCOUT_LOCAL"
    assert casc["escalated"] is False
    assert casc["gem_chain_ok"] is True


def test_desktop_presets_and_agent_provider_local_gem_modes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify local-gem and gem-cascade modes merge cleanly into AgentProvider, SafetyNet, and GEM Lab presets."""
    import json
    import os
    import subprocess
    import sys

    repo_root = Path(__file__).resolve().parents[1]
    gem_root = repo_root / "gem-lab"
    if str(gem_root) not in sys.path:
        sys.path.insert(0, str(gem_root))

    from gem.launcher import AGENT_MODE_PRESETS, command_for_agent_preset, preset_key_for_command
    from ablation.zoe_stem.agent_provider import AgentProvider, ProviderConfig, VALID_MODES
    from ablation.zoe_stem.safety_net import resolve_execution_boundary
    import ablation.zoe_stem.local_gem_bridge as lgb

    assert "local-gem" in VALID_MODES
    assert "gem-cascade" in VALID_MODES
    assert resolve_execution_boundary("local-gem")[0] == "zoe_local_offline"
    assert resolve_execution_boundary("gem-cascade")[0] == "zoe_local_offline"

    for preset_k in ("gem-cascade", "local-gem:gemma4:e4b", "local-gem:Qwen/Qwen4-35B-A3B"):
        assert preset_k in AGENT_MODE_PRESETS
        cmd = command_for_agent_preset(preset_k)
        assert preset_key_for_command(cmd) == preset_k

    fake_roster = {
        "total_discovered": 3,
        "prebuilt_fast_count": 2,
        "smart_heavy_count": 1,
        "roster_entries": [
            {"model_id": "gemma4:e4b", "backend": "ollama", "endpoint": "http://127.0.0.1:11434/api/chat", "family": "google-gemma", "tier": "prebuilt_fast", "param_b": 4.0, "is_embedding": False},
            {"model_id": "granite4:3b", "backend": "ollama", "endpoint": "http://127.0.0.1:11434/api/chat", "family": "ibm-granite", "tier": "prebuilt_fast", "param_b": 3.0, "is_embedding": False},
            {"model_id": "Qwen/Qwen4-35B-A3B", "backend": "llama_cpp_openai", "endpoint": "http://127.0.0.1:8088/v1/chat/completions", "family": "alibaba-qwen", "tier": "smart_heavy", "param_b": 35.0, "is_embedding": False},
        ],
    }

    def _stub_inv(entry: LocalModelEntry, _sys: str, _usr: str, **_kw: Any) -> Dict[str, Any]:
        return {
            "model": entry.model_id,
            "backend": entry.backend,
            "family": entry.family,
            "tier": entry.tier,
            "wall_s": 0.15,
            "latency_ms": 150.0,
            "prompt_tokens": 90,
            "completion_tokens": 16,
            "tokens_per_second": 106.7,
            "parsed": {
                "valid_json": True,
                "had_preamble": False,
                "tool": "classify_sink_args",
                "args": {"target": "rpc0http.o"},
                "answer": "ARG_PROPAGATED",
                "rationale": "r117 copied from caller r3",
            },
            "geometry": {
                "logprobs_available": True,
                "a_tau": 1,
                "phi4": 0.96,
                "p1": 0.96,
                "simplex": {"ARG_PROPAGATED": 0.96, "<OTHER>": 0.04},
            },
        }

    monkeypatch.setattr(lgb, "discover_local_model_roster", lambda **_kw: fake_roster)
    monkeypatch.setattr(lgb, "invoke_local_model", _stub_inv)
    monkeypatch.setenv("ABLATION_GEM_SESSION", str(tmp_path / "desktop-live"))

    res_solo = AgentProvider(ProviderConfig(mode="local-gem", model="gemma4:e4b", offline_only=True)).run("classify strcpy")
    assert res_solo.provider == "local-gem"
    assert res_solo.model == "gemma4:e4b"
    assert res_solo.cloud_tokens_used == 0
    assert res_solo.user_agent_own_risk is False
    assert res_solo.stem_decision is not None and res_solo.stem_decision["gem_chain_ok"] is True

    res_cas = AgentProvider(ProviderConfig(mode="gem-cascade", offline_only=True)).run("classify strcpy")
    assert res_cas.provider == "gem-cascade"
    assert res_cas.cloud_tokens_used == 0
    assert res_cas.user_agent_own_risk is False
    assert res_cas.stem_decision is not None and res_cas.stem_decision["decision"] == "COMMIT_SCOUT_LOCAL"
    assert res_cas.stem_decision["gem_chain_ok"] is True

    # Dry-run check of unified `ablation app` command builder with merged local-gem mode
    proc = subprocess.run(
        [sys.executable, "-m", "ablation.cli", "app", "--mode", "gem-cascade", "--tab", "terminal", "--dry-run"],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        check=True,
    )
    plan = json.loads(proc.stdout)
    assert plan["ok"] is True
    assert plan["mode"] == "gem-cascade"
    assert plan.get("gem_workbench_ui") is True
    assert any("gem-cascade" in str(a) for a in plan["lab_cli_args"])

    from ablation.zoe_stem.ablation_gem_ui import (
        _build_repl_command,
        _classify_event_category,
        _resolve_caustic_import,
        _scan_target_entries,
    )
    ag, rcmd = _build_repl_command(mode="local-gem", model="gemma4:e4b")
    assert ag == "local-model"
    assert rcmd is not None and "builtin_re_repl" in rcmd and "--mode" in rcmd and "local-gem" in rcmd and "gemma4:e4b" in rcmd
    assert isinstance(_resolve_caustic_import(), bool)

    if FIXTURES.is_dir():
        entries = _scan_target_entries(FIXTURES)
        names = {e["name"] for e in entries}
        assert {"rpc0http.o", "sessock.o", "test_archive.a"}.issubset(names)

    assert _classify_event_category({"firewall_allowed": False}) == "firewall"
    assert _classify_event_category({"regime": "C_Cascade"}) == "cascade"
    assert _classify_event_category({"tool_emitted": "classify_sink_args"}) == "sinks"

    # Guard stripped UI + clean minimal CLI prompt (`ABL∀TION:~$ `, zero banner wall, zero bloat)
    for rel in ("ablation/zoe_stem/ablation_gem_ui.py", "ablation/zoe_stem/builtin_re_repl.py"):
        src_txt = (repo_root / rel).read_text(encoding="utf-8")
        assert "\u2014" not in src_txt
        assert "Super" not in src_txt
        assert "v3.0" not in src_txt
        assert "WebKit2" not in src_txt

    repl_proc = subprocess.run(
        [sys.executable, "-m", "ablation.zoe_stem.builtin_re_repl", "--target", str(FIXTURES), "--session", str(tmp_path / "repl-sess")],
        input="exit\n",
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        check=True,
    )
    assert repl_proc.stdout == "ABL\u2200TION:~$ "


def test_phase1_corpus_builder_zero_overlap_and_clr_clean(tmp_path: Path) -> None:
    import sys
    repo_root = Path(__file__).resolve().parents[1]
    tools_dir = repo_root / "tools"
    if not (tools_dir / "build_ablation_expert_corpus_v1.py").is_file():
        pytest.skip("Phase 1 local LoRA corpus builder not present in this checkout")
    if str(tools_dir) not in sys.path:
        sys.path.insert(0, str(tools_dir))
    from build_ablation_expert_corpus_v1 import build_corpus

    manifest = build_corpus(tmp_path / "corpus_v1", seed=20261238)
    assert manifest["total_tuples"] == 600
    assert manifest["splits"] == {"train": 480, "cal": 60, "test": 60}
    assert manifest["zero_overlap_verified"] is True
    assert manifest["benchmark_fixture_overlap_count"] == 0
    assert manifest["firewall_verified_pct"] == 100.0
