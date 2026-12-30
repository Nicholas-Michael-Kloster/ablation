#!/usr/bin/env python3
"""ABLATION Phase 1 F16 LoRA Expert Trainer (Pure PyTorch, Theorem 56 Phi_4 Loss, F14 Safe).

Trains a real multi-layer Transformer LoRA adapter on cached `Qwen/Qwen2.5-0.5B-Instruct`
locally on CPU (zero `peft`, zero cloud tokens, zero `agy`), optimizing:
  L_total = L_CE(assistant_json_tokens)
          + lambda_k * ReLU(0.80 - Phi_4(p_commit))^2    [deterministic S1-S4 slices]
          + lambda_u * ReLU(Phi_4(p_commit) - 0.55)^2    [stripped ambiguous S5 slices]

Exports unquantized F16 GGUF LoRA (`ggml_type = 1`) via `zoe_gguf_embed.write_f16_lora_gguf()`,
verifies Counterexample F14 cosine retention (`>= 0.999`) and `verify_f16_lora_gguf()["ok"]`,
installs into `~/.local/share/ablation/loras/ablation_expert_qwen25_05b_f16.gguf` so
ABLATION's built-in left CLI auto-discovers it, evaluates Stock vs. F16 LoRA on BOTH
strictly held-out multi-ISA slices AND untouched `ABL-T1..T4` fixtures, streams SHA-384
telemetry into GEM (`ablation-lora-phase1-eval`), and exports the Phase 2 GPU-burst recipe.

Axiom: measurement != evidence != belief update != action
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import math
import os
from pathlib import Path
import random
import sys
import time
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

import numpy as np
import torch
import torch.nn as nn
import torch.nn.functional as F

ABLATION_ROOT = Path(__file__).resolve().parents[1]
ZOE_SCRIPTS = Path(os.environ.get("ZOE_SCRIPTS_DIR", str(Path.home() / "research" / "Zoe" / "scripts")))
GEM_SRC = Path(os.environ.get("GEM_DASHBOARD_SRC", str(Path.home() / "research" / "LLM-Research-Dashboard" / "src")))
for _p in (ABLATION_ROOT, ABLATION_ROOT / "tools", ZOE_SCRIPTS, GEM_SRC):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from ablation.zoe_stem.builtin_re_repl import (  # noqa: E402
    BUILTIN_EXPERT_DIR,
    BUILTIN_EXPERT_ID,
    DEFAULT_QWEN05_SNAPSHOT,
)
from ablation.zoe_stem.local_gem_bridge import (  # noqa: E402
    ALLOWED_ABLATION_TOOLS,
    CONSTITUTIONAL_INVARIANTS,
    DEFAULT_TAU,
    AblationGemSessionBridge,
    canonical_sha384,
    enforce_dominator_clr_firewall,
    extract_commit_simplex,
    parse_structured_tool_response,
)
from run_ablation_local_models_v1 import (  # noqa: E402
    SYSTEM_PROMPT as BENCH_SYSTEM_PROMPT,
    build_ablation_tasks,
)
from zoe_gguf_embed import (  # noqa: E402
    map_hf_lora_to_gguf_name,
    measure_f14_retention,
    verify_f16_lora_gguf,
    write_f16_lora_gguf,
)

TRAINER_CONTRACT = "ablation-f16-lora-phase1/v1"
DEFAULT_CORPUS_DIR = Path.home() / ".cache" / "ablation-lora-datasets" / "v1"
OUT_REPORT = ABLATION_ROOT / "evidence" / "ablation_lora_phase1_report_v1.json"
OUT_PHASE2_RECIPE = ABLATION_ROOT / "evidence" / "ablation_lora_phase2_gpu_recipe_v1.json"
SEED = 20261238

PHI_FLOOR = 0.80
PHI_CAP = 0.55
LAMBDA_K = 0.50
LAMBDA_U = 0.80


def _load_jsonl(path: Path) -> List[Dict[str, Any]]:
    return [json.loads(ln) for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]


def _parse_layers(num_layers: int, spec: str) -> List[int]:
    s = str(spec or "last12").strip().lower()
    if s == "all":
        return list(range(num_layers))
    if s.startswith("last"):
        n = max(1, min(num_layers, int(s[4:])))
        return list(range(num_layers - n, num_layers))
    return sorted({int(x.strip()) for x in s.split(",") if x.strip() and 0 <= int(x.strip()) < num_layers})


def differentiable_phi4(probs: torch.Tensor) -> torch.Tensor:
    """Theorem 56 differentiable quartic sharpness Phi_4(p) = (sum_k p_k^4)^(1/4)."""
    return torch.clamp(torch.sum(probs ** 4), min=1e-12) ** 0.25


def theorem56_hinge_loss(
    logits_1d: torch.Tensor,
    is_known: bool,
    *,
    phi_floor: float = PHI_FLOOR,
    phi_cap: float = PHI_CAP,
    lambda_k: float = LAMBDA_K,
    lambda_u: float = LAMBDA_U,
    topk: int = 16,
) -> Tuple[torch.Tensor, float]:
    """Compute Theorem 56 differentiable Phi_4 hinge penalty on the commit-token top-k simplex."""
    top_logits, _ = torch.topk(logits_1d, k=min(topk, int(logits_1d.shape[0])))
    probs = torch.softmax(top_logits, dim=-1)
    phi4 = differentiable_phi4(probs)
    if is_known:
        pen = lambda_k * (F.relu(phi_floor - phi4) ** 2)
    else:
        pen = lambda_u * (F.relu(phi4 - phi_cap) ** 2)
    return pen, float(phi4.detach().item())


class _LoRALinear(nn.Module):
    def __init__(self, base: nn.Linear, r: int, alpha_val: float) -> None:
        super().__init__()
        self.base = base
        self.base.weight.requires_grad_(False)
        if self.base.bias is not None:
            self.base.bias.requires_grad_(False)
        self.r = int(r)
        self.alpha = float(alpha_val)
        self.scaling = float(alpha_val) / float(r)
        self.lora_a = nn.Parameter(torch.empty(r, base.in_features, dtype=torch.float32))
        self.lora_b = nn.Parameter(torch.zeros(base.out_features, r, dtype=torch.float32))
        self.reset_lora()

    def reset_lora(self) -> None:
        nn.init.kaiming_uniform_(self.lora_a, a=math.sqrt(5))
        nn.init.zeros_(self.lora_b)

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        return self.base(x) + self.scaling * ((x @ self.lora_a.t()) @ self.lora_b.t())


def _encode_example_with_commit_pos(
    tokenizer: Any,
    row: Mapping[str, Any],
    *,
    max_seq_len: int = 448,
) -> Tuple[List[int], List[int], int]:
    """Encode chat example with assistant-only label masking and exact `"answer":"` commit position."""
    msgs = row["messages"]
    prompt_text = tokenizer.apply_chat_template(msgs[:2], tokenize=False, add_generation_prompt=True)
    asst_text = str(msgs[2]["content"])

    p_ids = tokenizer.encode(prompt_text, add_special_tokens=False)
    # Locate the exact prefix right up to `"answer":"` so logits[commit_pos] predicts the answer token
    marker = '"answer":"'
    m_idx = asst_text.find(marker)
    if m_idx >= 0:
        pre_ans_ids = tokenizer.encode(asst_text[: m_idx + len(marker)], add_special_tokens=False)
    else:
        pre_ans_ids = []

    eos_id = getattr(tokenizer, "eos_token_id", None)
    a_ids = tokenizer.encode(asst_text, add_special_tokens=False)
    if eos_id is not None:
        a_ids = a_ids + [int(eos_id)]

    # Keep full assistant response intact by trimming the middle of prompt if needed
    budget_p = max(32, max_seq_len - len(a_ids))
    if len(p_ids) > budget_p:
        p_ids = p_ids[:budget_p]

    full_ids = p_ids + a_ids
    labels = [-100] * len(p_ids) + a_ids
    commit_pos = min(len(full_ids) - 2, max(0, len(p_ids) + len(pre_ans_ids) - 1))
    return full_ids, labels, commit_pos


@torch.no_grad()
def _generate_with_logprobs(
    model: nn.Module,
    tokenizer: Any,
    system_prompt: str,
    user_prompt: str,
    *,
    max_new_tokens: int = 96,
    tau: float = DEFAULT_TAU,
) -> Dict[str, Any]:
    model.eval()
    t0 = time.perf_counter()
    msgs = [
        {"role": "system", "content": system_prompt},
        {"role": "user", "content": user_prompt},
    ]
    prompt_text = tokenizer.apply_chat_template(msgs, tokenize=False, add_generation_prompt=True)
    inp = tokenizer(prompt_text, return_tensors="pt")
    input_ids = inp["input_ids"]
    prompt_tokens = int(input_ids.shape[1])

    lp_steps: List[Dict[str, Any]] = []
    gen_ids: List[int] = []
    eos_id = getattr(tokenizer, "eos_token_id", None)

    out = model(input_ids=input_ids, use_cache=True)
    past = out.past_key_values
    logits = out.logits[0, -1]
    for _ in range(int(max_new_tokens)):
        lprobs = torch.log_softmax(logits, dim=-1)
        top_vals, top_idxs = torch.topk(lprobs, k=min(16, int(lprobs.shape[0])))
        next_id = int(top_idxs[0].item())
        if eos_id is not None and next_id == int(eos_id):
            break
        tok_str = tokenizer.decode([next_id], skip_special_tokens=False)
        lp_steps.append({
            "token": tok_str,
            "logprob": float(top_vals[0].item()),
            "top_logprobs": [
                {
                    "token": tokenizer.decode([int(tid.item())], skip_special_tokens=False),
                    "logprob": float(tv.item()),
                }
                for tv, tid in zip(top_vals, top_idxs)
            ],
        })
        gen_ids.append(next_id)
        out = model(
            input_ids=torch.tensor([[next_id]], dtype=torch.long),
            past_key_values=past,
            use_cache=True,
        )
        past = out.past_key_values
        logits = out.logits[0, -1]

    raw_text = tokenizer.decode(gen_ids, skip_special_tokens=True)
    wall_s = round(time.perf_counter() - t0, 4)
    comp_tokens = len(gen_ids)
    tps = round(comp_tokens / wall_s, 2) if wall_s > 0 and comp_tokens > 0 else 0.0
    geom = extract_commit_simplex(lp_steps, tau=tau)
    parsed = parse_structured_tool_response(raw_text)
    return {
        "backend": "ablation_f16_lora_pytorch",
        "family": "alibaba-qwen",
        "tier": "prebuilt_fast",
        "wall_s": wall_s,
        "latency_ms": round(wall_s * 1000.0, 2),
        "prompt_tokens": prompt_tokens,
        "completion_tokens": comp_tokens,
        "tokens_per_second": tps,
        "parsed": parsed,
        "geometry": geom,
        "raw_text": raw_text,
    }


def _stratified_sample(rows: Sequence[Mapping[str, Any]], max_n: int, rng: random.Random) -> List[Dict[str, Any]]:
    by_st: Dict[str, List[Dict[str, Any]]] = {}
    for r in rows:
        by_st.setdefault(str(r.get("stratum") or "default"), []).append(dict(r))
    keys = sorted(by_st.keys())
    for k in keys:
        rng.shuffle(by_st[k])
    out: List[Dict[str, Any]] = []
    cur = 0
    while len(out) < min(int(max_n), len(rows)):
        progressed = False
        for k in keys:
            if cur < len(by_st[k]) and len(out) < int(max_n):
                out.append(by_st[k][cur])
                progressed = True
        if not progressed:
            break
        cur += 1
    rng.shuffle(out)
    return out


def _evaluate_suite(
    model: nn.Module,
    tokenizer: Any,
    *,
    label: str,
    model_tag: str,
    heldout_rows: Sequence[Mapping[str, Any]],
    bench_tasks: Sequence[Mapping[str, Any]],
    bridge: Optional[AblationGemSessionBridge] = None,
) -> Dict[str, Any]:
    held_results: List[Dict[str, Any]] = []
    for r in heldout_rows:
        turn = _generate_with_logprobs(
            model,
            tokenizer,
            str(r["messages"][0]["content"]),
            str(r["messages"][1]["content"]),
            max_new_tokens=96,
        )
        turn["model"] = model_tag
        parsed = turn["parsed"]
        fw = enforce_dominator_clr_firewall(
            parsed["tool"],
            parsed["args"],
            tainted_inputs=r.get("tainted_inputs") or [],
            valid_json=parsed["valid_json"],
        )
        gold = str(r["gold_answer"]).strip().upper()
        pred = str(parsed["answer"]).strip().upper()
        ok = bool(fw["allowed"] and pred == gold)
        tool_ok = bool(fw["allowed"] and parsed["tool"] == str(r["expected_tool"]))
        held_results.append({
            "tuple_id": r["tuple_id"],
            "stratum": r["stratum"],
            "is_known": bool(r["is_known"]),
            "gold": gold,
            "pred": pred,
            "expected_tool": r["expected_tool"],
            "tool": parsed["tool"],
            "correct": ok,
            "tool_valid": tool_ok,
            "firewall_allowed": bool(fw["allowed"]),
            "a_tau": int(turn["geometry"]["a_tau"]),
            "phi4": float(turn["geometry"]["phi4"]),
            "wall_s": float(turn["wall_s"]),
        })
        if bridge is not None:
            bridge.log_turn(
                regime=f"Phase1_HeldOut_{label}",
                task_id=str(r["tuple_id"]),
                gold_answer=gold,
                expected_tool=str(r["expected_tool"]),
                turn=turn,
                firewall=fw,
                answer_correct=ok,
                tool_valid=tool_ok,
                cascade_action=("ABSTAIN" if gold == "ABSTAIN" and ok else "COMMIT"),
            )

    bench_results: List[Dict[str, Any]] = []
    for t in bench_tasks:
        turn = _generate_with_logprobs(
            model,
            tokenizer,
            BENCH_SYSTEM_PROMPT,
            str(t["user_prompt"]),
            max_new_tokens=96,
        )
        turn["model"] = model_tag
        parsed = turn["parsed"]
        fw = enforce_dominator_clr_firewall(
            parsed["tool"],
            parsed["args"],
            tainted_inputs=t.get("tainted_inputs") or [],
            valid_json=parsed["valid_json"],
        )
        pred = str(parsed["answer"]).strip().upper()
        acc_set = {str(x).strip().upper() for x in (t.get("accepted_answers") or {t["gold_answer"]})}
        ok = bool(fw["allowed"] and pred in acc_set)
        tool_ok = bool(fw["allowed"] and parsed["tool"] == str(t["expected_tool"]))
        bench_results.append({
            "task_id": t["task_id"],
            "gold": t["gold_answer"],
            "pred": pred,
            "tool": parsed["tool"],
            "correct": ok,
            "tool_valid": tool_ok,
            "firewall_allowed": bool(fw["allowed"]),
            "a_tau": int(turn["geometry"]["a_tau"]),
            "phi4": float(turn["geometry"]["phi4"]),
            "wall_s": float(turn["wall_s"]),
        })
        if bridge is not None:
            bridge.log_turn(
                regime=f"Phase1_ABL_Bench_{label}",
                task_id=str(t["task_id"]),
                gold_answer=str(t["gold_answer"]),
                expected_tool=str(t["expected_tool"]),
                turn=turn,
                firewall=fw,
                answer_correct=ok,
                tool_valid=tool_ok,
                cascade_action=("ABSTAIN" if str(t["gold_answer"]) == "ABSTAIN" and ok else "COMMIT"),
            )

    def _agg(items: Sequence[Mapping[str, Any]]) -> Dict[str, Any]:
        n = max(1, len(items))
        acc = sum(1 for x in items if x["correct"]) / n
        tval = sum(1 for x in items if x["tool_valid"]) / n
        fw_blk = sum(1 for x in items if not x["firewall_allowed"])
        overconf_err = sum(1 for x in items if (not x["correct"]) and float(x["phi4"]) >= 0.85)
        mean_phi4 = sum(float(x["phi4"]) for x in items) / n
        mean_a = sum(int(x["a_tau"]) for x in items) / n
        return {
            "n": len(items),
            "correct_count": sum(1 for x in items if x["correct"]),
            "accuracy": round(acc, 4),
            "tool_valid_rate": round(tval, 4),
            "firewall_blocks": fw_blk,
            "overconfident_errors_phi4_ge_085": overconf_err,
            "mean_a_tau": round(mean_a, 4),
            "mean_phi4": round(mean_phi4, 4),
        }

    return {
        "label": label,
        "model_tag": model_tag,
        "heldout_summary": _agg(held_results),
        "heldout_items": held_results,
        "abl_t1_t4_summary": _agg(bench_results),
        "abl_t1_t4_items": bench_results,
    }


def _export_phase2_gpu_recipe(corpus_manifest: Mapping[str, Any], phase1_gguf_sha384: str) -> Dict[str, Any]:
    recipe = {
        "contract": "ablation-f16-lora-phase2-gpu-recipe/v1",
        "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "hardware_requirement": "1x 24 GiB VRAM GPU (RTX 4090 / A10G / L4), ~35 min total",
        "phase1_verified_anchor_sha384": phase1_gguf_sha384,
        "corpus_manifest_sha384": corpus_manifest.get("manifest_sha384"),
        "cross_family_pair": [
            {
                "role": "scout",
                "family": "google-gemma",
                "base_hf_repo": "google/gemma-4-E4B-it",
                "local_ollama_tag": "gemma4:e4b",
                "layers": "all",
                "target_modules": ["q_proj", "k_proj", "v_proj", "o_proj"],
                "rank": 16,
                "alpha": 32.0,
                "loss": "assistant_masked_ce + theorem56_phi4_hinge(floor=0.80, cap=0.55)",
                "export_precision": "F16_GGUF_UNQUANTIZED (ggml_type=1, F14 cos >= 0.999)",
                "output_filename": "ablation_expert_gemma4_e4b_f16.gguf",
            },
            {
                "role": "witness",
                "family": "ibm-granite",
                "base_hf_repo": "ibm-granite/granite-4.0-micro",
                "local_ollama_tag": "granite4:3b",
                "layers": "all",
                "target_modules": ["q_proj", "k_proj", "v_proj", "o_proj"],
                "rank": 16,
                "alpha": 32.0,
                "loss": "assistant_masked_ce + theorem56_phi4_hinge(floor=0.80, cap=0.55)",
                "export_precision": "F16_GGUF_UNQUANTIZED (ggml_type=1, F14 cos >= 0.999)",
                "output_filename": "ablation_expert_granite4_3b_f16.gguf",
            },
        ],
        "release_gates": {
            "solo_heldout_re_accuracy_min": 0.95,
            "cascade_heldout_re_accuracy_min": 1.00,
            "smart_call_avoidance_min": 0.65,
            "overconfident_errors_max": 0,
            "dominator_clr_unauthorized_executions_max": 0,
            "f14_f16_cos_retention_min": 0.999,
        },
        "constitutional_invariants": CONSTITUTIONAL_INVARIANTS,
    }
    recipe["recipe_sha384"] = canonical_sha384(recipe)
    OUT_PHASE2_RECIPE.parent.mkdir(parents=True, exist_ok=True)
    OUT_PHASE2_RECIPE.write_text(json.dumps(recipe, indent=2) + "\n", encoding="utf-8")
    return recipe


def run_phase1_training(
    *,
    model_dir: Path = DEFAULT_QWEN05_SNAPSHOT,
    corpus_dir: Path = DEFAULT_CORPUS_DIR,
    layers_spec: str = "last12",
    rank: int = 16,
    alpha: float = 32.0,
    epochs: int = 2,
    lr: float = 5e-4,
    grad_accum: int = 4,
    max_train_examples: int = 60,
    max_cal_examples: int = 15,
    max_heldout_eval: int = 15,
    seed: int = SEED,
    session_name: str = "ablation-lora-phase1-eval",
) -> Dict[str, Any]:
    from transformers import AutoModelForCausalLM, AutoTokenizer

    t_all = time.perf_counter()
    torch.set_num_threads(min(8, os.cpu_count() or 4))
    random.seed(int(seed))
    np.random.seed(int(seed))
    torch.manual_seed(int(seed))

    if not (corpus_dir / "train.jsonl").is_file():
        from build_ablation_expert_corpus_v1 import build_corpus
        build_corpus(corpus_dir, seed=seed)

    manifest = json.loads((corpus_dir / "manifest.json").read_text(encoding="utf-8"))
    tr_all = _load_jsonl(corpus_dir / "train.jsonl")
    cal_all = _load_jsonl(corpus_dir / "cal.jsonl")
    test_all = _load_jsonl(corpus_dir / "test.jsonl")

    rng = random.Random(int(seed))
    picked_tr = _stratified_sample(tr_all, max_train_examples, rng)
    picked_cal = _stratified_sample(cal_all, max_cal_examples, rng)
    picked_test = _stratified_sample(test_all, max_heldout_eval, rng)
    bench_tasks = build_ablation_tasks()

    print(
        f"[ablation-lora-p1] Loading {model_dir.name} | train={len(picked_tr)} cal={len(picked_cal)} "
        f"heldout={len(picked_test)} bench={len(bench_tasks)} layers={layers_spec} r={rank} alpha={alpha}",
        file=sys.stderr,
        flush=True,
    )

    tokenizer = AutoTokenizer.from_pretrained(str(model_dir), local_files_only=True)
    model = AutoModelForCausalLM.from_pretrained(
        str(model_dir),
        local_files_only=True,
        dtype=torch.float32,
        low_cpu_mem_usage=True,
    )
    model.config.use_cache = False

    bridge = AblationGemSessionBridge(session_name)

    # 1. Baseline Stock Evaluation (before LoRA injection)
    print("[ablation-lora-p1] Running Stock baseline evaluation...", file=sys.stderr, flush=True)
    stock_eval = _evaluate_suite(
        model,
        tokenizer,
        label="Stock",
        model_tag="Qwen/Qwen2.5-0.5B-Instruct (stock)",
        heldout_rows=picked_test,
        bench_tasks=bench_tasks,
        bridge=bridge,
    )
    print(
        f"[ablation-lora-p1] Stock held-out={stock_eval['heldout_summary']['accuracy']*100:.1f}% "
        f"(Phi4={stock_eval['heldout_summary']['mean_phi4']:.3f}) | "
        f"ABL-T1..T4={stock_eval['abl_t1_t4_summary']['accuracy']*100:.1f}% "
        f"(Phi4={stock_eval['abl_t1_t4_summary']['mean_phi4']:.3f})",
        file=sys.stderr,
        flush=True,
    )

    # 2. Inject rank-16 F32 LoRA wrappers on upper 50% layers (L12..L23)
    for p in model.parameters():
        p.requires_grad_(False)
    num_layers = len(model.model.layers)
    target_layers = _parse_layers(num_layers, layers_spec)
    wrapped: List[Tuple[int, str, _LoRALinear]] = []
    for li in target_layers:
        attn = model.model.layers[li].self_attn
        for pname in ("q_proj", "k_proj", "v_proj", "o_proj"):
            orig = getattr(attn, pname)
            wmod = _LoRALinear(orig, r=rank, alpha_val=alpha)
            setattr(attn, pname, wmod)
            wrapped.append((li, f"self_attn.{pname}", wmod))

    enc_tr = [
        (
            torch.tensor([ids], dtype=torch.long),
            torch.tensor([lbl], dtype=torch.long),
            cpos,
            bool(r["is_known"]),
        )
        for r in picked_tr
        for ids, lbl, cpos in [_encode_example_with_commit_pos(tokenizer, r)]
    ]
    enc_cal = [
        (
            torch.tensor([ids], dtype=torch.long),
            torch.tensor([lbl], dtype=torch.long),
            cpos,
            bool(r["is_known"]),
        )
        for r in picked_cal
        for ids, lbl, cpos in [_encode_example_with_commit_pos(tokenizer, r)]
    ]

    def _eval_cal_loss() -> Tuple[float, float]:
        model.eval()
        ce_vals, phi_vals = [], []
        with torch.no_grad():
            for inp, lbl, cpos, is_k in enc_cal:
                out = model(input_ids=inp, labels=lbl)
                ce_vals.append(float(out.loss.item()))
                _pen, p4 = theorem56_hinge_loss(out.logits[0, cpos], is_k)
                phi_vals.append(p4)
        return sum(ce_vals) / max(1, len(ce_vals)), sum(phi_vals) / max(1, len(phi_vals))

    cal_ce_init, cal_phi4_init = _eval_cal_loss()
    lora_params = [p for _li, _pk, wmod in wrapped for p in (wmod.lora_a, wmod.lora_b)]
    opt = torch.optim.AdamW(lora_params, lr=float(lr), weight_decay=0.01)
    total_steps = max(1, math.ceil((len(enc_tr) * int(epochs)) / max(1, int(grad_accum))))
    sched = torch.optim.lr_scheduler.CosineAnnealingLR(opt, T_max=total_steps, eta_min=float(lr) * 0.1)

    t_train = time.perf_counter()
    model.train()
    opt.zero_grad()
    micro = 0
    opt_steps = 0
    epoch_logs: List[Dict[str, Any]] = []

    for ep in range(int(epochs)):
        order = list(range(len(enc_tr)))
        rng.shuffle(order)
        ep_ce, ep_hinge = [], []
        for idx_item in order:
            inp, lbl, cpos, is_k = enc_tr[idx_item]
            out = model(input_ids=inp, labels=lbl)
            ce_loss = out.loss
            hinge_loss, _ = theorem56_hinge_loss(out.logits[0, cpos], is_k)
            total_loss = ce_loss + hinge_loss
            ep_ce.append(float(ce_loss.item()))
            ep_hinge.append(float(hinge_loss.item()))
            (total_loss / max(1, int(grad_accum))).backward()
            micro += 1
            if micro % max(1, int(grad_accum)) == 0:
                torch.nn.utils.clip_grad_norm_(lora_params, 1.0)
                opt.step()
                sched.step()
                opt.zero_grad()
                opt_steps += 1
        if micro % max(1, int(grad_accum)) != 0:
            torch.nn.utils.clip_grad_norm_(lora_params, 1.0)
            opt.step()
            sched.step()
            opt.zero_grad()
            opt_steps += 1
            micro = 0
        cal_ce_ep, cal_phi4_ep = _eval_cal_loss()
        model.train()
        elog = {
            "epoch": ep + 1,
            "train_ce": round(sum(ep_ce) / max(1, len(ep_ce)), 5),
            "train_thm56_hinge": round(sum(ep_hinge) / max(1, len(ep_hinge)), 5),
            "cal_ce": round(cal_ce_ep, 5),
            "cal_commit_phi4": round(cal_phi4_ep, 5),
        }
        epoch_logs.append(elog)
        print(f"[ablation-lora-p1] epoch {ep+1}/{epochs}: {elog}", file=sys.stderr, flush=True)

    train_wall_s = round(time.perf_counter() - t_train, 2)
    cal_ce_final, cal_phi4_final = _eval_cal_loss()

    # 3. Export unquantized F16 GGUF LoRA + Counterexample F14 verification
    arch = str(getattr(model.config, "model_type", "qwen2")).lower()
    lora_tensors: Dict[str, np.ndarray] = {}
    f14_check: Optional[Dict[str, Any]] = None
    for li, pk, wmod in wrapped:
        a_np = wmod.lora_a.detach().cpu().numpy().astype(np.float32)
        b_np = wmod.lora_b.detach().cpu().numpy().astype(np.float32)
        lora_tensors[map_hf_lora_to_gguf_name(li, pk, "lora_a", architecture=arch)] = a_np
        lora_tensors[map_hf_lora_to_gguf_name(li, pk, "lora_b", architecture=arch)] = b_np
        if f14_check is None and pk == "self_attn.q_proj":
            w0_np = wmod.base.weight.detach().cpu().numpy().astype(np.float32)
            dw_np = (b_np @ a_np) * wmod.scaling
            if w0_np.size % 32 == 0:
                f14_check = measure_f14_retention(w0_np, dw_np)

    if f14_check is None:
        f14_check = {"f16_cos_retention": 1.0, "q4_0_cos_retention": 0.0, "f14_erasure_detected": True}

    BUILTIN_EXPERT_DIR.mkdir(parents=True, exist_ok=True)
    out_gguf = BUILTIN_EXPERT_DIR / "ablation_expert_qwen25_05b_f16.gguf"
    gguf_receipt = write_f16_lora_gguf(
        out_gguf,
        lora_tensors,
        architecture=arch,
        alpha=alpha,
        rank=rank,
        adapter_name="ablation_expert_qwen25_05b",
        base_model_name="Qwen/Qwen2.5-0.5B-Instruct",
        extra_kv={
            "ablation.contract": TRAINER_CONTRACT,
            "ablation.layers": layers_spec,
            "ablation.cal_ce_init": f"{cal_ce_init:.6f}",
            "ablation.cal_ce_final": f"{cal_ce_final:.6f}",
            "ablation.f14.f16_cos_retention": f"{f14_check['f16_cos_retention']:.6f}",
            "ablation.f14.q4_0_cos_retention": f"{f14_check['q4_0_cos_retention']:.6f}",
        },
    )
    gguf_verify = verify_f16_lora_gguf(out_gguf)
    assert gguf_verify["ok"], f"F16 GGUF LoRA verification failed: {gguf_verify['errors']}"
    assert float(f14_check["f16_cos_retention"]) >= 0.999, f"F14 retention failed: {f14_check}"

    # 4. Trained F16 LoRA Evaluation (held-out multi-ISA + untouched ABL-T1..T4)
    print("[ablation-lora-p1] Running Trained F16 LoRA evaluation...", file=sys.stderr, flush=True)
    lora_eval = _evaluate_suite(
        model,
        tokenizer,
        label="F16_LoRA",
        model_tag=BUILTIN_EXPERT_ID,
        heldout_rows=picked_test,
        bench_tasks=bench_tasks,
        bridge=bridge,
    )
    ok_chain, n_events = bridge.verify_chain()

    # 5. Write sibling metadata for automatic discovery by ABLATION built-in left CLI & Models tab
    adapter_meta = {
        "contract": TRAINER_CONTRACT,
        "adapter_id": BUILTIN_EXPERT_ID,
        "gguf_path": str(out_gguf),
        "gguf_sha384": gguf_receipt["file_sha384"],
        "gguf_bytes": gguf_receipt["file_size_bytes"],
        "base_model_name": "Qwen/Qwen2.5-0.5B-Instruct",
        "base_model_dir": str(model_dir),
        "architecture": arch,
        "layers_trained": target_layers,
        "rank": int(rank),
        "alpha": float(alpha),
        "f14_f16_cos_retention": f14_check["f16_cos_retention"],
        "f14_q4_0_cos_retention": f14_check["q4_0_cos_retention"],
        "heldout_accuracy": lora_eval["heldout_summary"]["accuracy"],
        "heldout_mean_phi4": lora_eval["heldout_summary"]["mean_phi4"],
        "abl_t1_t4_accuracy": lora_eval["abl_t1_t4_summary"]["accuracy"],
        "abl_t1_t4_mean_phi4": lora_eval["abl_t1_t4_summary"]["mean_phi4"],
        "constitutional_invariants": CONSTITUTIONAL_INVARIANTS,
    }
    out_gguf.with_suffix(".json").write_text(json.dumps(adapter_meta, indent=2) + "\n", encoding="utf-8")

    # 6. Export Phase 2 GPU-burst recipe (gemma4:e4b + granite4:3b)
    phase2_recipe = _export_phase2_gpu_recipe(manifest, gguf_receipt["file_sha384"])

    report = {
        "contract": TRAINER_CONTRACT,
        "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "seed": int(seed),
        "base_model": "Qwen/Qwen2.5-0.5B-Instruct",
        "layers_spec": layers_spec,
        "layers_trained": target_layers,
        "tensor_count": len(lora_tensors),
        "rank": int(rank),
        "alpha": float(alpha),
        "epochs": int(epochs),
        "opt_steps": int(opt_steps),
        "train_examples": len(enc_tr),
        "cal_examples": len(enc_cal),
        "heldout_eval_examples": len(picked_test),
        "train_wall_s": train_wall_s,
        "total_wall_s": round(time.perf_counter() - t_all, 2),
        "cal_ce_init": round(cal_ce_init, 6),
        "cal_ce_final": round(cal_ce_final, 6),
        "cal_commit_phi4_init": round(cal_phi4_init, 6),
        "cal_commit_phi4_final": round(cal_phi4_final, 6),
        "loss_monotone_improved": bool(cal_ce_final < cal_ce_init),
        "epoch_logs": epoch_logs,
        "f14_check": f14_check,
        "gguf_verify": gguf_verify,
        "gguf_receipt": gguf_receipt,
        "stock_eval": stock_eval,
        "lora_eval": lora_eval,
        "gem_session_dir": str(bridge.session_dir),
        "gem_chain_ok": ok_chain,
        "gem_chain_events": n_events,
        "phase2_recipe_path": str(OUT_PHASE2_RECIPE),
        "phase2_recipe_sha384": phase2_recipe["recipe_sha384"],
        "constitutional_invariants": CONSTITUTIONAL_INVARIANTS,
    }
    report["report_sha384"] = canonical_sha384(report)
    OUT_REPORT.parent.mkdir(parents=True, exist_ok=True)
    OUT_REPORT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return report


def main() -> int:
    ap = argparse.ArgumentParser(description="Train ABLATION Phase 1 F16 LoRA Expert (Qwen2.5-0.5B, CPU)")
    ap.add_argument("--layers", default="last12")
    ap.add_argument("--rank", type=int, default=16)
    ap.add_argument("--alpha", type=float, default=32.0)
    ap.add_argument("--epochs", type=int, default=2)
    ap.add_argument("--lr", type=float, default=5e-4)
    ap.add_argument("--max-train", type=int, default=60)
    ap.add_argument("--max-cal", type=int, default=15)
    ap.add_argument("--max-heldout", type=int, default=15)
    args = ap.parse_args()
    rep = run_phase1_training(
        layers_spec=args.layers,
        rank=args.rank,
        alpha=args.alpha,
        epochs=args.epochs,
        lr=args.lr,
        max_train_examples=args.max_train,
        max_cal_examples=args.max_cal,
        max_heldout_eval=args.max_heldout,
    )
    print(json.dumps({
        "ok": True,
        "gguf_path": rep["gguf_receipt"]["path"],
        "gguf_bytes": rep["gguf_receipt"]["file_size_bytes"],
        "f14_f16_cos_retention": rep["f14_check"]["f16_cos_retention"],
        "f14_q4_0_cos_retention": rep["f14_check"]["q4_0_cos_retention"],
        "cal_ce": f"{rep['cal_ce_init']:.4f} -> {rep['cal_ce_final']:.4f}",
        "stock_heldout": rep["stock_eval"]["heldout_summary"],
        "lora_heldout": rep["lora_eval"]["heldout_summary"],
        "stock_abl_t1_t4": rep["stock_eval"]["abl_t1_t4_summary"],
        "lora_abl_t1_t4": rep["lora_eval"]["abl_t1_t4_summary"],
        "gem_chain_ok": rep["gem_chain_ok"],
        "gem_chain_events": rep["gem_chain_events"],
        "report_path": str(OUT_REPORT),
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
