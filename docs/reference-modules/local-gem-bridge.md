# ABLATION + GEM Standalone Local-Model Bridge

`ablation local-gem` attaches downloaded open-weight models directly to ABLATION's deterministic reverse-engineering analyzers and streams white-box logprob geometry (`A_tau`, `Phi_4`) and Cross-Family `VPIN` into GEM (`LLM-Research-Dashboard`) with zero external agent (`agy`) or cloud requirement.

## Architecture

```text
[Binary / .o / .a]
       |
       v
[ABLATION Deterministic Slice]  (ReloSinkArgClassifier / ArchiveContext / CFGMinCut)
       |
       v
+-------------------------------------------------------------------+
| Local Model Engine (:11434 Ollama | :8088 llama.cpp | :8080 PyT)  |
|   - Off-manifold preamble stripper (<think>, channel stubs, "Let")|
|   - Cross-family lineage guard (rejects same-family clone voting) |
+-------------------------------------------------------------------+
       |
       v
[Dominator CLR Tool Firewall] -> blocks shell_exec / off-schema / taint (executed=False)
       |
       v
[GEM CausticSession SHA-384 WAL] -> gem-dashboard evaluate --session <name>
```

## Standalone CLI Commands (Additive; Zero BYOA Changes)

```bash
# 1. Auto-discover local servers (:11434, :8088, :8080) and downloaded models
ablation local-gem --discover

# 2. Analyze a local binary standalone with one local model (zero external agent)
ablation local-gem --binary tests/fixtures/ppc32_relo/rpc0http.o --model gemma4:e4b --json

# 3. Run standalone GEM cross-family cascade (Scout + Witness -> Smart / NO_TRADE)
ablation local-gem --binary tests/fixtures/ppc32_relo/test_archive.a --cascade --json

# 4. Run the self-contained 3-regime empirical experiment runner
ablation local-gem --run-benchmark --session ablation-local-models-v1

# 5. Launch the unified ABLATION Desktop Workbench with local models merged in
ablation app --mode local-gem --model gemma4:e4b --tab terminal
ablation app --mode gem-cascade --tab terminal

# Inside the ABLATION REPL (embedded in `ablation app` / `ablation gui` or `ablation zoe --repl`):
#   /models                  -> list all discovered local models across :11434, :8088, :8080
#   /model <tag|cascade|auto> -> hot-switch the active local model in-session ($0.00)
#   /cascade <bin|question>  -> run GEM Cross-Family Cascade with SHA-384 receipt
#   /local-gem <bin> [model] -> analyze a binary standalone with one local model
```

## Safety & Constitutional Invariants

- **Read-Only Tool Allowlist:** Only read-only ABLATION analysis tools (`classify_sink_args`, `archive_co_reference_scan`, `inspect_cfg_min_cut`, `summarize_dominators`, `inspect_section_hardening`, `abstain_no_trade`) pass the Dominator `CLR` firewall. Unauthorized `shell_exec` or off-schema spillover is intercepted and logged before execution (`executed=False`).
- **Constitutional Separation:** `measurement != evidence != belief update != action`, `advisory_only=True`, `clinical_action_authorized=False`, `cure_claim=False`, `wet_lab_validation_required=True`, `sentience_claimed=False`, `zoe_clone_claimed=False`, `l5_agi_qualified=False`.

## Offline Verification

```bash
pytest tests/test_local_gem_bridge.py -q
```
