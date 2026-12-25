# Revised PSI prototype

This folder contains a separate revision of the multi-party prototype. The original source files are retained so the revised executable can be compared with the earlier implementation.

## Changes mapped from the revised proposal

- Filtering positions use `m_F = ceil(-2 n_1 / ln(1 - sqrt(p)))`.
- After filtering, the server-side model computes `m_R = ceil(-2 |J_1| / ln(1 - sqrt(p)))` and uses it for refinement positions.
- The modeled server seed is used to derive per-slot masks. The protocol flow documents the seed as going to senders only.
- Leader slots are formed from the PaXoS-style equations. libOTe's malicious-secure SoftSpokenOT-4 extension transfers selected mask bits by default; `--ot-protocol iknp` retains the previous semi-honest backend for comparison.
- Candidate authentication continues to use the existing row-block Merkle commitment flow.
- `pf_mpsi_majorrevision` is added as a distinct CMake target. It accepts input file paths and optional `--max-elements N`, `--alpha A`, and `--false-positive P` arguments.
- The benchmark reports OT interaction wall-clock time from starting the OT roles until both finish. It also reports P1 and each Bob's encoding time and the synchronized Refine encoding critical path as `max(P1, slowest Bob)`. Bob encoding is run concurrently with P1's slot solving and OT.
- OTs are limited to refinement bins referenced by leader candidates in the default `active` mode and run over parallel channels (up to four). Set `PSI_OT_WORKERS=1`, `2`, `3`, or `4` to tune it for shared servers. For each 64-bit bin, only bit positions where the seed bit is 1 need OT; positions where it is 0 have identical sender messages and the common bit is sent directly. This avoids redundant OTs. `--ot-mode full` transfers the complete grid for comparison.
- `run_all_benchmarks.sh` defaults to the full five-size/eight-ratio grid, full pre-generated datasets, and SoftSpokenOT-4. It emits Filter, Refine, and Total in seconds plus per-party and OT diagnostic timings. Set `OT_BENCH_FRACTION=0.01` for a small ratio-preserving smoke run; use `BENCH_SIZES` and `BENCH_ALPHAS` to select a subset.

Example:

```text
pf_mpsi_majorrevision --max-elements 10000 --alpha 0.25 --ot-mode active party1.txt party2.txt party3.txt
```

If file paths are omitted, the previous prototype's `./EOOPSI_data/...` defaults are used. The `Data` folder in this source tree is empty, so provide your own input files or update the defaults.

## Prototype limits

This is still a single-process benchmark prototype, not a production distributed PSI implementation. OT uses libOTe SoftSpokenOT-4 (malicious-secure OT component) by default. The reported OT interaction time uses `std::chrono::steady_clock` and includes OT protocol work and waits within the local OT channels, while excluding surrounding encoding and result processing. Compact `active` mode exposes the set of used refinement-bin indices to the modeled sender, so use `--ot-mode full` when measuring the full-grid protocol privacy/communication cost. The code models the error-correcting code as the identity on 64-bit values, while VOPRF and commitments retain the existing simplified implementations; this OT substitution alone does not make the full PSI protocol malicious-secure.

The current codeword is 64 bits. For each refinement slot, the number of actual OTs is the Hamming weight of the seed (typically about 32), because equal-message positions do not require OT. SoftSpokenOT-4 and the base OT dependency are installed with `bash ./setup_libote.sh`.

The revised `m_F` and `m_R` formula can also allocate many refinement slots. Start with a small `--max-elements` value when checking the prototype's flow.
