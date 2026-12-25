#!/usr/bin/env bash
set -uo pipefail

# Run the paper-style parameter grid. For fractions below 1, create a fresh
# ratio-preserving sample instead of loading the full pre-generated set.
# Expected filenames: 2^N_0.xx_Alice.txt and 2^N_0.xx_Bob.txt

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DATA_DIR="${ROOT}/EOOPSI_data"
BUILD_DIR="${ROOT}/build"
BIN="${BUILD_DIR}/pf_mpsi_majorrevision"
RESULT_DIR="${ROOT}/benchmark_results"
THREADS="${OMP_NUM_THREADS:-$(nproc)}"
LIBOTE_PREFIX="${LIBOTE_PREFIX:-${ROOT}/third_party/libOTe-install}"
OT_BENCH_FRACTION="${OT_BENCH_FRACTION:-1}"
OT_MODE="${OT_MODE:-active}"
OT_PROTOCOL="${OT_PROTOCOL:-softspoken4}"
AVAILABLE_CPUS="$(nproc)"
if [[ -z "${PSI_OT_WORKERS:-}" ]]; then
    PSI_OT_WORKERS=$((AVAILABLE_CPUS > 1 ? AVAILABLE_CPUS - 1 : 1))
    (( PSI_OT_WORKERS > 4 )) && PSI_OT_WORKERS=4
fi
export PSI_OT_WORKERS

if ! awk -v f="${OT_BENCH_FRACTION}" 'BEGIN { exit !(f > 0 && f <= 1) }'; then
    echo "OT_BENCH_FRACTION must be in (0, 1]." >&2
    exit 1
fi
if [[ "${OT_MODE}" != "active" && "${OT_MODE}" != "full" ]]; then
    echo "OT_MODE must be active or full." >&2
    exit 1
fi
if [[ "${OT_PROTOCOL}" != "auto" && "${OT_PROTOCOL}" != "iknp" && "${OT_PROTOCOL}" != "softspoken4" ]]; then
    echo "OT_PROTOCOL must be auto, iknp, or softspoken4." >&2
    exit 1
fi

read -r -a SIZES <<< "${BENCH_SIZES:-1048576 4194304 16777216 67108864 268435456}"
read -r -a ALPHAS <<< "${BENCH_ALPHAS:-0.001 0.01 0.05 0.10 0.15 0.20 0.25 0.30}"
FALSE_POSITIVE="0.01"

mkdir -p "${BUILD_DIR}" "${RESULT_DIR}"

if ! cmake -S "${ROOT}" -B "${BUILD_DIR}" -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_PREFIX_PATH="${LIBOTE_PREFIX}"; then
    echo "CMake configuration failed. Run ./setup_libote.sh first and install the project dependencies." >&2
    exit 1
fi
if ! cmake --build "${BUILD_DIR}" --target pf_mpsi_majorrevision --parallel "${THREADS}"; then
    echo "pf_mpsi_majorrevision build failed." >&2
    exit 1
fi
if ! cmake --build "${BUILD_DIR}" --target generateRandomData --parallel "${THREADS}"; then
    echo "generateRandomData build failed." >&2
    exit 1
fi

STAMP="$(date +%Y%m%d_%H%M%S)"
CSV="${RESULT_DIR}/runtime_${STAMP}.csv"
printf 'N,N_label,loaded_N,sample_fraction,alpha,p_false,step1_setup_ms,step2_voprf_ms,step2_commit_ms,step3_prescreen_ms,step3_keygen_ms,step4_postprocess_ms,phase1_runtime_ms,p1_encode_ms,p2_encode_ms,extract_verify_ms,ot_interaction_ms,intersection_check,status\n' > "${CSV}"

export OMP_NUM_THREADS="${THREADS}"
echo "Threads: ${OMP_NUM_THREADS}; OT workers: ${PSI_OT_WORKERS}"
echo "OT mode: ${OT_MODE}; extension: ${OT_PROTOCOL}; input sample fraction: ${OT_BENCH_FRACTION}"
echo "Results: ${CSV}"

n_label_for() {
    local original="$1" n="$1" exp=0
    while (( n > 1 && n % 2 == 0 )); do
        n=$((n / 2))
        exp=$((exp + 1))
    done
    if (( n == 1 )); then echo "2^${exp}"; else echo "${original}"; fi
}

for N in "${SIZES[@]}"; do
    N_LABEL="$(n_label_for "${N}")"

    for ALPHA in "${ALPHAS[@]}"; do
        RUN_N="$(awk -v n="${N}" -v f="${OT_BENCH_FRACTION}" 'BEGIN { x=int(n*f); if (x < 1) x=1; if (x > n) x=n; print x }')"
        CASE="${N_LABEL}_alpha${ALPHA}"
        LOG="${RESULT_DIR}/${CASE}_${STAMP}.log"

        if (( RUN_N < N )); then
            SAMPLE_DATA_DIR="${RESULT_DIR}/samples_${STAMP}/${CASE}"
            mkdir -p "${SAMPLE_DATA_DIR}"
            if ! "${BUILD_DIR}/generateRandomData" "${RUN_N}" "${ALPHA}" 128 "${SAMPLE_DATA_DIR}" > "${LOG}.generator" 2>&1; then
                echo "[ERROR] sample data generation failed for ${CASE}; see ${LOG}.generator"
                continue
            fi
            ALICE="$(find "${SAMPLE_DATA_DIR}" -maxdepth 1 -type f -name '*_Alice.txt' -print -quit)"
            BOB="$(find "${SAMPLE_DATA_DIR}" -maxdepth 1 -type f -name '*_Bob.txt' -print -quit)"
        else
            ALICE=""
            BOB=""
            shopt -s nullglob
            for CANDIDATE_ALICE in "${DATA_DIR}/${N_LABEL}_"*_Alice.txt; do
                DATA_ALPHA="${CANDIDATE_ALICE#${DATA_DIR}/${N_LABEL}_}"
                DATA_ALPHA="${DATA_ALPHA%_Alice.txt}"
                if awk -v f="${DATA_ALPHA}" -v a="${ALPHA}" 'BEGIN { exit !((f + 0) == (a + 0)) }'; then
                    CANDIDATE_BOB="${DATA_DIR}/${N_LABEL}_${DATA_ALPHA}_Bob.txt"
                    if [[ -f "${CANDIDATE_BOB}" ]]; then
                        ALICE="${CANDIDATE_ALICE}"
                        BOB="${CANDIDATE_BOB}"
                        break
                    fi
                fi
            done
            shopt -u nullglob
        fi

        if [[ ! -f "${ALICE}" || ! -f "${BOB}" ]]; then
            echo "[MISSING] ${CASE}: expected both Alice and Bob files"
            printf '%s,%s,%s,%s,%s,%s,,,,,,,,,,,,,missing,missing\n' \
                "${N}" "${N_LABEL}" "${RUN_N}" "${OT_BENCH_FRACTION}" "${ALPHA}" "${FALSE_POSITIVE}" >> "${CSV}"
            continue
        fi

        echo "[RUN] ${CASE}, loaded_N=${RUN_N} (${OT_BENCH_FRACTION} of nominal N)"
        if "${BIN}" --max-elements "${RUN_N}" --alpha "${ALPHA}" \
            --false-positive "${FALSE_POSITIVE}" --ot-mode "${OT_MODE}" \
            --ot-protocol "${OT_PROTOCOL}" \
            "${ALICE}" "${BOB}" > "${LOG}" 2>&1; then
            STATUS="ok"
        else
            EXIT_CODE=$?
            STATUS="error_${EXIT_CODE}"
        fi
        STEP1_MS="$(awk -F': ' '/^Step1 Setup:/ {gsub(/ ms/, "", $2); print $2; exit}' "${LOG}")"
        STEP2_MS="$(awk -F': ' '/^Step2 Map\+Tuple-VOPRF:/ {gsub(/ ms/, "", $2); print $2; exit}' "${LOG}")"
        STEP2C_MS="$(awk -F': ' '/^Step2.*Row-block commitment:/ {gsub(/ ms/, "", $2); print $2; exit}' "${LOG}")"
        STEP3_MS="$(awk -F': ' '/^Step3 Pre-screen/ {gsub(/ ms/, "", $2); print $2; exit}' "${LOG}")"
        STEP3K_MS="$(awk -F': ' '/^Step3.*KeyGen/ {gsub(/ ms/, "", $2); print $2; exit}' "${LOG}")"
        STEP4_MS="$(awk -F': ' '/^Step4 Post-process:/ {gsub(/ ms/, "", $2); print $2; exit}' "${LOG}")"
        PHASE1_MS="$(awk -F': ' '/^Phase I runtime:/ {gsub(/ ms/, "", $2); print $2; exit}' "${LOG}")"
        P1_MS="$(awk -F': ' '/^P1 encode tokens T/ {gsub(/ ms/, "", $2); print $2; exit}' "${LOG}")"
        P2_MS="$(awk -F': ' '/^P2 encode tokens T/ {gsub(/ ms/, "", $2); print $2; exit}' "${LOG}")"
        EXTRACT_MS="$(awk -F': ' '/^P1 extract I \+ verify:/ {gsub(/ ms/, "", $2); print $2; exit}' "${LOG}")"
        OT_MS="$(awk -F': ' '/^OT interaction time:/ {gsub(/ ms/, "", $2); print $2; exit}' "${LOG}")"
        if grep -q '\[OK\] Result size matches exact intersection size' "${LOG}"; then
            CHECK="match"
        elif grep -q '\[WARN\] Result size differs from exact intersection size' "${LOG}"; then
            CHECK="mismatch"
        else
            CHECK="unknown"
        fi

        printf '%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s\n' "${N}" "${N_LABEL}" "${RUN_N}" "${OT_BENCH_FRACTION}" "${ALPHA}" "${FALSE_POSITIVE}" "${STEP1_MS}" "${STEP2_MS}" "${STEP2C_MS}" "${STEP3_MS}" "${STEP3K_MS}" "${STEP4_MS}" "${PHASE1_MS}" "${P1_MS}" "${P2_MS}" "${EXTRACT_MS}" "${OT_MS}" "${CHECK}" "${STATUS}" >> "${CSV}"
        echo "[DONE] ${CASE}: Phase I=${PHASE1_MS:-NA}ms P1=${P1_MS:-NA}ms P2=${P2_MS:-NA}ms Extract=${EXTRACT_MS:-NA}ms OT=${OT_MS:-NA}ms check=${CHECK} status=${STATUS}"
    done
done

echo "Finished. CSV: ${CSV}"
echo "Per-case logs: ${RESULT_DIR}/*.log"
