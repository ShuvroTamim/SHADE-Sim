#!/usr/bin/env bash
# ---------------------------------------------------------------------------
# SHADE-Sim -- full reproduction from a clean checkout.
#
#   bash scripts/reproduce.sh smoke   ~35 min   proves the pipeline runs
#   bash scripts/reproduce.sh full    ~14 h     the real thing
#
# Every artifact this produces carries provenance: run manifests record the
# configuration, the dataset carries a sha256, results.json records the dataset
# hash it was computed from, and the paper's numbers are macros generated from
# results.json. Nothing is transcribed by hand at any point.
# ---------------------------------------------------------------------------
set -uo pipefail
MODE="${1:-smoke}"
STAMP=$(date +%Y%m%d-%H%M)
LOG="repro-$STAMP.log"

if [ "$MODE" = "smoke" ]; then
  N_ENDPOINTS=8;  MINS=6;   EVMINS=4;  TRIALS=300; INTENSITY=12
else
  N_ENDPOINTS=16; MINS=240; EVMINS=25; TRIALS=2000; INTENSITY=1
fi

say () { echo "" | tee -a "$LOG"; echo "### $*" | tee -a "$LOG"; }
die () { echo "FATAL: $*" | tee -a "$LOG"; exit 1; }

exec > >(tee -a "$LOG") 2>&1
echo "SHADE-Sim reproduction | mode=$MODE | started $(date -u)"
echo "endpoints=$N_ENDPOINTS runtime=${MINS}min evasion=${EVMINS}min trials=$TRIALS"

say "0. environment"
docker --version || die "docker not installed"
docker compose version || die "docker compose v2 required"
python3 --version
python3 -c "import sklearn,pandas,matplotlib,yaml" \
  || die "pip install scikit-learn pandas matplotlib pyyaml scipy"
git rev-parse --short HEAD 2>/dev/null || echo "(not a git repo)"

say "1. static self-test"
python3 tests/selftest.py || die "self-test failed -- do not proceed"

say "2. build and start"
python3 scripts/gen_endpoints.py --n "$N_ENDPOINTS" --write
make up || die "stack did not start"
bash scripts/verify.sh || die "D1-D2 gate not cleared"

say "3. calibration"
if [ ! -f calibrate/profiles/default.json ]; then
  if command -v ollama >/dev/null 2>&1; then
    (cd calibrate && python3 collect_ollama.py --model qwen2.5:0.5b \
       --sessions $([ "$MODE" = smoke ] && echo 10 || echo 40))
    (cd calibrate && python3 fit_profile.py raw/*.jsonl --name default)
  else
    die "no calibration profile and ollama not installed.
       The mock servers refuse to start uncalibrated -- that is deliberate.
       Install ollama, or copy a published profile into calibrate/profiles/."
  fi
fi
make reset-config
make validate N=$([ "$MODE" = smoke ] && echo 6 || echo 20) \
  || echo "WARNING: KS validation did not pass -- record this in the paper"

say "4. baseline collection (E0)"
for r in r001 r002 r003; do
  [ "$MODE" = smoke ] && [ "$r" != r001 ] && continue
  INTENSITY=$INTENSITY EVASION=E0 bash scripts/run_collection.sh "$r" "$MINS" \
    || die "collection $r failed"
  python3 scripts/join_labels.py --run "$r" || die "join gate failed for $r"
done

say "5. evasion sweep"
docker compose build >/dev/null
docker compose --profile evasion up -d svc-proxy svc-tunnel
sleep 5
INTENSITY=$INTENSITY bash scripts/run_evasion_sweep.sh "$EVMINS" \
  || echo "WARNING: part of the evasion sweep failed; check manifests"

say "6. feature extraction"
mkdir -p data/features
for p in data/pcap/*.pcap; do
  [ -f "$p" ] || continue
  R=$(basename "$p" .pcap)
  C=$(python3 -c "
import json,sys
try: print(json.load(open('data/labels/manifest_$R.json')).get('evasion_condition','E0'))
except Exception: print('E0')")
  python3 features/extract_features.py --pcap "$p" --labels data/labels \
    --run "$R" --condition "$C" --out "data/features/$R.csv" || true
done

say "7. latency prefixes"
for N in 10 20 40 80 160; do
  python3 features/extract_features.py --pcap data/pcap/r001.pcap \
    --labels data/labels --run r001 --prefix-packets $N \
    --out "data/dataset/prefix_$N.csv" 2>/dev/null || true
done

say "8. dataset freeze"
python3 features/build_dataset.py --features data/features \
  --out data/dataset --test-endpoints $([ "$MODE" = smoke ] && echo 2 || echo 4) \
  --val-endpoints $([ "$MODE" = smoke ] && echo 1 || echo 2) --seed 42 \
  || die "dataset integrity checks failed"
sha256sum data/dataset/shade-bench-v1.csv | tee data/dataset/CHECKSUM

say "9. evaluation"
python3 models/evaluate.py --dataset data/dataset/shade-bench-v1.csv \
  --dataset-dir data/dataset --out results/ \
  --experiments rq1,rq2,rq3,latency,overhead || die "evaluation failed"

say "10. governance model"
python3 governance/exposure_model.py --results results/results.json \
  --out results/exposure.json --trials "$TRIALS" || die "exposure model failed"

say "11. figures and paper values"
python3 models/figures.py --results results/results.json --out figs/
python3 paper/make_architecture.py --out figs/fig_architecture.pdf
python3 paper/make_values.py --results results/results.json \
  --exposure results/exposure.json \
  --card data/dataset/shade-bench-v1.card.json \
  --calibration calibrate/profiles/default.json \
  --out paper/generated_values.tex

say "12. provenance audit"
python3 paper/audit.py --tex paper/shade-bench.tex || true

say "done"
cat <<MSG

Reproduction complete ($MODE). Artifacts:

  data/dataset/shade-bench-v1.csv        the dataset
  data/dataset/shade-bench-v1.card.json  composition, splits, sha256
  data/dataset/CHECKSUM                  record this in the paper
  results/results.json                   every detection number
  results/exposure.json                  governance model output
  figs/                                  all figures + tables.tex
  paper/generated_values.tex             LaTeX macros
  $LOG                                   full transcript

Smoke mode proves the pipeline runs end to end. Its NUMBERS ARE NOT RESULTS --
the runs are far too short. Only 'full' mode output belongs in the paper.
MSG
