.PHONY: up down build verify logs clean probe shell-gw shell-zeek calibrate validate sweep reset-config

build:
	docker compose build

up: build
	mkdir -p data/zeek data/labels data/pcap
	docker compose up -d
	@echo "waiting 20s for services to settle..."
	@sleep 20
	docker compose ps

verify:
	@bash scripts/verify.sh

probe:
	@for i in 01 02 03 04 05 06 07 08; do docker compose exec -T emp-$$i probe & done; wait

logs:
	docker compose logs --tail=40 gw zeek dns

zeeklogs:
	@ls -la data/zeek/current/ 2>/dev/null || echo "no zeek logs yet"

shell-gw:
	docker compose exec gw sh

shell-zeek:
	docker compose exec zeek bash

down:
	docker compose down

clean:
	docker compose down -v
	rm -rf data/zeek/* data/labels/* data/pcap/*

# ---- D3-D4 calibration -------------------------------------------------
collect:
	cd calibrate && python3 collect_ollama.py --model $(MODEL) --sessions $(or $(N),40)

fit:
	cd calibrate && python3 fit_profile.py raw/*.jsonl --name default

calibrate: fit
	docker compose up -d --force-recreate svc-openai svc-anthropic svc-hf svc-web svc-saas svc-copilot
	@sleep 5
	@docker compose logs --tail=2 svc-openai

validate:
	docker compose exec -T emp-05 python3 /calibrate/validate_emulation.py \
	  --url https://api.openai.mock/v1/chat/completions \
	  --profile /profiles/$(or $(PROFILE_NAME),default).json \
	  --sessions $(or $(N),20) --tokens 120 \
	  --json-out /labels/validation_openai.json

sweep:
	@for r in 0.5 1.0 2.0 4.0; do \
	  echo "== RATE_SCALE=$$r"; \
	  RATE_SCALE=$$r docker compose up -d --force-recreate svc-openai >/dev/null 2>&1; \
	  sleep 5; \
	  docker compose exec -T emp-05 python3 /calibrate/validate_emulation.py \
	    --url https://api.openai.mock/v1/chat/completions \
	    --profile /profiles/$(or $(PROFILE_NAME),default).json \
	    --sessions 10 --json-out /labels/sweep_rate_$$r.json || true; \
	done
	@$(MAKE) reset-config

# Always run this before collecting a baseline dataset.
reset-config:
	RATE_SCALE=1.0 STREAM_MODE=sse PAD_TO=0 docker compose up -d --force-recreate \
	  svc-openai svc-anthropic svc-hf svc-web svc-saas svc-copilot
	@echo "services reset to baseline: rate=1.0 stream=sse pad=0"

# ---- D5-D6 collection --------------------------------------------------
RUN ?= r001
MINS ?= 20

collect-run:
	bash scripts/run_collection.sh $(RUN) $(MINS)

join:
	python3 scripts/join_labels.py --run $(RUN)

smoke:
	INTENSITY=$(or $(INTENSITY),20) bash scripts/run_collection.sh smoke$(shell date +%H%M%S) 3
	@echo "now: make join RUN=smoke..."

scale16:
	python3 scripts/gen_endpoints.py --n 16 --write
	docker compose up -d
	@sleep 15
	docker compose ps | grep -c emp- || true

agents-stop:
	@for e in $$(docker compose ps --services | grep '^emp-'); do \
	  docker compose exec -T $$e pkill -f agent.py >/dev/null 2>&1 || true; \
	done; echo "agents stopped"

# ---- D7 + week 2 -------------------------------------------------------
soak:
	bash scripts/soak_test.sh $(or $(N),16) $(or $(MINS),30)

capture-start:
	docker compose exec -T gw capture start $(RUN)

capture-stop:
	docker compose exec -T gw capture stop

features:
	python3 features/extract_features.py --pcap data/pcap/$(RUN).pcap \
	  --labels data/labels --run $(RUN) --out data/features/$(RUN).csv

evasion-up:
	docker compose --profile evasion up -d svc-proxy svc-tunnel
	@sleep 4 && docker compose ps | grep svc-

sweep-evasion:
	bash scripts/run_evasion_sweep.sh $(or $(MINS),25)

dataset:
	python3 features/build_dataset.py --features data/features \
	  --out data/dataset --test-endpoints $(or $(TESTEP),4) \
	  --val-endpoints $(or $(VALEP),2) --seed 42

week2: features dataset
	@echo "week 2 pipeline complete"

# ---- throughput planning (Week 2 addendum) ------------------------------
plan:
	python3 scripts/plan_throughput.py --endpoints $(or $(N),16) \
	  --minutes $(or $(MINS),240) --intensity $(or $(INTENSITY),1) \
	  --runs $(or $(RUNS),3) --target $(or $(TARGET),45000) \
	  $(if $(BG),--threaded-background,)
# ---- week 3 ------------------------------------------------------------
selftest:
	python3 tests/selftest.py

evaluate:
	python3 models/evaluate.py --dataset data/dataset/shade-bench-v1.csv \
	  --dataset-dir data/dataset --out results/ \
	  --experiments $(or $(EXP),rq1,rq2,rq3,latency,overhead)

prefixes:
	@for N in 10 20 40 80 160; do \
	  python3 features/extract_features.py --pcap data/pcap/$(RUN).pcap \
	    --labels data/labels --run $(RUN) --prefix-packets $$N \
	    --out data/dataset/prefix_$$N.csv; \
	done

figures:
	python3 models/figures.py --results results/results.json --out figs/

week3: selftest evaluate figures
	@echo "week 3 complete -- results/results.json and figs/ ready"

# ---- week 4 ------------------------------------------------------------
exposure:
	python3 governance/exposure_model.py --results results/results.json \
	  --out results/exposure.json --trials $(or $(TRIALS),2000)

values:
	python3 paper/make_values.py --results results/results.json \
	  --exposure results/exposure.json \
	  --card data/dataset/shade-bench-v1.card.json \
	  --calibration calibrate/profiles/$(or $(PROFILE_NAME),default).json \
	  --out paper/generated_values.tex

architecture:
	python3 paper/make_architecture.py --out figs/fig_architecture.pdf

audit:
	python3 paper/audit.py --tex paper/shade-bench.tex

week4: exposure figures architecture values audit
	@echo "week 4 pipeline complete"

reproduce-smoke:
	bash scripts/reproduce.sh smoke

reproduce-full:
	bash scripts/reproduce.sh full

clean-artifacts:
	rm -rf data/features/* data/dataset/* results/* figs/* \
	       paper/generated_values.tex
	find . -name __pycache__ -type d -exec rm -rf {} + 2>/dev/null || true
	find . -name '*.pyc' -delete 2>/dev/null || true
	@echo "generated artifacts removed; source and runbooks untouched"
