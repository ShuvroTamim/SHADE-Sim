# SHADE-Sim / SHADE-Bench — project index

Empirical evaluation of network-based Shadow AI detection under evasion.

## Start here

| If you want to... | Read |
|---|---|
| Understand the project | `paper/README.md` |
| **Verify nothing is fabricated** | **`VALIDATION.md`** |
| Calibrate timing | `docs/runbooks/RUNBOOK-D3-D4.md` |
| Generate traffic | `docs/runbooks/RUNBOOK-D5-D6.md` |
| Collect and extract | `docs/runbooks/RUNBOOK-D7-WEEK2.md` |
| Train and evaluate | `docs/runbooks/RUNBOOK-WEEK3.md` |
| Governance model and paper | `docs/runbooks/RUNBOOK-WEEK4.md` |

## Verify in three commands

```bash
python3 tests/selftest.py                        # 39 checks, no Docker needed
bash scripts/reproduce.sh smoke                  # ~35 min end-to-end
python3 paper/audit.py --tex paper/shade-bench.tex
```

## Layout

```
docker-compose.yml     36 services (24 employees + 12 infra/backend), two internal networks
ca/ dns/ gateway/      internal CA, CoreDNS, NAT + Zeek + tcpdump
zeek/ mock/ endpoint/  sensor policy, calibrated TLS services, endpoints
agent/                 persona-driven generators, one HTTP client for all classes
calibrate/             Ollama capture, distribution fitting, KS validation
evasion/               E1 proxy, E4 tunnel, E5 on-device inference
features/              pcap reader, ~114 features, dataset builder
models/                B0-B3 detectors, evaluation harness, figures
governance/            residual-exposure Monte Carlo
paper/                 IEEE draft, generated macros, provenance audit
scripts/               verify, collect, join, scale, soak, sweep, reproduce
tests/                 self-test suite
```

## Make targets

```
make up verify              build and clear the D1-D2 gate
make calibrate validate     fit timing, KS-check the emulation
make collect-run join       collect and verify labels
make soak                   D7 scale test
make features dataset       extract and freeze
make selftest evaluate      verify and run experiments
make figures                all figures + tables.tex
make exposure values audit  governance model, macros, provenance check
make reproduce-smoke        full pipeline, reduced scale
make clean-artifacts        remove generated files, keep source
```

## Status

Testbed, pipeline and tooling: complete and self-tested (39/39).
Experimental results: **not yet collected.** The paper carries 127 red
placeholders and the audit blocks submission until they are replaced with
generated macros. That is intended.
