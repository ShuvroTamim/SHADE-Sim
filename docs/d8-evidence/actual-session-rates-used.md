# Actual session rates used for the D8-D9 collection

agent/personas.json's sessions_per_hour values were scaled 5x from the
package's original defaults early in this project's session (before the
diurnal-confound explanation was found -- see NOTE-throughput.md), and this
scaling was never reverted. All three final collection runs (d8r005, d8r006,
d8r007) used these scaled rates, not the original defaults.

| Persona | Original default | Actually used (5x) |
|---|---|---|
| benign | 22 | 110 |
| sanctioned | 20 | 100 |
| shadow | 24 | 120 |
| shadow-eng | 26 | 130 |
| shadow-hr | 18 | 90 |
| mixed | 20 | 100 |

Run manifests record rate_scale/stream_mode/pad_to but not sessions_per_hour
directly -- recorded here instead. This is a real, reportable methodology
detail: session arrival rate x5, at 24 endpoints, non-threaded, is what
actually produced the 58,119-flow E0 baseline dataset (sha256
cbdb0a0d230d848e34ceb94dceff3bfd). Report this combination (endpoints x
intensity) in the paper's testbed/methodology section, per plan_throughput.py's
own guidance that whatever configuration is used should be recorded and
reported.
