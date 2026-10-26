# Paper draft — what is real and what is not

## Read this first

This draft is **not a finished paper and must not be submitted as one.**

Sections I–VI and IX–XII are written and defensible now, because they describe
decisions already made and pilot measurements actually taken. Sections VII
(Results) and VIII (Governance) are **scaffolding**: the prose states what each
experiment tests and how to read the outcome, with every number replaced by a
red `[??]` placeholder.

That was a deliberate choice. Writing plausible-looking results before running
the experiments is how fabrication happens — not through dishonesty, but because
a placeholder number that looks like a real one survives into the next draft, and
the one after that. The `\ph` macro renders in red and bold precisely so it
cannot be overlooked.

**Pre-submission check:**
```bash
grep -c 'ph{' shade-bench.tex     # must be 0
grep -c 'todo{' shade-bench.tex   # must be 0
```
If either is non-zero, the paper is not finished.

---

## The three numbers that are real

These came from actually running the testbed and can stay:

| Claim | Value | Where measured |
|---|---|---|
| Emulation matches source distribution | KS D = 0.042, p = 0.63, n = 612 | `validate_emulation.py`, D4 |
| Provider envelopes differ in frame size | 165.5 / 121.6 / 53.2 / 25.2 B, timing identical to 0.03 ms | D4 configuration test |
| E2 collapses cadence, preserves duration | 62 reads → 1 read; 1528 ms for 462 B | D4 evasion rehearsal |
| E3 flattens size, preserves timing | 502.6 B uniform; gap unchanged at 23.9 ms | D4 evasion rehearsal |
| Rate sweep manipulates cadence cleanly | 11.7 / 23.1 / 45.9 ms at 0.5× / 1.0× / 2.0× | D4 rate sweep |

Everything else marked `\ph` is a slot.

**One caution.** The flow-shape table produced during D6 pipeline testing used
*synthetic* rows fabricated to exercise `join_labels.py`. Those numbers validated
the join code, not the science. Do not copy them into Table IV — regenerate from
a real collection run.

---

## The citation problem — deal with this early

Every entry in `references.bib` is marked VERIFIED or UNVERIFIED. Only three are
verified: the source papers your supervisor supplied.

**All the rest were assembled with LLM assistance and some are probably wrong** —
misattributed authors, wrong venue, wrong year, or in the worst case nonexistent.
Check each against DBLP, Google Scholar, or the publisher, and correct the entry.
A reviewer who finds a fabricated citation will discount the entire paper, and
they are right to.

Highest priority to verify, because they determine your novelty framing:
`weiss2024keylogging`, `mcdonald2025whisperleak`, `carlini2024timing`,
`netecho2025`.

---

## What the literature search changed

Two findings from checking the current literature materially affect the paper.
Both are in the draft already, but you should understand *why*.

**There is substantial prior work on LLM traffic side channels.** Weiss et al.
infer token lengths from encrypted packet sizes and reconstruct model output;
Whisper Leak classifies prompt *topic* from packet size and timing sequences
across many commercial models. A reviewer in this space will know these papers.
If your related work does not engage them, you will be rejected on novelty.

The distinction is real and defensible, and Section II-D states it: **that work
asks what was said, assuming an LLM session is known to be present. You ask
whether an unsanctioned session is present at all, and whether it can be told
apart from the sanctioned one.** Their results are evidence your premise is
sound — a channel carrying topic information certainly carries usage
information.

**Domain-based detection is now commercial state of the art.** Corelight ships AI
service identification via 100+ domain-pattern rules in Zeek; Microsoft Entra
performs equivalent discovery. This is good news, not bad: your B0 baseline is no
longer a strawman you invented, it is *deployed practice*, and nobody has
published what happens to it under evasion. Frame B0 that way throughout.

Vendors also independently confirm two of your evasion conditions: proxy and
aggregator services are acknowledged as a hard category (E1), and local models
are acknowledged to produce no network traffic (E5). Cite them for that, but
sparingly — vendor blogs support claims about *deployed practice*, never
scientific claims.

---

## Order to write in

1. **Now, before any results exist.** Verify every citation. Fill the `\todo`
   author and affiliation fields. Read Sections I–III critically and make the
   threat model match what you actually built.
2. **After D9 (collection).** Table II (dataset composition), Table IV (flow
   shape), Section V prose, and the calibration numbers in Section IV-B.
3. **After D17–D20 (models and evasion).** Section VII entirely, plus
   Figure 1 (degradation curve) and Figure 2 (rate sweep).
4. **After D22–D23 (governance model).** Section VIII.
5. **Last.** Abstract, Discussion, Conclusion. Writing the abstract first is how
   people end up with an abstract that promises what the results did not deliver.

---

## Compiling

Overleaf is the path of least resistance — upload `shade-bench.tex` and
`references.bib`, set the compiler to pdfLaTeX. Locally:

```bash
pdflatex shade-bench && bibtex shade-bench && pdflatex shade-bench && pdflatex shade-bench
```

`IEEEtran.cls` ships with TeX Live. If the venue uses Springer LNCS or ACM
format instead, swap the document class early rather than late — page limits
differ and the paper needs to be written to the limit it will be submitted
under.

---

## Length and venue

The draft is structured for an 8-page IEEE two-column paper. Realistically a
one-month project yields a **6-page short or workshop paper**, and the section
most likely to be cut is the governance model in Section VIII.

Cut it only if the results force you to. It is the section that distinguishes
this from an ordinary encrypted-traffic-classification paper, and it is the part
that connects back to the governance literature your supervisor works in.

---

## A note on the results you hope for

Section VII contains `\todo` notes suggesting how to frame results if they come
out contrary to hypothesis — for example, if leave-one-provider-out performance
collapses, or if prohibition does *not* leak more than controlled enablement.

Take those seriously. This project was designed so that it is publishable
whichever way the results fall: robust detection validates the discovery
framework and supplies the numbers it lacks; collapsing detection shows the
field's flagship countermeasure is unsound. The failure mode to avoid is
massaging a negative result into a hedged positive one. A clean negative finding
about a widely deployed mechanism is a better paper than a marginal positive one.
