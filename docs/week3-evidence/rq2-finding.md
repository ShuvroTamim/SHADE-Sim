# RQ2 (leave-one-provider-out): a real, refined finding beyond the runbook's example

## Result
| Held-out provider | n | shadow recall | macroF1 |
|---|---|---|---|
| api.anthropic.mock | 1965 | 0.0509 | 0.0323 |
| api.openai.mock | 1990 | 0.0111 | 0.0073 |
| huggingface.mock | 3624 | 0.0061 | 0.0040 |

## Investigated before accepting
The runbook's own fixture example explained poor RQ2 performance as a
cross-interaction-type problem (no same-type training data remained after
holding out the only chat provider, leaving only bulk-download data). Our
case is different and more interesting: holding out api.anthropic.mock still
leaves api.openai.mock's full shadow-ai-chat training data available (1412
train examples, nearly identical in size to anthropic's 1411) -- genuine
same-interaction-type data, not a sample-size artifact. Confirmed this by
checking exact per-provider training counts before accepting the result.

## Root cause identified
docker-compose.yml assigns different PROVIDER_STYLE values per mock service
(svc-openai: openai, svc-anthropic: anthropic). mock/server.py uses this to
select different SSE chunk-framing and stream-termination conventions
(FRAMERS/TERMINATORS dicts) -- modeling a real, accurate property of how
OpenAI's and Anthropic's actual streaming APIs differ at the wire level.

## Interpretation
B1-trees is not learning a purely provider-agnostic "AI conversation rhythm"
signature. It is at least partly learning provider-specific wire-format
artifacts (exact chunk framing/termination patterns), which fail to transfer
even between two providers of the SAME interaction type. Since real-world AI
providers also differ in their streaming wire formats, this is not a testbed
artifact -- it is a genuine, practically relevant limitation of behavioural
detection as currently implemented.

## For the paper
This strengthens (and complicates) the RQ2 narrative beyond "generalises
within interaction type, not across it." The honest, stronger claim: current
behavioural detectors risk overfitting to provider-specific transport-layer
conventions rather than learning genuinely provider-agnostic behavioural
signatures, even within the same interaction type. A deployed detector likely
needs training examples from each specific provider it must recognise, not
merely each interaction pattern -- a more pessimistic but more defensible
conclusion than the runbook's original framing suggested.
