# Real methodological bug found and fixed: B0's destination field

## The problem
B0-blocklist reads `provider_host`, which was populated from the label's
`host` field. But `host` was deliberately kept as the LOGICAL API
destination (api.openai.mock) under E1/E4 evasion, specifically so the HTTP
Host header stays correct for the request to work at all (see the E1/E4
Host-header bug documented separately). This meant B0's evaluation under E1
never actually saw the redirected destination -- it was reading the
pre-evasion "ground truth" intended target instead of what a real passive
sensor would observe, producing an artificially perfect B0=1.000 under E1
that contradicted the entire point of the evasion condition.

## The fix
Added a new `connect_host` field to the label schema, recording the ACTUAL
physical connection target when it differs from the logical host (only set
for E1/E4 shadow-ai-chat traffic). Updated extract_features.py's
provider_host to prefer connect_host when present, falling back to host
otherwise. E1's existing label files were retroactively patched (the value
is deterministic and already known -- cdn.assets-cache.mock for every E1
shadow-ai-chat row) rather than re-collecting.

## Result
B0 under E1 correctly dropped from 1.000 to 0.882 after the fix -- the
expected, honest result for a destination-based detector facing genuine
destination redirection. B1/B2/B3 (behavioural, leakage-filtered) were
unaffected by this fix, as expected, since they never see provider_host at
all.

## Why this matters
Publishing B0=1.000 unchanged under E1 would have been a real, reviewer-
visible inconsistency: the entire design rationale for E1 is that it defeats
destination-based detection specifically. Caught and fixed before finalising
results rather than after.
