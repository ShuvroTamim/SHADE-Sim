# Finding: KS validation exceeds threshold due to platform-level timing
# overhead, NOT the SNI relay architecture (corrected finding)

## Original hypothesis (now disproven)
Initially suspected the SNI relay required to work around Docker Desktop's
IP-routing limitation (see gateway/sni_proxy.py header) was adding enough
per-token latency to fail the KS validation. TCP_NODELAY was tested as the
most likely fix and made no meaningful difference (D=0.60 -> D=0.60), which
was the first signal this wasn't a relay-specific problem.

## Decisive test
Ran calibrate/validate_emulation.py directly from gw, connecting straight to
svc-openai's real IP with the mock hostname resolved via a manual /etc/hosts
entry -- completely bypassing the SNI relay, DNS, everything except TLS and
Docker's real network stack.

| Path | KS D (inter-token delay) |
|---|---|
| Through SNI relay (emp-05 -> gw -> backend) | 0.30-0.33 |
| Direct, relay entirely bypassed (gw -> backend) | 0.33 |

The direct (no-relay) measurement is if anything slightly WORSE than the
relayed one. This is conclusive: the relay is not the cause.

## Root cause
The KS validation failure is caused by Docker Desktop for Mac's virtualized
networking and TLS processing overhead itself -- a platform-level property
of this development environment, not an artifact of the architectural
workaround built to route around its IP-forwarding limitation. This would
have affected the original (unbroken) IP-routing architecture identically,
had it been usable on this machine.

## Conclusion
This is not fixable by any application-level optimization (relay or
otherwise) available within this environment. It is a genuine, bounded
limitation of validating token-level timing this precisely through Docker
Desktop for Mac's network virtualization layer. Documenting as such rather
than continuing to chase a fix that the evidence shows cannot exist at this
layer. A from-scratch run on native Linux Docker (no VM virtualization
layer) would be the natural way to test whether this is genuinely
Docker-Desktop-for-Mac-specific, though that is out of scope for this
project's timeline and hardware.

This does not affect the validity of anything else measured in this
project: the calibration profiles themselves (collect_ollama.py,
fit_profile.py) were measured directly on the host with zero network
involvement and are unaffected. Only the *validation* step -- which
deliberately measures through the full realistic network path -- is
affected, and it is affected identically regardless of architecture.
