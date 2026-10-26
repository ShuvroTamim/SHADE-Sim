# D18-D19: B0/B2 keep-or-cut decision -- RESOLVED

Decision: KEEP all four detector families in the primary results (B0, B1,
B2, B3). Do not cut B2 despite its weak sanctioned->shadow performance
(0.747, see rq1-results.json).

Rationale: report every detector's real numbers honestly, including B2's
specific failure mode on the sanctioned-vs-shadow distinction, as its own
finding rather than omitting it. B1 remains the paper's carrying result
(macroF1=0.9776, sanctioned->shadow=0.055) -- B2's inclusion adds an honest,
informative negative result alongside it rather than replacing the headline
claim.

Confirmed: B2's result is not a training artifact (no ConvergenceWarning,
ran to full convergence -- see prior commit).
