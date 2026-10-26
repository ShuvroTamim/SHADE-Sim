# D5-D6 Join Gate: CLEARED

Final result (r005, 90-minute run, DRAIN=90):
- Join rate: 100.0% (575/575)
- Classes present: 9/9
- Endpoints contributing: 8/8 (min 49, max 94 flows per endpoint)

## Progression across runs

| Run | Duration | Join | Classes | sanctioned-ai | benign-video |
|---|---|---|---|---|---|
| r001 | 20 min | 100% | 5-7/9 | 0 | 1 |
| r003 | 20 min | 100% | 5/9 | 0 | 1 |
| r004 | 60 min | 100% | 9/9 | 18 | 4 (short by 1) |
| r005 | 90 min | 100% | 9/9 | 14 | 9 |

## Real bug found and fixed along the way

agent.py's _ai_turns had no deadline check between conversation turns --
a multi-turn AI conversation starting near the end of a collection window
could compound several turns' worth of think-time (up to 120s each) well
past the run duration, causing the orchestrator to force-kill the agent
and lose the ENTIRE in-progress conversation, not just the overrun portion.
This directly explained sanctioned-ai=0 in both r001 and r003 (the
dedicated sanctioned-persona employee was killed mid-conversation in r001).

Fix: threaded the run deadline through Ctx, checked it before starting each
new turn. Already-completed turns are preserved regardless (ctx.do() writes
and flushes each row immediately). Verified via the straggler pattern
changing from a consistent group (5/8, always including the sanctioned
employee) to a smaller, randomly-varying group (3-5/8) -- consistent with
fixing a systematic bug and leaving only bounded residual variance from
benign-chat's single-call max duration (up to 60s).

The remaining benign-video shortfall in r004 (4 vs 5 minimum) was
correctly diagnosed as simple sample-size variance, not a bug -- confirmed
by r005 clearing it comfortably (9 flows) with more duration alone.
