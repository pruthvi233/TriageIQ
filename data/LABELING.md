# Labeling rules

An incident is labeled **TRUE** when all of these hold:
1. Its attacker and victim IPs match the ground truth in `SOURCES.md` (published write-up or your own lab plan).
2. Its time range overlaps the attack time range.
3. It contains at least one alert related to the documented attack activity.

Everything else is **NOISE**. Doubtful cases are marked **AMBIGUOUS**, listed in `docs/ambiguous-cases.md`,
and excluded from training and scoring (report how many).

## Process
- Pass 1: label all incidents. Pass 2 (next day, without looking at pass 1): label again.
- Record label agreement % between passes (a real number for the README) and resolve disagreements against the write-up.
- Never use model output or the final ranking to decide a label.
