# Design decisions

## Real-time vs. AI explanation (latency)
Risk scoring is synchronous and sub-second: alerts are correlated into incidents
and scored purely with code (no AI call), so a dangerous incident can be acted
on immediately. LLM-generated explanations are produced afterward, as an
enrichment layer, and never gate or delay the ranking itself. This keeps the
system usable in a real-time SOC, where waiting for an LLM response before
acting on a real incident would be unacceptable.

## Why incidents are grouped by host, not by (attacker, victim) pair
One infected host can contact many attacker servers (seen in the "First to
Last" scenario, 12+ external IPs from a single infection). Grouping by pair
would have split one real incident into many. Grouping by host keeps each
real compromise as one incident.
