# Synthetic correctness oracles

The earlier A/B/C schema v1 fixture is preserved in Git history at commit `e53a767`.

`algorithm_oracles_v2.json` is a separate, hand-calculated specification fixture for SW, one-sided binned CUSUM, and the vertical TRW-inspired sequential test. Its 17 cases cover thresholds and boundaries, pair isolation, first-seen ports, CUSUM empty-bin decay from a positive score, response matching and sequence wrap, deadline inclusion, duplicate/late responses, censoring, and SPRT bounds. The TRW same-timestamp case orders packet events by `packet_index` and processes a matching response before a timeout at the same deadline; a later-deadline trial at capture end is censored. SPRT boundary cases refer symbolically to `A` and `B` to avoid floating-point rounding ambiguity.

The v2 fixture contains synthetic correctness expectations. Its expected state transitions were calculated by hand.
