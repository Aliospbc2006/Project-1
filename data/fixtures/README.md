# Synthetic correctness oracles

`p02_detector_oracles.json` is the historical P02 schema v1 fixture for the earlier A/B/C baseline. It remains unchanged as a record of that specification. The schema v1 models it accompanied are no longer accepted by application deserialization after the P02R schema v2 change.

`p02v2_algorithm_oracles.json` is a separate, hand-calculated specification fixture for SW, one-sided binned CUSUM, and the vertical TRW-inspired sequential test. Its 17 cases cover thresholds and boundaries, pair isolation, first-seen ports, CUSUM empty-bin decay from a positive score, response matching and sequence wrap, deadline inclusion, duplicate/late responses, censoring, and SPRT bounds. The TRW same-timestamp case orders packet events by `packet_index` and processes a matching response before a timeout at the same deadline; a later-deadline trial at capture end is censored. SPRT boundary cases refer symbolically to `A` and `B` to avoid floating-point rounding ambiguity.

Both files contain synthetic correctness expectations only. Neither fixture is a PCAP, lab capture, measured detector output, benchmark, or experimental result. The v2 fixture specifies expected state transitions; no detector implementation was run to produce its expected values.
