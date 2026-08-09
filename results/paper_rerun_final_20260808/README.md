# OneMalPSU paper rerun results

This directory contains the final three-run medians for all paper-owned data
points rerun on 2026-08-08--09.

## Matrix status

```text
time points          210 / 210
protocol executions  630 / 630
communication items   52 / 52
failures                0
```

The eight CSV files correspond directly to Tables 2--8 and Figure 15. Every
`time_s` value is the median of three values computed as
`max(sender_time, receiver_time)`. Communication is recorded once for each LAN
table point; WAN rows and Figure 15 intentionally leave that column empty.

## Fixed settings

```text
CPU                         Intel i7-1165G7
cores                       1 per party
statistical security        40 bits
equality tag                64 bits
semi-honest equality batch  2^15
active equality batch       2^15
OTE ciphertext batch        2^15
OTE backend                 Silent OT
Silent code                 Tungsten
repetitions                 3
network isolation           namespace + tc
```

Table 2 contains Figure 13 and Figure 14 with both RR22/Baxos and
BPSY23/BandOKVS. Table 3 contains Figure 19 with both OKVS backends. Figure 15
uses Figure 13/RR22 and Figure 14/RR22 for malicious-sender PSU, and Figure
19/RR22 for semi-honest PSU. Table 8 uses RR22.

## Validation

The final audit checked all 210 CSV rows and all 630 local trial logs:

- CSV rows and `.completed.tsv` identifiers match one-to-one;
- each trial has exactly one successful sender and receiver completion;
- protocol, security profile, OKVS backend, threads and cryptographic settings
  match the requested matrix;
- expected union/intersection cardinalities hold;
- all CSV medians and 52 communication entries recompute exactly;
- Tables 2--8 scale monotonically with set size;
- all LAN/WAN profile orders and Figure 15 curve directions are correct;
- no timeout, abort, crash, incorrect-output marker or failed execution exists.

The machine-readable environment and binary/source hashes are in
`environment.txt`. The complete implementation and bottleneck interpretation
are documented in `OPTIMIZATION_STATUS.md`.

Raw per-trial and runner logs remain local audit artifacts. They are not needed
to regenerate the paper tables or curves and are intentionally excluded from
the source repository.
