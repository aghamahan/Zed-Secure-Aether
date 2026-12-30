# Shadow risk register (3.4.45)

Shadow = Rust decision written but Kotlin remains the executing reference.
Do not wire a security shadow without a differential corpus and phone test.

| Operation family | Kotlin reference | Rust shadow | Risk if divergent | Priority | Needs |
|---|---|---|---|---|---|
| m15o_* orchestration | ZedVpnService / StartPlanner | migration15_orchestration.rs | leak, exit policy, DNS gate, split | P0 | corpus + phone |
| extra12_* | controllers / settings | migration15_extra12.rs | probe, backup, cert/SNI | P1 | corpus + phone |
| extra12b_* | service / import / split | migration15_extra12b.rs | Private DNS, chain, split | P0 | corpus + phone |
| x20_* | UI / import / permissions | migration59_extra20.rs | import, deep link, lock | P1 | corpus |
| final8_* | update / backup / crash | migration67_final8.rs | update, backup, redaction | P1 | corpus |

Connected security paths (auto_fallback, chain_fallback, psiphon_candidates,
proxy_only, m15_* data ops, log_watchers, log_recent_plan) are Rust-first;
null brain is fail-closed (GIVE_UP / SURFACE_ERROR / empty / no URL) except
pure display formatting, which falls back to a neutral placeholder.
Kotlin fallback bodies remain for desktop/no-library and for malformed wire;
removing a fallback needs byte-equal corpus output plus phone evidence.
