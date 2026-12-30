# Parity report 3.4.46

| op | samples | Rust output | Kotlin output | result |
|---|---:|---|---|---|
| auto_fallback | 7 | corpus expected | corpus present (native lib unavailable in unit test) | Rust verified; Kotlin byte-equal open |
| chain_fallback | 7 | corpus expected | corpus present (native lib unavailable in unit test) | Rust verified; Kotlin byte-equal open |
| log_recent_plan | 7 | corpus expected | corpus present (native lib unavailable in unit test) | Rust verified; Kotlin byte-equal open |
| log_watchers | 7 | corpus expected | corpus present (native lib unavailable in unit test) | Rust verified; Kotlin byte-equal open |
| m15_compare_versions | 7 | corpus expected | corpus present (native lib unavailable in unit test) | Rust verified; Kotlin byte-equal open |
| m15_geo_source_for_country | 15 | corpus expected | corpus present (native lib unavailable in unit test) | Rust verified; Kotlin byte-equal open |
| m15_preset_subscription_id | 6 | corpus expected | corpus present (native lib unavailable in unit test) | Rust verified; Kotlin byte-equal open |
| m15_region_direct_dns | 15 | corpus expected | corpus present (native lib unavailable in unit test) | Rust verified; Kotlin byte-equal open |
| m15_remove_duplicates | 7 | corpus expected | corpus present (native lib unavailable in unit test) | Rust verified; Kotlin byte-equal open |
| m15_resolve_user_agent | 7 | corpus expected | corpus present (native lib unavailable in unit test) | Rust verified; Kotlin byte-equal open |
| m15_sole_url_in | 6 | corpus expected | corpus present (native lib unavailable in unit test) | Rust verified; Kotlin byte-equal open |
| m15_sort_by_test_results | 6 | corpus expected | corpus present (native lib unavailable in unit test) | Rust verified; Kotlin byte-equal open |
| m15_subscription_headers | 7 | corpus expected | corpus present (native lib unavailable in unit test) | Rust verified; Kotlin byte-equal open |
| m15_subscription_url_in | 6 | corpus expected | corpus present (native lib unavailable in unit test) | Rust verified; Kotlin byte-equal open |
| proxy_only | 19 | corpus expected | corpus present (native lib unavailable in unit test) | Rust verified; Kotlin byte-equal open |
| psiphon_candidates | 7 | corpus expected | corpus present (native lib unavailable in unit test) | Rust verified; Kotlin byte-equal open |

Rust: `cargo test --offline parity_corpus` verifies every expected output. Kotlin unit test verifies corpus presence/count; byte-equal Kotlin execution needs the native library on device and remains open. No shadow was wired and no fallback was removed.
