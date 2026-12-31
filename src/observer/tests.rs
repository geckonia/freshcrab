use super::*;
use crate::config::load_config_text;
use std::collections::BTreeMap;

/// Settings with a finite token cap and a priced model, for the
/// budget-math tests. The numbers are test fixtures, not
/// documented defaults.
fn settings(token_cap: u64, money_cap: u64) -> ObserverSettings {
    let mut prices = BTreeMap::new();
    prices.insert(
        "test-model".to_string(),
        ModelPrice {
            input_per_million_micros: 1_000_000,
            output_per_million_micros: 2_000_000,
        },
    );
    ObserverSettings {
        token_cap: Some(token_cap),
        money_cap_micros: Some(money_cap),
        model_prices: prices,
        budget_file: String::new(),
        action_unit_model: String::new(),
        action_unit_estimate_input_tokens: 0,
        action_unit_estimate_output_tokens: 0,
        batch_per_package_estimate_input_tokens: 0,
        batch_per_package_estimate_output_tokens: 0,
    }
}

fn observer_in(dir: &Path, settings: ObserverSettings) -> Observer {
    let queue = dir.join("queue.json");
    let dry = DryRun::new(false);
    Observer::initialize(&settings, queue.to_str().unwrap(), &dry).unwrap()
}

fn tmpdir() -> crate::test_support::TestTempDir {
    crate::test_support::test_tempdir().unwrap()
}

#[test]
#[ignore = "release timing of in-memory ledger operations"]
fn perf_observer_ledger() {
    use std::time::Instant;

    let _clock = PinnedToday::pin_at((2026, 1, 10));
    for n in [1_000_u64, 10_000, 100_000] {
        let dir = tmpdir();
        let mut cfg = settings(u64::MAX, u64::MAX);
        cfg.model_prices
            .get_mut("test-model")
            .unwrap()
            .input_per_million_micros = 333_333;
        let mut obs = observer_in(dir.path(), cfg);
        let split = TokenSplit {
            input: 1,
            output: 2,
            cache_read: 3,
            cache_write: 4,
        };
        let day = |i: u64| (2026, 1, (i % 10 + 1) as u32);
        let start = Instant::now();
        for i in 0..n {
            obs.record_spend_inner_at(
                BudgetClient::Obs,
                "test-model",
                split.to_token_usage(),
                day(i),
            )
            .unwrap();
        }
        let spend = start.elapsed();
        // Two days per package, then revisit every daily key.
        let packages: Vec<_> = (0..n / 2).map(|i| format!("pkg-{i:06}")).collect();
        let mut record_rows = || {
            let start = Instant::now();
            for i in 0..n {
                obs.record_attribution_inner_at(
                    &packages[(i / 2) as usize],
                    "build",
                    "local",
                    &obs.collection_pricing("test-model"),
                    split,
                    day(i),
                )
                .unwrap();
            }
            start.elapsed()
        };
        let record = record_rows();
        let update = record_rows();
        let start = Instant::now();
        let snapshot = obs.snapshot();
        let snapshot_time = start.elapsed();
        eprintln!(
            "rows={n} spend={spend:?} record={record:?} update={update:?} snapshot={snapshot_time:?}"
        );
        let numerator = n * (8 * 333_333 + 4_000_000);
        assert_eq!(snapshot.spent_month, (10 * n, numerator / 1_000_000));
        assert_eq!(obs.ledger.carries["obs"], numerator % 1_000_000);
        assert_eq!(snapshot.attribution_today.len(), n as usize / 10);
        assert_eq!(snapshot.attribution_month.len(), packages.len());
        for (row, package) in snapshot.attribution_month.iter().zip(packages) {
            assert_eq!(row.package, package);
            assert_eq!(
                (
                    row.input,
                    row.output,
                    row.cache_read,
                    row.cache_write,
                    row.cost_micros
                ),
                (4, 8, 12, 16, 24)
            );
        }
    }
}

#[test]
fn projected_spend_sums_spent_reserved_and_estimate() {
    // The one projection rule: spent + live reservations +
    // the new estimate, in both components, saturating. The
    // month and day bases both read it, so a leg dropped
    // from one scope breaks this.
    assert_eq!(
        projected_spend(
            (100, 200),
            (30, 40),
            TokenUsage {
                input: 10,
                output: 5
            },
            50
        ),
        (145, 290)
    );
    assert_eq!(
        projected_spend(
            (u64::MAX, u64::MAX),
            (1, 1),
            TokenUsage {
                input: 1,
                output: 1
            },
            1
        ),
        (u64::MAX, u64::MAX)
    );
}

#[test]
fn day_projection_counts_a_live_reservation() {
    // The day base reads the same projection as the month
    // base: a live reservation counts against the day's
    // allowance. An estimate that fits the allowance only
    // when the reservation is forgotten must throttle.
    // Pinned mid-month: on the last day the allowance is the
    // whole month remainder, so one token past it is month
    // exhaustion, not throttling.
    let dir = tmpdir();
    let clock = PinnedToday::pin_at((2026, 12, 15));
    let mut s = settings(31_000, u64::MAX);
    s.action_unit_model = "test-model".to_string();
    s.action_unit_estimate_input_tokens = 20;
    s.action_unit_estimate_output_tokens = 10;
    let mut observer = observer_in(dir.path(), s);
    let today = clock.today();
    let allowance = observer.daily_allowance_tokens_at(today).unwrap();
    let BudgetDecision::Proceed(_) = observer.check_action_unit().unwrap() else {
        panic!("expected a reservation");
    };
    let decision = observer
        .check(
            BudgetClient::Obs,
            "test-model",
            TokenUsage {
                input: allowance - 29,
                output: 0,
            },
        )
        .unwrap();
    assert!(
        matches!(decision, BudgetDecision::Throttled { .. }),
        "a live reservation must count against the day projection, got {decision:?}"
    );
}

#[test]
fn remaining_daily_tokens_counts_allowance_minus_spent_and_reserved() {
    // The handoff record carries this remainder, so the
    // dispatcher can refuse a re-spawn that cannot fit it: the
    // remainder is the daily allowance minus spend today and
    // live reservations, and None when uncapped.
    let dir = tmpdir();
    let clock = PinnedToday::pin();
    let mut s = settings(31_000, u64::MAX);
    s.action_unit_model = "test-model".to_string();
    s.action_unit_estimate_input_tokens = 20;
    s.action_unit_estimate_output_tokens = 10;
    let mut observer = observer_in(dir.path(), s);
    let today = clock.today();
    let allowance = observer.daily_allowance_tokens_at(today).unwrap();
    assert_eq!(observer.remaining_daily_tokens_at(today), Some(allowance));
    // A live reservation counts against the remainder.
    let BudgetDecision::Proceed(reservation) = observer.check_action_unit().unwrap() else {
        panic!("expected a reservation");
    };
    assert_eq!(
        observer.remaining_daily_tokens_at(today),
        Some(allowance - 30)
    );
    // Committing converts the hold into spend. Today's spend
    // does not shrink today's allowance, so the remainder is
    // the (unchanged) allowance minus spend today.
    observer
        .commit(
            reservation.id,
            TokenUsage {
                input: 20,
                output: 10,
            },
            &DryRun::new(false),
        )
        .unwrap();
    assert_eq!(observer.reserved(), (0, 0));
    assert_eq!(observer.spent_today_at(today).0, 30);
    assert_eq!(
        observer.remaining_daily_tokens_at(today),
        Some(observer.daily_allowance_tokens_at(today).unwrap() - 30)
    );
    // Uncapped: no allowance, no remainder.
    let mut uncapped = settings(31_000, u64::MAX);
    uncapped.token_cap = None;
    let observer = observer_in(dir.path(), uncapped);
    assert_eq!(observer.remaining_daily_tokens(), None);
}

#[test]
fn remaining_daily_micros_counts_allowance_minus_spent_and_reserved() {
    // The handoff record carries this remainder beside the
    // tokens one, so the dispatcher can refuse a re-spawn
    // whose money allowance is spent even when its tokens fit:
    // the remainder is the daily allowance minus spend today
    // and live reservations, and None when uncapped.
    let dir = tmpdir();
    let clock = PinnedToday::pin();
    let mut s = settings(31_000, 31_000);
    s.action_unit_model = "test-model".to_string();
    s.action_unit_estimate_input_tokens = 20;
    s.action_unit_estimate_output_tokens = 10;
    let mut observer = observer_in(dir.path(), s);
    let today = clock.today();
    let allowance = observer.daily_allowance_micros_at(today).unwrap();
    assert_eq!(observer.remaining_daily_micros_at(today), Some(allowance));
    // A live reservation counts against the remainder: 20 in
    // at 1 micro each + 10 out at 2 micros.
    let BudgetDecision::Proceed(reservation) = observer.check_action_unit().unwrap() else {
        panic!("expected a reservation");
    };
    assert_eq!(
        observer.remaining_daily_micros_at(today),
        Some(allowance - 40)
    );
    // Committing converts the hold into spend. Today's spend
    // does not shrink today's allowance, so the remainder is
    // the (unchanged) allowance minus spend today.
    observer
        .commit(
            reservation.id,
            TokenUsage {
                input: 20,
                output: 10,
            },
            &DryRun::new(false),
        )
        .unwrap();
    assert_eq!(observer.reserved(), (0, 0));
    assert_eq!(observer.spent_today_at(today).1, 40);
    assert_eq!(
        observer.remaining_daily_micros_at(today),
        Some(observer.daily_allowance_micros_at(today).unwrap() - 40)
    );
    // Uncapped: no allowance, no remainder.
    let mut uncapped = settings(31_000, 31_000);
    uncapped.money_cap_micros = None;
    let observer = observer_in(dir.path(), uncapped);
    assert_eq!(observer.remaining_daily_micros(), None);
}

#[test]
fn civil_from_days_known_dates() {
    // Unix epoch, a leap day, and the end of a 31-day month.
    assert_eq!(civil_from_days(0), (1970, 1, 1));
    assert_eq!(civil_from_days(11_000), (2000, 2, 13));
    // 2000-02-29 is a leap day (divisible by 400).
    assert_eq!(civil_from_days(11_016), (2000, 2, 29));
    assert_eq!(civil_from_days(20_454), (2026, 1, 1));
    // Out-of-range input saturates, never wraps the unsigned year.
    assert_eq!(civil_from_days(i64::MIN).0, 0);
    // -0001-06-15 clamps the year to 0, keeping month and day.
    assert_eq!(civil_from_days(-719_728), (0, 6, 15));
    assert_eq!(civil_from_days(i64::MAX), (9999, 12, 31));
}

#[test]
fn days_in_month_leap_rules() {
    assert_eq!(days_in_month(2026, 11), 30);
    assert_eq!(days_in_month(2026, 2), 28);
    assert_eq!(days_in_month(2024, 2), 29);
    assert_eq!(days_in_month(2000, 2), 29);
    assert_eq!(days_in_month(1900, 2), 28);
    assert_eq!(days_in_month(2026, 13), 0);
    // No truncation: a month past u8 is invalid, not month 1.
    assert_eq!(days_in_month(2026, 257), 0);
    // A huge leap year keeps its leap day (400-year cycle).
    assert_eq!(days_in_month(4_294_967_292, 2), 29);
}

#[test]
fn daily_allowance_is_remaining_over_remaining_days() {
    // November 2026 has 30 days. With nothing spent, day 1
    // reads the cap over 30 days, remainder dealt to today.
    assert_eq!(daily_allowance(1000, 0, 2026, 11, 1), 34);
    // A cap that divides evenly reads the even share on day 1;
    // the last day reads exactly what remains.
    assert_eq!(daily_allowance(900, 0, 2026, 11, 1), 30);
    assert_eq!(daily_allowance(900, 0, 2026, 11, 30), 900);
    // Banking: ten quiet days leave the whole cap for the
    // remaining twenty, so day 11 reads more than the strict
    // slice of 34 would allow.
    assert_eq!(daily_allowance(1000, 0, 2026, 11, 11), 50);
    // Spend lowers the remainder: 100 spent by day 11 leaves
    // 900 over 20 days.
    assert_eq!(daily_allowance(1000, 100, 2026, 11, 11), 45);
    // The last day reads exactly what remains.
    assert_eq!(daily_allowance(1000, 967, 2026, 11, 30), 33);
    assert_eq!(daily_allowance(1000, 0, 2026, 11, 30), 1000);
    // Spend past the cap reads zero, never a negative allowance.
    assert_eq!(daily_allowance(1000, 1001, 2026, 11, 15), 0);
    assert_eq!(daily_allowance(1000, 1000, 2026, 11, 15), 0);
    // An invalid month reads the whole remainder.
    assert_eq!(daily_allowance(1000, 100, 2026, 13, 1), 900);
}

#[test]
fn daily_allowance_spent_in_full_each_day_sums_to_the_cap() {
    // Spending each day's full allowance from day 1 spends
    // the cap exactly by month end: the remainder rule strands
    // nothing, and the last day takes exactly what is left.
    let mut spent = 0;
    for day in 1..=30 {
        spent += daily_allowance(1000, spent, 2026, 11, day);
    }
    assert_eq!(spent, 1000);
}

#[test]
fn daily_allowance_month_boundaries() {
    // The first day paces over the whole month and the
    // last day reads exactly the remainder, in 31- and
    // 30-day months and in leap and non-leap February.
    assert_eq!(daily_allowance(3100, 0, 2027, 1, 1), 100);
    assert_eq!(daily_allowance(3100, 0, 2026, 12, 31), 3100);
    assert_eq!(daily_allowance(3000, 0, 2026, 4, 1), 100);
    assert_eq!(daily_allowance(3000, 0, 2026, 4, 30), 3000);
    assert_eq!(daily_allowance(2900, 0, 2024, 2, 1), 100);
    assert_eq!(daily_allowance(2900, 0, 2024, 2, 29), 2900);
    assert_eq!(daily_allowance(2800, 0, 2026, 2, 1), 100);
    assert_eq!(daily_allowance(2800, 0, 2026, 2, 28), 2800);
    // Spend before today lowers the last day's remainder.
    assert_eq!(daily_allowance(3100, 3000, 2026, 12, 31), 100);
    assert_eq!(daily_allowance(2900, 2800, 2024, 2, 29), 100);
}

#[test]
fn last_day_over_allowance_is_month_exhaustion_not_throttling() {
    // On the last day the allowance is the whole month
    // remainder, so the gate cannot throttle: exactly the
    // remainder proceeds and one token past it exhausts
    // the month, which is checked before the day allowance.
    for date in [(2026, 12, 31), (2024, 2, 29), (2026, 2, 28)] {
        let dir = tmpdir();
        let _clock = PinnedToday::pin_at(date);
        let mut observer = observer_in(dir.path(), settings(1000, u64::MAX / 2));
        assert_eq!(observer.daily_allowance_tokens(), Some(1000), "{date:?}");
        let decision = observer
            .check(
                BudgetClient::Obs,
                "test-model",
                TokenUsage {
                    input: 1000,
                    output: 0,
                },
            )
            .unwrap();
        let BudgetDecision::Proceed(reservation) = decision else {
            panic!("expected Proceed at the remainder on {date:?}, got {decision:?}");
        };
        assert!(observer.release(reservation.id));
        let decision = observer
            .check(
                BudgetClient::Obs,
                "test-model",
                TokenUsage {
                    input: 1001,
                    output: 0,
                },
            )
            .unwrap();
        assert!(
            matches!(decision, BudgetDecision::BudgetExhausted { .. }),
            "expected BudgetExhausted past the remainder on {date:?}, got {decision:?}"
        );
    }
}

#[test]
fn first_day_over_allowance_throttles_not_exhausts() {
    // On the first day the allowance is the cap over the
    // whole month, remainder dealt to today: spending it
    // throttles the next token while the month cap is
    // barely touched.
    for (date, allowance) in [((2027, 1, 1), 33), ((2024, 2, 1), 35), ((2026, 2, 1), 36)] {
        let dir = tmpdir();
        let _clock = PinnedToday::pin_at(date);
        let mut observer = observer_in(dir.path(), settings(1000, u64::MAX / 2));
        assert_eq!(
            observer.daily_allowance_tokens(),
            Some(allowance),
            "{date:?}"
        );
        let dry = DryRun::new(false);
        observer
            .record_spend(
                BudgetClient::Obs,
                "test-model",
                TokenUsage {
                    input: allowance,
                    output: 0,
                },
                &dry,
            )
            .unwrap();
        let decision = observer
            .check(
                BudgetClient::Obs,
                "test-model",
                TokenUsage {
                    input: 1,
                    output: 0,
                },
            )
            .unwrap();
        assert!(
            matches!(decision, BudgetDecision::Throttled { .. }),
            "expected Throttled past the first-day allowance on {date:?}, got {decision:?}"
        );
    }
}

#[test]
fn month_rollover_crosses_the_year_boundary() {
    // A December ledger read in January rolls over like
    // any month boundary: spend starts fresh and the
    // allowance paces over the new month.
    let dir = tmpdir();
    let _clock = PinnedToday::pin_at((2027, 1, 1));
    let mut observer = observer_in(dir.path(), settings(3100, u64::MAX / 2));
    let dry = DryRun::new(false);
    observer
        .record_spend(
            BudgetClient::Obs,
            "test-model",
            TokenUsage {
                input: 3100,
                output: 0,
            },
            &dry,
        )
        .unwrap();
    observer.ledger.month = "2026-12".to_string();
    let decision = observer
        .check(
            BudgetClient::Obs,
            "test-model",
            TokenUsage {
                input: 1,
                output: 0,
            },
        )
        .unwrap();
    assert!(
        matches!(decision, BudgetDecision::Proceed(_)),
        "expected Proceed after the year-boundary rollover, got {decision:?}"
    );
    assert_eq!(observer.month(), "2027-01");
    assert_eq!(observer.spent_in_current_month(), (0, 0));
    assert_eq!(observer.daily_allowance_tokens(), Some(100));
}

#[test]
fn daily_allowance_excludes_today_spend() {
    // Today's spend does not shrink today's allowance: the
    // remainder is the month's spend before today over the
    // days remaining, so the full allowance is spendable
    // today and only the remainder falls as spend lands.
    // (Before, today was counted twice — once inside the
    // remainder, once in the gate — so the allowance
    // throttled early and could never be spent in full.)
    // Pinned mid-month, as above: the one-token-over leg
    // throttles only while the allowance is below the cap.
    let dir = tmpdir();
    let clock = PinnedToday::pin_at((2026, 12, 15));
    let today = clock.today();
    let (year, month, day) = today;
    let mut observer = observer_in(dir.path(), settings(300_000, 3_000_000_000));
    let allowance = observer.daily_allowance_tokens_at(today).unwrap();
    assert_eq!(allowance, daily_allowance(300_000, 0, year, month, day));
    let money_allowance = observer.daily_allowance_micros_at(today).unwrap();
    assert_eq!(
        money_allowance,
        daily_allowance(3_000_000_000, 0, year, month, day)
    );
    let dry = DryRun::new(false);
    observer
        .record_spend(
            BudgetClient::Obs,
            "test-model",
            TokenUsage {
                input: 5_000,
                output: 0,
            },
            &dry,
        )
        .unwrap();
    assert_eq!(observer.daily_allowance_tokens_at(today), Some(allowance));
    assert_eq!(
        observer.daily_allowance_micros_at(today),
        Some(money_allowance)
    );
    assert_eq!(
        observer.remaining_daily_tokens_at(today),
        Some(allowance - 5_000)
    );
    // The gate spends the full allowance: exactly the
    // remainder proceeds, one token over throttles.
    let decision = observer
        .check(
            BudgetClient::Obs,
            "test-model",
            TokenUsage {
                input: allowance - 5_000,
                output: 0,
            },
        )
        .unwrap();
    let BudgetDecision::Proceed(reservation) = decision else {
        panic!("expected Proceed at exactly the remainder, got {decision:?}");
    };
    assert!(observer.release(reservation.id));
    let decision = observer
        .check(
            BudgetClient::Obs,
            "test-model",
            TokenUsage {
                input: allowance - 5_000 + 1,
                output: 0,
            },
        )
        .unwrap();
    assert!(
        matches!(decision, BudgetDecision::Throttled { .. }),
        "expected Throttled one token past the remainder, got {decision:?}"
    );
}

#[test]
fn concurrent_record_spend_loses_no_spend() {
    // Finding 2: the ledger's guarded save checked the old bytes
    // and renamed separately, so two overlapping saves could both
    // return Written and lose one spend. The guard lock serializes
    // check-plus-rename: the loser observes the change, reloads,
    // and re-applies, so both spends land.
    for _round in 0..30u32 {
        let dir = tmpdir();
        let clock = PinnedToday::pin();
        let today = clock.today();
        let observer = observer_in(dir.path(), settings(300_000, 3_000_000_000));
        let allowance = observer.daily_allowance_tokens_at(today).unwrap();
        let queue_path = dir.path().join("queue.json").to_str().unwrap().to_string();
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let mut handles = Vec::new();
        // Sized under the smallest daily allowance (day 1 of
        // a 31-day month: 300_000 over 31 days), so the
        // remainder subtraction holds on every date; the
        // spawned threads read the wall date, so this test
        // pins the wall instant, not a fixed date.
        for (tokens, barrier) in [(3_000u64, barrier.clone()), (4_000u64, barrier.clone())] {
            let settings = settings(300_000, 3_000_000_000);
            let queue_path = queue_path.clone();
            handles.push(std::thread::spawn(move || {
                let dry = DryRun::new(false);
                let mut observer = Observer::load(&settings, &queue_path, &dry).unwrap();
                barrier.wait();
                observer
                    .record_spend(
                        BudgetClient::Obs,
                        "test-model",
                        TokenUsage {
                            input: tokens,
                            output: 0,
                        },
                        &dry,
                    )
                    .unwrap();
            }));
        }
        for handle in handles {
            handle.join().unwrap();
        }
        let dry = DryRun::new(false);
        let reloaded =
            Observer::load(&settings(300_000, 3_000_000_000), &queue_path, &dry).unwrap();
        assert_eq!(
            reloaded.remaining_daily_tokens_at(today),
            Some(allowance - 7_000),
            "round {_round}: both overlapping spends must land"
        );
    }
}

#[test]
fn daily_allowance_ignores_a_stale_ledger_month() {
    // A UTC month boundary crossed mid-run leaves the ledger
    // month stale until a live path rolls it over: the
    // allowance must read this month's spend (zero — no live
    // path records spend without rolling over first), not last
    // month's spend.
    let dir = tmpdir();
    let clock = PinnedToday::pin();
    let today = clock.today();
    let (year, month, day) = today;
    let mut observer = observer_in(dir.path(), settings(300_000, 3_000_000_000));
    let dry = DryRun::new(false);
    observer
        .record_spend(
            BudgetClient::Obs,
            "test-model",
            TokenUsage {
                input: 150_000,
                output: 0,
            },
            &dry,
        )
        .unwrap();
    assert_eq!(observer.spent_in_current_month().0, 150_000);
    // Backdate the ledger month: last month's spend is not
    // this month's.
    let (past_year, past_month) = if month == 1 {
        (year - 1, 12)
    } else {
        (year, month - 1)
    };
    observer.ledger.month = month_key(past_year, past_month);
    assert_eq!(
        observer.daily_allowance_tokens_at(today),
        Some(daily_allowance(300_000, 0, year, month, day))
    );
    assert_eq!(
        observer.daily_allowance_micros_at(today),
        Some(daily_allowance(3_000_000_000, 0, year, month, day))
    );
}

#[test]
fn allowance_paths_read_today_once() {
    // The allowance paths capture today once and thread it
    // through: the snapshot agrees with the single-date
    // computation, so date and spend cannot straddle a
    // midnight boundary mid-path. The `_at` variants are the
    // seam: a path that reads through them cannot re-read
    // the clock — and the test reads through the same seam,
    // so its own capture and the snapshot cannot straddle
    // midnight either.
    let dir = tmpdir();
    let clock = PinnedToday::pin();
    let observer = observer_in(dir.path(), settings(300_000, 3_000_000_000));
    let today = clock.today();
    let snapshot = observer.snapshot_at(now_unix());
    assert_eq!(snapshot.month, month_key(today.0, today.1));
    assert_eq!(
        snapshot.spent_month,
        observer.spent_in_current_month_at(today)
    );
    assert_eq!(snapshot.spent_today, observer.spent_today_at(today));
    assert_eq!(
        snapshot.daily_allowances,
        (
            observer.daily_allowance_tokens_at(today),
            observer.daily_allowance_micros_at(today)
        )
    );
    assert_eq!(
        observer.remaining_daily_tokens_at(today),
        Some(
            observer
                .daily_allowance_tokens_at(today)
                .unwrap()
                .saturating_sub(observer.spent_today_at(today).0)
        )
    );
}

#[test]
fn record_path_reads_today_once() {
    // The record path captures today once and threads it
    // through: the rollover and the day key see the same
    // date, so a record cannot straddle a midnight boundary
    // and land under a new-month day key in a stale-month
    // ledger. The `_at` variant is the seam: the test reads
    // through the same seam, so its own capture and the
    // record cannot straddle midnight either.
    let dir = tmpdir();
    let clock = PinnedToday::pin();
    let today = clock.today();
    let (year, month, _) = today;
    let mut observer = observer_in(dir.path(), settings(300_000, 3_000_000_000));
    let dry = DryRun::new(false);
    // Backdate the ledger month: the record must roll over
    // to this month under today key, not last month.
    let (past_year, past_month) = if month == 1 {
        (year - 1, 12)
    } else {
        (year, month - 1)
    };
    observer.ledger.month = month_key(past_year, past_month);
    observer
        .record_spend(
            BudgetClient::Obs,
            "test-model",
            TokenUsage {
                input: 10,
                output: 0,
            },
            &dry,
        )
        .unwrap();
    assert_eq!(observer.month(), month_key(year, month).as_str());
    assert_eq!(observer.spent_today_at(today).0, 10);
    assert!(
        observer
            .ledger
            .days
            .contains_key(&day_key_from_civil(year, month, today.2))
    );
    // The seam takes the caller date directly: a second
    // record through it lands under the same key.
    observer
        .record_spend_inner_at(
            BudgetClient::Obs,
            "test-model",
            TokenUsage {
                input: 5,
                output: 0,
            },
            today,
        )
        .unwrap();
    assert_eq!(observer.spent_today_at(today).0, 15);
    // The commit path threads the same date: the committed
    // spend lands under today key too.
    let decision = observer
        .check(
            BudgetClient::Obs,
            "test-model",
            TokenUsage {
                input: 100,
                output: 0,
            },
        )
        .unwrap();
    let reservation = match decision {
        BudgetDecision::Proceed(reservation) => reservation,
        other => panic!("expected Proceed, got {other:?}"),
    };
    observer
        .commit(
            reservation.id,
            TokenUsage {
                input: 100,
                output: 0,
            },
            &dry,
        )
        .unwrap();
    assert_eq!(observer.spent_today_at(today).0, 115);
}

#[test]
fn pinned_clock_makes_live_paths_read_the_pinned_date() {
    // The injection itself: with a fixed date pinned, a live
    // path reads that date, not the clock — a record lands
    // under the pinned day key even though the pinned date
    // is not today.
    let _clock = PinnedToday::pin_at((2026, 2, 15));
    let dir = tmpdir();
    let mut observer = observer_in(dir.path(), settings(300_000, 3_000_000_000));
    let dry = DryRun::new(false);
    observer
        .record_spend(
            BudgetClient::Obs,
            "test-model",
            TokenUsage {
                input: 10,
                output: 0,
            },
            &dry,
        )
        .unwrap();
    assert_eq!(observer.spent_today_at((2026, 2, 15)).0, 10);
    assert!(
        observer
            .ledger
            .days
            .contains_key(&day_key_from_civil(2026, 2, 15))
    );
}

#[test]
fn pin_unless_pinned_keeps_the_active_pin() {
    // A helper that pins only when no pin is active keeps
    // the caller's instant: with a fixed date pinned, it
    // takes no new pin and the readers still see that date;
    // with no pin active, it pins the live instant instead.
    let outer = PinnedToday::pin_at((2026, 2, 15));
    let before = pinned_now();
    assert!(PinnedToday::pin_unless_pinned().is_none());
    assert_eq!(pinned_now(), before);
    assert_eq!(today_utc(), (2026, 2, 15));
    drop(outer);
    assert!(pinned_now().is_none());
    let inner = PinnedToday::pin_unless_pinned();
    assert!(inner.is_some());
    assert!(pinned_now().is_some());
}

#[test]
fn civil_from_days_pins_known_dates() {
    // The epoch is day zero, and every day number round-trips
    // through its civil date and back through the `time`
    // crate — 19_782 is the 2024 leap day, the Feb-29 path of
    // the leap term.
    assert_eq!(civil_from_days(0), (1970, 1, 1));
    assert_eq!(civil_from_days(19_782), (2024, 2, 29));
    assert_eq!(civil_from_days(20_454), (2026, 1, 1));
    for days in [1, 365, 19_782, 20_454, 20_499, 21_000, 60_000] {
        let (year, month, day) = civil_from_days(days);
        let date = time::Date::from_calendar_date(
            year as i32,
            time::Month::try_from(month as u8).unwrap(),
            day as u8,
        )
        .unwrap();
        assert_eq!((date.to_julian_day() - UNIX_EPOCH_JULIAN_DAY) as i64, days);
    }
}

#[test]
fn allowance_is_none_when_uncapped() {
    let dir = tmpdir();
    let observer = observer_in(dir.path(), ObserverSettings::default());
    assert_eq!(observer.daily_allowance_tokens(), None);
    assert_eq!(observer.daily_allowance_micros(), None);
    assert!(observer.is_unlimited());
}

#[test]
fn reserve_then_commit_records_actual_spend() {
    let dir = tmpdir();
    let mut observer = observer_in(dir.path(), settings(300_000, 3_000_000_000));
    let dry = DryRun::new(false);
    let estimate = TokenUsage {
        input: 1_000,
        output: 500,
    };
    let decision = observer
        .check(BudgetClient::Obs, "test-model", estimate)
        .unwrap();
    let reservation = match decision {
        BudgetDecision::Proceed(reservation) => reservation,
        other => panic!("expected Proceed, got {other:?}"),
    };
    // The estimate is held while the unit runs.
    assert_eq!(observer.reserved(), (1_500, 2_000));
    let cost = observer.commit(reservation.id, estimate, &dry).unwrap();
    // 1000 input at 1.00 + 500 output at 2.00 per million:
    // 1000 + 1000 micro-dollars.
    assert_eq!(cost, 2_000);
    assert_eq!(observer.reserved(), (0, 0));
    assert_eq!(observer.spent_today(), (1_500, 2_000));
}

#[test]
fn check_action_unit_reserves_the_configured_estimate() {
    let dir = tmpdir();
    let mut settings = settings(300_000, 3_000_000_000);
    settings.action_unit_model = "test-model".to_string();
    settings.action_unit_estimate_input_tokens = 1_000;
    settings.action_unit_estimate_output_tokens = 500;
    let mut observer = observer_in(dir.path(), settings);
    let dry = DryRun::new(false);
    assert_eq!(
        observer.action_unit_estimate(),
        TokenUsage {
            input: 1_000,
            output: 500
        }
    );
    let decision = observer.check_action_unit().unwrap();
    let reservation = match decision {
        BudgetDecision::Proceed(reservation) => reservation,
        other => panic!("expected Proceed, got {other:?}"),
    };
    assert_eq!(reservation.client, BudgetClient::Obs);
    assert_eq!(observer.reserved(), (1_500, 2_000));
    observer
        .commit(reservation.id, observer.action_unit_estimate(), &dry)
        .unwrap();
    assert_eq!(observer.reserved(), (0, 0));
    assert_eq!(observer.spent_today(), (1_500, 2_000));
}

#[test]
fn check_action_unit_without_estimate_holds_nothing() {
    // No model, no estimate: the reservation is taken but
    // holds nothing, and committing it records no spend.
    let dir = tmpdir();
    let mut observer = observer_in(dir.path(), settings(300_000, 3_000_000_000));
    let dry = DryRun::new(false);
    let decision = observer.check_action_unit().unwrap();
    let reservation = match decision {
        BudgetDecision::Proceed(reservation) => reservation,
        other => panic!("expected Proceed, got {other:?}"),
    };
    assert_eq!(observer.reserved(), (0, 0));
    observer
        .commit(reservation.id, observer.action_unit_estimate(), &dry)
        .unwrap();
    assert_eq!(observer.spent_today(), (0, 0));
}

#[test]
fn check_action_unit_fails_closed_for_an_unpriced_model() {
    // A nonzero estimate for a model with no price cannot be
    // accounted: the check errors instead of reserving
    // unpriced spend. (The config refuses this combination
    // at load; settings built without it hit the same wall
    // here.)
    let dir = tmpdir();
    let mut settings = settings(300_000, 3_000_000_000);
    settings.action_unit_model = "unpriced".to_string();
    settings.action_unit_estimate_input_tokens = 100;
    let mut observer = observer_in(dir.path(), settings);
    assert!(observer.check_action_unit().is_err());
}

#[test]
fn check_action_unit_exhausted_when_month_spent() {
    // The month cap is checked first: spend past it reads as
    // exhaustion even with a zero estimate, before the day
    // allowance is consulted.
    let dir = tmpdir();
    let mut observer = observer_in(dir.path(), settings(100, 1_000_000_000));
    let dry = DryRun::new(false);
    observer
        .record_spend(
            BudgetClient::Obs,
            "test-model",
            TokenUsage {
                input: 200,
                output: 0,
            },
            &dry,
        )
        .unwrap();
    let decision = observer.check_action_unit().unwrap();
    assert!(matches!(decision, BudgetDecision::BudgetExhausted { .. }));
}

#[test]
fn commit_grader_estimate_is_atomic_spend_row_and_reservation() {
    // Spend, attribution row and reservation release land
    // in one save: a failed save commits nothing, keeps
    // the reservation, and records no row — the caller
    // never reports committed spend as not metered, and a
    // retry cannot charge twice.
    let dir = tmpdir();
    let sub = dir.path().join("sub");
    fs::create_dir(&sub).unwrap();
    let mut cfg = settings(300_000, 3_000_000_000);
    cfg.budget_file = sub.join("budget.json").to_str().unwrap().to_string();
    cfg.action_unit_estimate_input_tokens = 100;
    let queue = dir.path().join("queue.json");
    let live = DryRun::new(false);
    let mut observer = Observer::initialize(&cfg, queue.to_str().unwrap(), &live).unwrap();
    let reservation = match observer.check_grader("test-model").unwrap() {
        Some(BudgetDecision::Proceed(reservation)) => reservation,
        other => panic!("expected Proceed, got {other:?}"),
    };
    // Break the ledger path: the settlement save fails.
    fs::remove_dir_all(&sub).unwrap();
    assert!(
        observer
            .commit_grader_estimate(reservation.id, "foo", "test-model", &live)
            .is_err()
    );
    assert_eq!(observer.reserved(), (100, 100), "reservation kept");
    assert_eq!(observer.spent_today(), (0, 0), "no spend committed");
    assert!(
        observer.snapshot().attribution_today.is_empty(),
        "no attribution row committed"
    );

    // Success lands exactly once: spend and row together,
    // reservation released, a second settle of the same
    // reservation charges nothing more.
    let dir = tmpdir();
    let mut cfg = settings(300_000, 3_000_000_000);
    cfg.action_unit_estimate_input_tokens = 100;
    let mut observer = observer_in(dir.path(), cfg);
    let reservation = match observer.check_grader("test-model").unwrap() {
        Some(BudgetDecision::Proceed(reservation)) => reservation,
        other => panic!("expected Proceed, got {other:?}"),
    };
    // Attribution failure (unpriced grader model) rolls
    // the whole settlement back: no spend, no row, the
    // reservation still held for the real settle below.
    assert!(
        observer
            .commit_grader_estimate(reservation.id, "foo", "unpriced-model", &live)
            .is_err()
    );
    assert_eq!(
        observer.spent_today(),
        (0, 0),
        "attribution failure commits no spend"
    );
    assert_eq!(observer.reserved(), (100, 100), "reservation kept");
    assert!(observer.snapshot().attribution_today.is_empty());
    let cost = observer
        .commit_grader_estimate(reservation.id, "foo", "test-model", &live)
        .unwrap();
    assert!(cost > 0);
    assert_eq!(observer.reserved(), (0, 0));
    assert_eq!(observer.spent_today().0, 100);
    let rows = observer.snapshot().attribution_today;
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0].package, "foo");
    assert_eq!(rows[0].step, "daemon-grader");
    assert!(
        observer
            .commit_grader_estimate(reservation.id, "foo", "test-model", &live)
            .is_err(),
        "settled reservation never charges twice"
    );
    assert_eq!(observer.spent_today().0, 100);
}

#[test]
fn check_grader_zero_estimate_refuses_a_degraded_ledger() {
    // A zero estimate reserves and records nothing, but a
    // fresh grader still needs budget eligibility: a ledger
    // that cannot account spend refuses the grade instead of
    // letting it run unmetered.
    let dir = tmpdir();
    let mut observer = observer_in(dir.path(), settings(300_000, 3_000_000_000));
    observer.degraded = Some(BudgetError("ledger unavailable".to_string()));
    assert!(observer.check_grader("unpriced-grader").is_err());
    assert_eq!(observer.reserved(), (0, 0));
}

#[test]
fn check_grader_zero_estimate_refuses_over_cap_spend() {
    // Already-over-cap month spend refuses a zero-estimate
    // fresh grader, token cap and money cap alike: the zero
    // price waives the reservation, not the eligibility.
    let dry = DryRun::new(false);
    let dir = tmpdir();
    let mut observer = observer_in(dir.path(), settings(100, 1_000_000_000));
    observer
        .record_spend(
            BudgetClient::Obs,
            "test-model",
            TokenUsage {
                input: 200,
                output: 0,
            },
            &dry,
        )
        .unwrap();
    let decision = observer.check_grader("unpriced-grader").unwrap();
    assert!(
        matches!(decision, Some(BudgetDecision::BudgetExhausted { .. })),
        "zero estimate over the token cap: {decision:?}"
    );
    assert_eq!(observer.reserved(), (0, 0));

    let dir = tmpdir();
    let mut observer = observer_in(dir.path(), settings(u64::MAX / 2, 100));
    observer
        .record_spend(
            BudgetClient::Obs,
            "test-model",
            TokenUsage {
                input: 200,
                output: 0,
            },
            &dry,
        )
        .unwrap();
    let decision = observer.check_grader("unpriced-grader").unwrap();
    assert!(
        matches!(decision, Some(BudgetDecision::BudgetExhausted { .. })),
        "zero estimate over the money cap: {decision:?}"
    );
    assert_eq!(observer.reserved(), (0, 0));
}

#[test]
fn check_grader_zero_estimate_throttles_over_the_day_allowance() {
    // Day allowance spent past its bound throttles a
    // zero-estimate fresh grader like any other check.
    // Pinned mid-month: on the last day the allowance is
    // the whole remainder and past it is month exhaustion.
    let _clock = PinnedToday::pin_at((2026, 12, 15));
    let dir = tmpdir();
    let mut observer = observer_in(dir.path(), settings(300_000, 3_000_000_000));
    let allowance = observer.daily_allowance_tokens().unwrap();
    let dry = DryRun::new(false);
    observer
        .record_spend(
            BudgetClient::Obs,
            "test-model",
            TokenUsage {
                input: allowance + 1,
                output: 0,
            },
            &dry,
        )
        .unwrap();
    let decision = observer.check_grader("unpriced-grader").unwrap();
    assert!(
        matches!(decision, Some(BudgetDecision::Throttled { .. })),
        "zero estimate over the day allowance: {decision:?}"
    );
    assert_eq!(observer.reserved(), (0, 0));
}

#[test]
fn check_grader_zero_estimate_needs_no_price_and_holds_nothing() {
    // Eligible zero estimate: no grader price is required,
    // no reservation is held, and no spend is recorded.
    let dir = tmpdir();
    let mut observer = observer_in(dir.path(), settings(300_000, 3_000_000_000));
    let decision = observer.check_grader("unpriced-grader").unwrap();
    assert!(decision.is_none(), "eligible zero estimate: {decision:?}");
    assert_eq!(observer.reserved(), (0, 0));
    assert_eq!(observer.spent_today(), (0, 0));
}

#[test]
fn check_reads_month_spend_from_the_captured_today() {
    // The budget check captures today once: the month spend it
    // gates on is computed from that same today, so a
    // month-boundary tick between the capture and the spend
    // read cannot zero the month and hide the spent cap. The
    // clock is pinned to the last day of the month with the
    // month cap already spent, and armed to tick a day on
    // every read, so the next midnight — a month boundary —
    // falls inside the check, between its capture and its
    // spend read: a re-read there would see February and read
    // zero month spend, so the spent cap would not refuse.
    // The check must refuse on the month cap.
    let dir = tmpdir();
    let _clock = PinnedToday::pin_at((2026, 1, 31));
    let mut observer = observer_in(dir.path(), settings(100, 1_000_000_000));
    let dry = DryRun::new(false);
    observer
        .record_spend(
            BudgetClient::Obs,
            "test-model",
            TokenUsage {
                input: 100,
                output: 0,
            },
            &dry,
        )
        .unwrap();
    assert_eq!(observer.spent_in_current_month(), (100, 100));
    let decision = {
        let _tick = PinnedTick::arm(86_400);
        observer
            .check(
                BudgetClient::Obs,
                "test-model",
                TokenUsage {
                    input: 1,
                    output: 0,
                },
            )
            .unwrap()
    };
    assert!(
        matches!(decision, BudgetDecision::BudgetExhausted { .. }),
        "expected BudgetExhausted at the month boundary, got {decision:?}"
    );
}

#[test]
fn degraded_observer_refuses_commit_before_touching_the_reservation() {
    let dir = tmpdir();
    let sub = dir.path().join("sub");
    fs::create_dir(&sub).unwrap();
    let settings = ObserverSettings {
        budget_file: sub.join("budget.json").to_str().unwrap().to_string(),
        ..settings(300_000, 3_000_000_000)
    };
    let queue = dir.path().join("queue.json");
    let live = DryRun::new(false);
    let mut observer = Observer::initialize(&settings, queue.to_str().unwrap(), &live).unwrap();
    let decision = observer
        .check(
            BudgetClient::Obs,
            "test-model",
            TokenUsage {
                input: 100,
                output: 0,
            },
        )
        .unwrap();
    let reservation = match decision {
        BudgetDecision::Proceed(reservation) => reservation,
        other => panic!("expected Proceed, got {other:?}"),
    };
    // Break the ledger path: the next save fails and degrades
    // the observer.
    fs::remove_dir_all(&sub).unwrap();
    assert!(observer.save(&live).is_err());
    // Commit refuses before touching the reservation: the hold
    // stays, and no spend is recorded.
    assert!(
        observer
            .commit(
                reservation.id,
                TokenUsage {
                    input: 100,
                    output: 0
                },
                &live
            )
            .is_err()
    );
    assert_eq!(observer.reserved(), (100, 100));
    assert_eq!(observer.spent_today(), (0, 0));
    // Checks refuse too, like the other mutating paths.
    assert!(
        observer
            .check(
                BudgetClient::Obs,
                "test-model",
                TokenUsage {
                    input: 1,
                    output: 0,
                },
            )
            .is_err()
    );
}

#[test]
fn release_frees_the_reservation_without_spend() {
    let dir = tmpdir();
    let mut observer = observer_in(dir.path(), settings(300_000, 3_000_000_000));
    let decision = observer
        .check(
            BudgetClient::Gitea,
            "test-model",
            TokenUsage {
                input: 100,
                output: 0,
            },
        )
        .unwrap();
    let reservation = match decision {
        BudgetDecision::Proceed(reservation) => reservation,
        other => panic!("expected Proceed, got {other:?}"),
    };
    assert!(observer.release(reservation.id));
    assert!(!observer.release(reservation.id));
    assert_eq!(observer.reserved(), (0, 0));
    assert_eq!(observer.spent_today(), (0, 0));
}

#[test]
fn day_allowance_spent_throttles_until_tomorrow() {
    // Pinned mid-month: on the last day spending the whole
    // allowance spends the month cap, so the next check is
    // month exhaustion, not throttling until tomorrow.
    let _clock = PinnedToday::pin_at((2026, 12, 15));
    let dir = tmpdir();
    let mut observer = observer_in(dir.path(), settings(300_000, 3_000_000_000));
    let allowance = observer.daily_allowance_tokens().unwrap();
    // Spend the whole day allowance (the money cap is large
    // enough not to bind: 1.00/micro per token at these prices
    // stays far under the money allowance).
    let dry = DryRun::new(false);
    observer
        .record_spend(
            BudgetClient::Obs,
            "test-model",
            TokenUsage {
                input: allowance,
                output: 0,
            },
            &dry,
        )
        .unwrap();
    let decision = observer
        .check(
            BudgetClient::Obs,
            "test-model",
            TokenUsage {
                input: 1,
                output: 0,
            },
        )
        .unwrap();
    assert!(matches!(decision, BudgetDecision::Throttled { .. }));
}

#[test]
fn month_cap_spent_signals_budget_exhausted() {
    let dir = tmpdir();
    // A token cap of 1000: spending the whole cap in one day
    // must read as month exhaustion (checked first), not
    // throttling.
    let mut observer = observer_in(dir.path(), settings(1_000, u64::MAX / 2));
    let dry = DryRun::new(false);
    observer
        .record_spend(
            BudgetClient::Obs,
            "test-model",
            TokenUsage {
                input: 1_000,
                output: 0,
            },
            &dry,
        )
        .unwrap();
    let decision = observer
        .check(
            BudgetClient::Obs,
            "test-model",
            TokenUsage {
                input: 1,
                output: 0,
            },
        )
        .unwrap();
    assert!(matches!(decision, BudgetDecision::BudgetExhausted { .. }));
}

#[test]
fn money_cap_spent_signals_budget_exhausted() {
    let dir = tmpdir();
    // Money cap 1,000,000 micros: 1,000,000,000 input tokens
    // at 1.00 per million cost exactly 1,000,000 micros.
    let mut observer = observer_in(dir.path(), settings(u64::MAX / 2, 1_000_000));
    let dry = DryRun::new(false);
    observer
        .record_spend(
            BudgetClient::Obs,
            "test-model",
            TokenUsage {
                input: 1_000_000_000,
                output: 0,
            },
            &dry,
        )
        .unwrap();
    let decision = observer
        .check(
            BudgetClient::Obs,
            "test-model",
            TokenUsage {
                input: 1,
                output: 0,
            },
        )
        .unwrap();
    assert!(matches!(decision, BudgetDecision::BudgetExhausted { .. }));
}

#[test]
fn second_dry_writer_fails_without_clobbering_shadow_spend() {
    let dir = tmpdir();
    let queue = dir.path().join("queue.json");
    let settings = settings(300_000, 3_000_000_000);
    let dry = DryRun::new(true);
    let mut daemon =
        Observer::initialize_for_writer(&settings, queue.to_str().unwrap(), &dry).unwrap();
    assert!(daemon.is_shadow());
    daemon
        .record_spend(
            BudgetClient::Obs,
            "test-model",
            TokenUsage {
                input: 10,
                output: 0,
            },
            &dry,
        )
        .unwrap();
    let shadow = dir.path().join("budget.json.dry-run");
    let before = fs::read_to_string(&shadow).unwrap();
    assert!(before.contains("10"), "{before}");
    let second = Observer::initialize_for_writer(&settings, queue.to_str().unwrap(), &dry);
    assert!(second.is_err(), "second dry writer must fail on the lock");
    assert_eq!(fs::read_to_string(&shadow).unwrap(), before);
    assert!(!dir.path().join("budget.json").exists());
}

#[test]
fn ensure_live_ledger_discards_shadow_spend() {
    let dir = tmpdir();
    let queue = dir.path().join("queue.json");
    let settings = settings(300_000, 3_000_000_000);
    let dry = DryRun::new(true);
    let mut observer = Observer::initialize(&settings, queue.to_str().unwrap(), &dry).unwrap();
    observer
        .record_spend(
            BudgetClient::Obs,
            "test-model",
            TokenUsage {
                input: 10,
                output: 0,
            },
            &dry,
        )
        .unwrap();
    assert_eq!(observer.spent_today().0, 10);
    let live = DryRun::new(false);
    observer.ensure_live_ledger(&live).unwrap();
    assert!(!observer.is_shadow());
    assert_eq!(observer.spent_today().0, 0, "shadow spend is discarded");
    assert!(dir.path().join("budget.json").exists());
}

#[cfg(unix)]
#[test]
fn dangling_shadow_ledger_refuses_status_preview() {
    // A dangling shadow over a present live ledger must not
    // preview live spend labelled as shadow.
    let dir = tmpdir();
    let queue = dir.path().join("queue.json");
    let settings = settings(300_000, 3_000_000_000);
    let live = DryRun::new(false);
    Observer::initialize(&settings, queue.to_str().unwrap(), &live).unwrap();
    std::os::unix::fs::symlink(
        dir.path().join("gone.json"),
        dir.path().join("budget.json.dry-run"),
    )
    .unwrap();
    let err =
        Observer::load_readonly_for_mode(&settings, queue.to_str().unwrap(), true).unwrap_err();
    assert!(
        err.0.contains("does not resolve to a regular file"),
        "{}",
        err.0
    );
    assert!(err.0.contains("budget.json.dry-run"), "{}", err.0);
}

#[cfg(unix)]
#[test]
fn shadow_ledger_symlink_to_live_refuses_status_preview() {
    // A shadow symlink with a valid target aliases the
    // live ledger: status must refuse it like the writer
    // seeding does, never report live spend as shadow.
    let dir = tmpdir();
    let queue = dir.path().join("queue.json");
    let settings = settings(300_000, 3_000_000_000);
    let live = DryRun::new(false);
    Observer::initialize(&settings, queue.to_str().unwrap(), &live).unwrap();
    std::os::unix::fs::symlink(
        dir.path().join("budget.json"),
        dir.path().join("budget.json.dry-run"),
    )
    .unwrap();
    let err =
        Observer::load_readonly_for_mode(&settings, queue.to_str().unwrap(), true).unwrap_err();
    assert!(err.0.contains("budget.json.dry-run"), "{}", err.0);
    assert!(err.0.contains("not a regular file"), "{}", err.0);
}

#[test]
fn rebind_to_live_releases_the_shadow_writer_lock() {
    // A dry writer that rebinds to live no longer owns
    // the preview: the next dry writer must acquire the
    // shadow lock while this observer still lives.
    let dir = tmpdir();
    let queue = dir.path().join("queue.json");
    let settings = settings(300_000, 3_000_000_000);
    let dry = DryRun::new(true);
    let mut observer =
        Observer::initialize_for_writer(&settings, queue.to_str().unwrap(), &dry).unwrap();
    assert!(
        Observer::initialize_for_writer(&settings, queue.to_str().unwrap(), &dry).is_err(),
        "the running dry writer excludes a second one"
    );
    observer.ensure_live_ledger(&DryRun::new(false)).unwrap();
    assert!(!observer.is_shadow());
    let next = Observer::initialize_for_writer(&settings, queue.to_str().unwrap(), &dry).unwrap();
    assert!(next.is_shadow());
}

#[cfg(unix)]
#[test]
fn dangling_live_ledger_refuses_initialize() {
    // A dangling live ledger is not a missing one: no fresh
    // zero-spend ledger may replace it.
    let dir = tmpdir();
    let queue = dir.path().join("queue.json");
    let ledger = dir.path().join("budget.json");
    std::os::unix::fs::symlink(dir.path().join("gone.json"), &ledger).unwrap();
    let settings = settings(300_000, 3_000_000_000);
    let live = DryRun::new(false);
    let err = Observer::initialize(&settings, queue.to_str().unwrap(), &live).unwrap_err();
    assert!(
        err.0.contains("does not resolve to a regular file"),
        "{}",
        err.0
    );
    assert!(
        ledger.symlink_metadata().unwrap().file_type().is_symlink(),
        "the dangling symlink must survive the refused initialize"
    );
}

#[cfg(unix)]
#[test]
fn dangling_live_ledger_refuses_ensure_live_rebind() {
    // Shadow spend rebinds to the live ledger at the live
    // gate; a dangling live ledger refuses the rebind
    // instead of reading as no live spend yet.
    let dir = tmpdir();
    let queue = dir.path().join("queue.json");
    let settings = settings(300_000, 3_000_000_000);
    let dry = DryRun::new(true);
    let mut observer = Observer::initialize(&settings, queue.to_str().unwrap(), &dry).unwrap();
    std::os::unix::fs::symlink(dir.path().join("gone.json"), dir.path().join("budget.json"))
        .unwrap();
    let live = DryRun::new(false);
    let err = observer.ensure_live_ledger(&live).unwrap_err();
    assert!(
        err.0.contains("does not resolve to a regular file"),
        "{}",
        err.0
    );
    assert!(observer.is_shadow(), "a refused rebind stays on shadow");
}

#[test]
fn budget_file_ending_in_shadow_suffix_is_refused() {
    let dir = tmpdir();
    let queue = dir.path().join("queue.json");
    let mut settings = settings(300_000, 3_000_000_000);
    settings.budget_file = dir
        .path()
        .join("budget.json.dry-run")
        .to_str()
        .unwrap()
        .to_string();
    for dry in [DryRun::new(true), DryRun::new(false)] {
        let err = Observer::initialize(&settings, queue.to_str().unwrap(), &dry).unwrap_err();
        assert!(err.0.contains(".dry-run"), "{}", err.0);
    }
}

#[test]
fn missing_ledger_fails_closed() {
    let dir = tmpdir();
    let queue = dir.path().join("queue.json");
    let settings = settings(300_000, 3_000_000_000);
    let dry = DryRun::new(false);
    // No initialize: the ledger does not exist.
    let error = Observer::load(&settings, queue.to_str().unwrap(), &dry).unwrap_err();
    assert!(error.0.contains("cannot read budget ledger"));
}

#[test]
fn unreadable_ledger_fails_closed() {
    let dir = tmpdir();
    let queue = dir.path().join("queue.json");
    let settings = settings(300_000, 3_000_000_000);
    let ledger = dir.path().join("budget.json");
    fs::write(&ledger, "{not json").unwrap();
    let dry = DryRun::new(false);
    let error = Observer::load(&settings, queue.to_str().unwrap(), &dry).unwrap_err();
    assert!(error.0.contains("invalid budget ledger"));
    // Initialize refuses to overwrite it, too: a corrupt ledger
    // is never silently reset to zero.
    assert!(Observer::initialize(&settings, queue.to_str().unwrap(), &dry).is_err());
}

#[test]
fn ledger_persists_across_loads() {
    let dir = tmpdir();
    let queue = dir.path().join("queue.json");
    let settings = settings(300_000, 3_000_000_000);
    let dry = DryRun::new(false);
    let mut observer = Observer::initialize(&settings, queue.to_str().unwrap(), &dry).unwrap();
    observer
        .record_spend(
            BudgetClient::Repology,
            "test-model",
            TokenUsage {
                input: 10,
                output: 0,
            },
            &dry,
        )
        .unwrap();
    drop(observer);
    let reloaded = Observer::load(&settings, queue.to_str().unwrap(), &dry).unwrap();
    assert_eq!(reloaded.spent_today(), (10, 10));
}

#[test]
fn ledger_fingerprint_binds_in_ledger_identity_not_only_path() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let queue = dir.path().join("queue.json");
    let dry = DryRun::new(false);
    let mut first =
        Observer::initialize(&settings(1000, 1000), queue.to_str().unwrap(), &dry).unwrap();
    first.ensure_live_ledger(&dry).unwrap();
    let before = first.ledger_fingerprint().unwrap();
    // Replacing the ledger at the same path must change the
    // fingerprint: replay keys bind the ledger itself.
    std::fs::remove_file(first.path()).unwrap();
    let second =
        Observer::initialize(&settings(1000, 1000), queue.to_str().unwrap(), &dry).unwrap();
    assert_ne!(before, second.ledger_fingerprint().unwrap());
    // A legacy ledger without identity migrates once and then
    // keeps that identity across reloads.
    let path = second.path().to_path_buf();
    let text = std::fs::read_to_string(&path).unwrap();
    let mut value: serde_json::Value = serde_json::from_str(&text).unwrap();
    value.as_object_mut().unwrap().remove("identity");
    std::fs::write(&path, serde_json::to_string_pretty(&value).unwrap()).unwrap();
    let mut legacy = Observer::load(&settings(1000, 1000), queue.to_str().unwrap(), &dry).unwrap();
    legacy.ensure_live_ledger(&dry).unwrap();
    let migrated = legacy.ledger_fingerprint().unwrap();
    let reloaded = Observer::load(&settings(1000, 1000), queue.to_str().unwrap(), &dry).unwrap();
    assert_eq!(migrated, reloaded.ledger_fingerprint().unwrap());
    assert!(std::fs::read_to_string(&path).unwrap().contains("identity"));
}

#[test]
fn month_rollover_is_persisted_on_load() {
    let dir = tmpdir();
    let clock = PinnedToday::pin();
    let queue = dir.path().join("queue.json");
    let settings = settings(300_000, 3_000_000_000);
    let dry = DryRun::new(false);
    // A ledger from last month, with spend in it.
    let (year, month, _) = clock.today();
    let (last_year, last_month) = if month == 1 {
        (year - 1, 12)
    } else {
        (year, month - 1)
    };
    let last = month_key(last_year, last_month);
    let ledger = dir.path().join("budget.json");
    fs::write(
        &ledger,
        format!(
            "{{\"version\": 1, \"month\": \"{last}\", \"days\": {{\"{last}-01\": {{\"clients\": {{\"obs\": {{\"input_tokens\": 10, \"output_tokens\": 0, \"cost_micros\": 10}}}}}}}}}}"
        ),
    )
    .unwrap();
    let loaded = Observer::load(&settings, queue.to_str().unwrap(), &dry).unwrap();
    assert_eq!(loaded.month(), month_key(year, month));
    assert_eq!(loaded.spent_in_current_month(), (0, 0));
    drop(loaded);
    // A crash before the next save must not resurrect the stale
    // month: the rollover was persisted by the load itself.
    let reloaded = Observer::load(&settings, queue.to_str().unwrap(), &dry).unwrap();
    assert_eq!(reloaded.month(), month_key(year, month));
    assert_eq!(reloaded.spent_in_current_month(), (0, 0));
}

#[test]
fn live_check_rolls_over_a_stale_month() {
    let dir = tmpdir();
    let clock = PinnedToday::pin();
    let mut observer = observer_in(dir.path(), settings(100, 1_000_000_000));
    let dry = DryRun::new(false);
    // Spend the whole month cap, then move the ledger back a
    // month: without a rollover the next check would read the
    // old spend against the new month and refuse.
    observer
        .record_spend(
            BudgetClient::Obs,
            "test-model",
            TokenUsage {
                input: 100,
                output: 0,
            },
            &dry,
        )
        .unwrap();
    assert_eq!(observer.spent_in_current_month(), (100, 100));
    let (year, month, _) = clock.today();
    let (prev_year, prev_month) = if month == 1 {
        (year - 1, 12)
    } else {
        (year, month - 1)
    };
    observer.ledger.month = month_key(prev_year, prev_month);
    let decision = observer
        .check(
            BudgetClient::Obs,
            "test-model",
            TokenUsage {
                input: 1,
                output: 0,
            },
        )
        .unwrap();
    assert!(matches!(decision, BudgetDecision::Proceed(_)));
    assert_eq!(observer.month(), month_key(year, month));
    assert_eq!(observer.spent_in_current_month(), (0, 0));
    // The next save persists the rolled-over ledger: a reload
    // reads the new month, not the stale one.
    observer.save(&dry).unwrap();
    drop(observer);
    let reloaded = Observer::load(
        &settings(100, 1_000_000_000),
        dir.path().join("queue.json").to_str().unwrap(),
        &dry,
    )
    .unwrap();
    assert_eq!(reloaded.month(), month_key(year, month));
    assert_eq!(reloaded.spent_in_current_month(), (0, 0));
}

#[test]
fn corrupt_ledger_month_fails_closed_on_live_paths() {
    let dir = tmpdir();
    let mut observer = observer_in(dir.path(), settings(100, 1_000_000_000));
    let dry = DryRun::new(false);
    observer.ledger.month = "not-a-month".to_string();
    assert!(
        observer
            .check(
                BudgetClient::Obs,
                "test-model",
                TokenUsage {
                    input: 1,
                    output: 0,
                },
            )
            .is_err()
    );
    assert!(
        observer
            .record_spend(
                BudgetClient::Obs,
                "test-model",
                TokenUsage {
                    input: 1,
                    output: 0,
                },
                &dry,
            )
            .is_err()
    );
    // Load refuses a ledger file with a corrupt month too —
    // a bad month never triggers a spend-resetting rollover.
    let ledger = BudgetLedger {
        version: BUDGET_LEDGER_VERSION,
        identity: String::new(),
        month: "2026-13".to_string(),
        days: BTreeMap::new(),
        carries: BTreeMap::new(),
        pending_charges: BTreeSet::new(),
    };
    fs::write(
        observer.path(),
        serde_json::to_string_pretty(&ledger).unwrap(),
    )
    .unwrap();
    assert!(
        Observer::load(
            &settings(100, 1_000_000_000),
            dir.path().join("queue.json").to_str().unwrap(),
            &dry,
        )
        .is_err()
    );
}

#[test]
fn interleaved_spend_records_keep_both_writes() {
    // Two writers on one ledger: the second loads before the
    // first saves, so its guarded save refuses, reloads, and
    // re-applies — both spends land, none is erased.
    let dir = tmpdir();
    let queue_path = dir.path().join("queue.json");
    let queue_path = queue_path.to_str().unwrap();
    let mut first = observer_in(dir.path(), settings(10_000_000, 50_000_000_000));
    let mut second = observer_in(dir.path(), settings(10_000_000, 50_000_000_000));
    let live = DryRun::new(false);
    let tokens = TokenUsage {
        input: 100,
        output: 0,
    };
    assert_eq!(
        first
            .record_spend(BudgetClient::Obs, "test-model", tokens, &live)
            .unwrap(),
        100
    );
    assert_eq!(
        second
            .record_spend(BudgetClient::Obs, "test-model", tokens, &live)
            .unwrap(),
        100
    );
    let reloaded =
        Observer::load(&settings(10_000_000, 50_000_000_000), queue_path, &live).unwrap();
    assert_eq!(reloaded.spent_in_current_month(), (200, 200));
}

#[test]
fn interleaved_external_metered_records_keep_both_writes() {
    // The `record-tokens` writer against the daemon's retained
    // observer: the same interleaving, the same
    // reload-and-reapply — both spends land.
    let dir = tmpdir();
    let queue_path = dir.path().join("queue.json");
    let queue_path = queue_path.to_str().unwrap();
    let mut first = observer_in(dir.path(), settings(10_000_000, 50_000_000_000));
    let mut second = observer_in(dir.path(), settings(10_000_000, 50_000_000_000));
    let live = DryRun::new(false);
    let split = TokenSplit {
        input: 100,
        output: 0,
        cache_read: 0,
        cache_write: 0,
    };
    assert_eq!(
        first
            .record_external_metered("foo", "updating", "muse", "test-model", split, &live)
            .unwrap(),
        100
    );
    assert_eq!(
        second
            .record_external_metered("foo", "updating", "muse", "test-model", split, &live)
            .unwrap(),
        100
    );
    let reloaded =
        Observer::load(&settings(10_000_000, 50_000_000_000), queue_path, &live).unwrap();
    assert_eq!(reloaded.spent_in_current_month(), (200, 200));
}

#[test]
fn save_refuses_a_moved_ledger() {
    // A save from a stale load never overwrites the other
    // writer's spend: it fails, and the refusal does not
    // degrade the observer — only a real IO failure does —
    // so the next record still goes through, via
    // reload-and-reapply.
    let dir = tmpdir();
    let mut first = observer_in(dir.path(), settings(10_000_000, 50_000_000_000));
    let mut second = observer_in(dir.path(), settings(10_000_000, 50_000_000_000));
    let live = DryRun::new(false);
    first
        .record_spend(
            BudgetClient::Obs,
            "test-model",
            TokenUsage {
                input: 100,
                output: 0,
            },
            &live,
        )
        .unwrap();
    assert!(second.save(&live).is_err());
    assert_eq!(
        second
            .record_spend(
                BudgetClient::Obs,
                "test-model",
                TokenUsage {
                    input: 100,
                    output: 0,
                },
                &live,
            )
            .unwrap(),
        100
    );
}

#[test]
fn commit_keeps_the_reservation_when_accounting_fails() {
    let dir = tmpdir();
    let mut observer = observer_in(dir.path(), settings(1_000_000, 1_000_000_000));
    let dry = DryRun::new(false);
    let decision = observer
        .check(
            BudgetClient::Obs,
            "test-model",
            TokenUsage {
                input: 10,
                output: 0,
            },
        )
        .unwrap();
    let BudgetDecision::Proceed(reservation) = decision else {
        panic!("expected a reservation");
    };
    assert_eq!(observer.reserved(), (10, 10));
    // Drop the model's price: the commit can no longer account
    // the actual spend, so it must fail without dropping the hold.
    let mut unpriced = settings(1_000_000, 1_000_000_000);
    unpriced.model_prices.clear();
    observer.update_settings(unpriced);
    assert!(
        observer
            .commit(
                reservation.id,
                TokenUsage {
                    input: 5,
                    output: 0,
                },
                &dry,
            )
            .is_err()
    );
    assert_eq!(observer.reserved(), (10, 10));
    // The price returns: the same reservation still commits.
    observer.update_settings(settings(1_000_000, 1_000_000_000));
    let cost = observer
        .commit(
            reservation.id,
            TokenUsage {
                input: 5,
                output: 0,
            },
            &dry,
        )
        .unwrap();
    assert_eq!(cost, 5);
    assert_eq!(observer.reserved(), (0, 0));
    assert_eq!(observer.spent_in_current_month(), (5, 5));
}

#[test]
fn commit_changes_nothing_when_accounting_fails_after_rollover() {
    let dir = tmpdir();
    let clock = PinnedToday::pin();
    let mut observer = observer_in(dir.path(), settings(1_000_000, 1_000_000_000));
    let dry = DryRun::new(false);
    // Spend in the current month first, so the ledger has days
    // a rollover would clear.
    observer
        .record_spend(
            BudgetClient::Obs,
            "test-model",
            TokenUsage {
                input: 100,
                output: 0,
            },
            &dry,
        )
        .unwrap();
    let decision = observer
        .check(
            BudgetClient::Obs,
            "test-model",
            TokenUsage {
                input: 10,
                output: 0,
            },
        )
        .unwrap();
    let BudgetDecision::Proceed(reservation) = decision else {
        panic!("expected a reservation");
    };
    // Move the ledger back a month and plant an expired hold:
    // the commit's rollover would clear the days and the prune
    // would drop the hold, so a failed commit must restore both.
    let (year, month, _) = clock.today();
    let (prev_year, prev_month) = if month == 1 {
        (year - 1, 12)
    } else {
        (year, month - 1)
    };
    let stale = month_key(prev_year, prev_month);
    observer.ledger.month = stale.clone();
    observer.reservations.push(Reservation {
        id: 999,
        client: BudgetClient::Obs,
        model: "test-model".to_string(),
        estimate: TokenUsage {
            input: 0,
            output: 0,
        },
        estimate_micros: 0,
        created_secs: now_unix().saturating_sub(RESERVATION_TTL_SECS + 1),
    });
    // Drop the model's price: the commit can no longer account
    // the actual spend, so it must fail with the ledger still
    // on the stale month, its days intact, and both holds kept.
    let mut unpriced = settings(1_000_000, 1_000_000_000);
    unpriced.model_prices.clear();
    observer.update_settings(unpriced);
    assert!(
        observer
            .commit(
                reservation.id,
                TokenUsage {
                    input: 5,
                    output: 0,
                },
                &dry,
            )
            .is_err()
    );
    assert_eq!(observer.month(), stale);
    // The raw sum, not the guarded read: the ledger month is
    // deliberately stale here, so the guarded read is (0, 0) —
    // this pins the failed commit left the stale days intact.
    assert_eq!(observer.spent_this_month(), (100, 100));
    assert_eq!(observer.reserved(), (10, 10));
    assert!(observer.reservations.iter().any(|r| r.id == 999));
    // The price returns: the same reservation still commits —
    // and the rollover it performs now stands.
    observer.update_settings(settings(1_000_000, 1_000_000_000));
    let cost = observer
        .commit(
            reservation.id,
            TokenUsage {
                input: 5,
                output: 0,
            },
            &dry,
        )
        .unwrap();
    assert_eq!(cost, 5);
    assert_eq!(observer.reserved(), (0, 0));
    assert_eq!(observer.month(), month_key(year, month));
    assert_eq!(observer.spent_in_current_month(), (5, 5));
}

#[test]
fn commit_keeps_the_reservation_when_the_save_fails() {
    let dir = tmpdir();
    let sub = dir.path().join("sub");
    fs::create_dir(&sub).unwrap();
    let settings = ObserverSettings {
        budget_file: sub.join("budget.json").to_str().unwrap().to_string(),
        ..settings(300_000, 3_000_000_000)
    };
    let queue = dir.path().join("queue.json");
    let live = DryRun::new(false);
    let mut observer = Observer::initialize(&settings, queue.to_str().unwrap(), &live).unwrap();
    let decision = observer
        .check(
            BudgetClient::Obs,
            "test-model",
            TokenUsage {
                input: 100,
                output: 0,
            },
        )
        .unwrap();
    let reservation = match decision {
        BudgetDecision::Proceed(reservation) => reservation,
        other => panic!("expected Proceed, got {other:?}"),
    };
    assert_eq!(observer.reserved(), (100, 100));
    // Break the ledger path after the reservation is held:
    // the commit's save fails.
    fs::remove_dir_all(&sub).unwrap();
    assert!(
        observer
            .commit(
                reservation.id,
                TokenUsage {
                    input: 100,
                    output: 0
                },
                &live
            )
            .is_err()
    );
    // The reservation is still held — its estimate still
    // counts — and no spend is recorded: a failed commit
    // changes nothing but degrading the observer.
    assert_eq!(observer.reserved(), (100, 100));
    assert_eq!(observer.spent_today(), (0, 0));
    // The observer is degraded: a retry refuses, like the
    // other mutating paths, and the hold stays.
    assert!(
        observer
            .commit(
                reservation.id,
                TokenUsage {
                    input: 100,
                    output: 0
                },
                &live
            )
            .is_err()
    );
    assert_eq!(observer.reserved(), (100, 100));
    assert_eq!(observer.spent_today(), (0, 0));
}

#[test]
fn commit_records_the_spend_when_the_reservation_expired() {
    let dir = tmpdir();
    let mut observer = observer_in(dir.path(), settings(1_000_000, 1_000_000_000));
    let dry = DryRun::new(false);
    let decision = observer
        .check(
            BudgetClient::Obs,
            "test-model",
            TokenUsage {
                input: 10,
                output: 0,
            },
        )
        .unwrap();
    let BudgetDecision::Proceed(reservation) = decision else {
        panic!("expected a reservation");
    };
    assert_eq!(observer.reserved(), (10, 10));
    // Age the reservation past the 1-hour lease, as a unit
    // that ran long would: the commit must record the spend
    // instead of erroring, and the batch continues.
    let aged = observer
        .reservations
        .iter_mut()
        .find(|r| r.id == reservation.id)
        .expect("reservation just granted");
    aged.created_secs = now_unix().saturating_sub(RESERVATION_TTL_SECS + 1);
    // The dispatcher passes the estimate as the actual spend.
    let cost = observer
        .commit(
            reservation.id,
            TokenUsage {
                input: 10,
                output: 0,
            },
            &dry,
        )
        .unwrap();
    assert_eq!(cost, 10);
    assert_eq!(observer.reserved(), (0, 0));
    assert_eq!(observer.spent_in_current_month(), (10, 10));
    assert!(observer.reservations.is_empty());
}

#[test]
fn prune_expired_reservations_uses_the_callers_instant() {
    let dir = tmpdir();
    let _clock = PinnedToday::pin();
    let mut observer = observer_in(dir.path(), settings(1_000_000, 1_000_000_000));
    let now = pinned_now().expect("clock pinned");
    // A hold granted TTL+1 seconds ago is expired at the
    // pinned now, but not yet one second earlier: the prune
    // must judge by the instant it is given, not by a clock
    // read of its own — with its own read it would drop the
    // hold on the first call.
    observer.reservations.push(Reservation {
        id: 1,
        client: BudgetClient::Obs,
        model: "test-model".to_string(),
        estimate: TokenUsage {
            input: 10,
            output: 0,
        },
        estimate_micros: 10,
        created_secs: now.saturating_sub(RESERVATION_TTL_SECS + 1),
    });
    observer.prune_expired_reservations(now.saturating_sub(2));
    assert_eq!(observer.reservations.len(), 1);
    observer.prune_expired_reservations(now);
    assert!(observer.reservations.is_empty());
}

#[test]
fn commit_at_the_exact_lease_boundary_takes_the_expired_path() {
    let dir = tmpdir();
    let _clock = PinnedToday::pin();
    let mut observer = observer_in(dir.path(), settings(1_000_000, 1_000_000_000));
    let dry = DryRun::new(false);
    let decision = observer
        .check(
            BudgetClient::Obs,
            "test-model",
            TokenUsage {
                input: 10,
                output: 0,
            },
        )
        .unwrap();
    let BudgetDecision::Proceed(reservation) = decision else {
        panic!("expected a reservation");
    };
    // Age the hold to exactly the lease: at the pinned now it
    // is expired, and the flag and the prune must agree on
    // that — the spend is recorded on the expired path and
    // the hold is gone.
    let now = pinned_now().expect("clock pinned");
    let aged = observer
        .reservations
        .iter_mut()
        .find(|r| r.id == reservation.id)
        .expect("reservation just granted");
    aged.created_secs = now.saturating_sub(RESERVATION_TTL_SECS);
    let cost = observer
        .commit(
            reservation.id,
            TokenUsage {
                input: 10,
                output: 0,
            },
            &dry,
        )
        .unwrap();
    assert_eq!(cost, 10);
    assert_eq!(observer.reserved(), (0, 0));
    assert_eq!(observer.spent_in_current_month(), (10, 10));
    assert!(observer.reservations.is_empty());
}

#[test]
fn commit_still_errors_for_a_reservation_that_never_existed() {
    let dir = tmpdir();
    let mut observer = observer_in(dir.path(), settings(1_000_000, 1_000_000_000));
    let dry = DryRun::new(false);
    let error = observer
        .commit(
            999,
            TokenUsage {
                input: 10,
                output: 0,
            },
            &dry,
        )
        .unwrap_err();
    assert_eq!(error.to_string(), "budget error: no such reservation: 999");
    assert_eq!(observer.spent_in_current_month(), (0, 0));
}

#[test]
fn commit_expired_reservation_logs_the_lease_expiry() {
    // The visibility half, pinned on the bytes: there is no
    // in-process stderr capture in std, so run the spend test
    // above in a child process — the test binary itself — and
    // assert its stderr carries the lease-expiry line. The child
    // runs exactly one test (--exact, qualified name) with
    // output uncaptured, so the line reaches its stderr.
    let out = crate::test_support::run_child_test(
        "observer::tests::commit_records_the_spend_when_the_reservation_expired",
    );
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.contains("budget reservation 1 expired"),
        "stderr was: {stderr}"
    );
    assert!(stderr.contains("(lease 3600s)"), "stderr was: {stderr}");
    assert!(
        stderr.contains("recorded 10 micro-dollars of spend for obs model test-model"),
        "stderr was: {stderr}"
    );
}

#[test]
fn commit_records_actual_spend_above_the_estimate() {
    let dir = tmpdir();
    let mut observer = observer_in(dir.path(), settings(1_000_000, 1_000_000_000));
    let dry = DryRun::new(false);
    let decision = observer
        .check(
            BudgetClient::Obs,
            "test-model",
            TokenUsage {
                input: 10,
                output: 0,
            },
        )
        .unwrap();
    let BudgetDecision::Proceed(reservation) = decision else {
        panic!("expected a reservation");
    };
    // The unit spent twice its estimate; the commit records
    // the actual spend, and the overshoot is logged.
    let cost = observer
        .commit(
            reservation.id,
            TokenUsage {
                input: 20,
                output: 0,
            },
            &dry,
        )
        .unwrap();
    assert_eq!(cost, 20);
    assert_eq!(observer.spent_in_current_month(), (20, 20));
}

#[test]
fn commit_estimate_records_the_configured_estimate() {
    // The unmetered path: no live executor reports usage yet,
    // so the commit records the configured action-unit
    // estimate as the spend — the observer owns that fallback,
    // not the caller.
    let dir = tmpdir();
    let mut s = settings(1_000_000, 1_000_000_000);
    s.action_unit_model = "test-model".to_string();
    s.action_unit_estimate_input_tokens = 20;
    s.action_unit_estimate_output_tokens = 10;
    let mut observer = observer_in(dir.path(), s);
    let dry = DryRun::new(false);
    let BudgetDecision::Proceed(reservation) = observer.check_action_unit().unwrap() else {
        panic!("expected a reservation");
    };
    let cost = observer.commit_estimate(reservation.id, &dry).unwrap();
    // 20 input tokens at 1 micro each + 10 output at 2 micros.
    assert_eq!(cost, 40);
    assert_eq!(observer.spent_this_month(), (30, 40));
}

#[test]
fn commit_overshoot_line_names_the_estimate_overrun() {
    // No in-process stderr capture in std: run the spend test
    // above in a child process — the test binary itself — and
    // assert its stderr carries the overshoot line.
    let out = crate::test_support::run_child_test(
        "observer::tests::commit_records_actual_spend_above_the_estimate",
    );
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.contains("budget overshoot on commit for reservation 1:"),
        "stderr was: {stderr}"
    );
    assert!(
        stderr.contains(
            "actual 20 tokens (20 micro-dollars) passed the reservation estimate of 10 tokens (10 micro-dollars)"
        ),
        "stderr was: {stderr}"
    );
    assert!(
        !stderr.contains("month token spend"),
        "stderr was: {stderr}"
    );
    assert!(
        !stderr.contains("month money spend"),
        "stderr was: {stderr}"
    );
}

#[test]
fn commit_records_spend_past_the_month_token_cap() {
    let dir = tmpdir();
    // Token cap 15: an estimate of 1 still fits the daily
    // allowance at check time, but the unit's actual 20
    // pushes the month to 20, past the cap.
    let mut observer = observer_in(dir.path(), settings(15, 1_000_000_000));
    let dry = DryRun::new(false);
    let decision = observer
        .check(
            BudgetClient::Obs,
            "test-model",
            TokenUsage {
                input: 1,
                output: 0,
            },
        )
        .unwrap();
    let BudgetDecision::Proceed(reservation) = decision else {
        panic!("expected a reservation");
    };
    let cost = observer
        .commit(
            reservation.id,
            TokenUsage {
                input: 20,
                output: 0,
            },
            &dry,
        )
        .unwrap();
    assert_eq!(cost, 20);
    assert_eq!(observer.spent_in_current_month(), (20, 20));
}

#[test]
fn commit_overshoot_line_names_the_month_token_overrun() {
    let out = crate::test_support::run_child_test(
        "observer::tests::commit_records_spend_past_the_month_token_cap",
    );
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.contains("budget overshoot on commit for reservation 1:"),
        "stderr was: {stderr}"
    );
    assert!(
        stderr.contains("month token spend 20 passed the cap of 15 tokens by 5"),
        "stderr was: {stderr}"
    );
}

#[test]
fn commit_logs_month_overshoot_across_a_month_boundary() {
    // The overshoot log reads the month spend from the
    // commit's captured today: pin at the last day of the
    // month near midnight with the month cap spent by the
    // commit, and arm the clock to tick half an hour on
    // every read, so the next midnight — a month boundary —
    // falls inside the commit, between its capture and the
    // log read: a re-read there would see February and hide
    // the month-overshoot line. The half-hour tick keeps the
    // reservation inside its lease, so the commit takes the
    // normal path, not the expired-lease one.
    let dir = tmpdir();
    let days = time::Date::from_calendar_date(2026, time::Month::January, 31)
        .unwrap()
        .to_julian_day() as i64
        - UNIX_EPOCH_JULIAN_DAY as i64;
    let instant = (days * 86_400 + 23 * 3600 + 45 * 60) as u64;
    let _clock = PinnedToday::pin_at_instant(instant);
    let mut observer = observer_in(dir.path(), settings(15, 1_000_000_000));
    let dry = DryRun::new(false);
    let decision = observer
        .check(
            BudgetClient::Obs,
            "test-model",
            TokenUsage {
                input: 1,
                output: 0,
            },
        )
        .unwrap();
    let BudgetDecision::Proceed(reservation) = decision else {
        panic!("expected a reservation");
    };
    let cost = {
        let _tick = PinnedTick::arm(1800);
        observer
            .commit(
                reservation.id,
                TokenUsage {
                    input: 20,
                    output: 0,
                },
                &dry,
            )
            .unwrap()
    };
    assert_eq!(cost, 20);
    // Re-pin at the commit's day: the tick moved the pin past
    // the boundary, and the spend must read back in January.
    let _clock = PinnedToday::pin_at((2026, 1, 31));
    assert_eq!(observer.spent_in_current_month(), (20, 20));
}

#[test]
fn commit_overshoot_line_survives_a_month_boundary_tick() {
    // No in-process stderr capture in std: run the spend test
    // above in a child process — the test binary itself — and
    // assert its stderr carries the month-overshoot line.
    let out = crate::test_support::run_child_test(
        "observer::tests::commit_logs_month_overshoot_across_a_month_boundary",
    );
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.contains("budget overshoot on commit for reservation 1:"),
        "stderr was: {stderr}"
    );
    assert!(
        stderr.contains("month token spend 20 passed the cap of 15 tokens by 5"),
        "stderr was: {stderr}"
    );
}

#[test]
fn commit_records_spend_past_the_month_money_cap() {
    let dir = tmpdir();
    // Money cap 15 micros: an estimate of 1 still fits the
    // daily allowance at check time, but the unit's actual 20
    // costs 20 micros, past the cap.
    let mut observer = observer_in(dir.path(), settings(1_000_000, 15));
    let dry = DryRun::new(false);
    let decision = observer
        .check(
            BudgetClient::Obs,
            "test-model",
            TokenUsage {
                input: 1,
                output: 0,
            },
        )
        .unwrap();
    let BudgetDecision::Proceed(reservation) = decision else {
        panic!("expected a reservation");
    };
    let cost = observer
        .commit(
            reservation.id,
            TokenUsage {
                input: 20,
                output: 0,
            },
            &dry,
        )
        .unwrap();
    assert_eq!(cost, 20);
    assert_eq!(observer.spent_in_current_month(), (20, 20));
}

#[test]
fn commit_overshoot_line_names_the_month_money_overrun() {
    let out = crate::test_support::run_child_test(
        "observer::tests::commit_records_spend_past_the_month_money_cap",
    );
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.contains("budget overshoot on commit for reservation 1:"),
        "stderr was: {stderr}"
    );
    assert!(
        stderr.contains("month money spend 20 passed the cap of 15 micro-dollars by 5"),
        "stderr was: {stderr}"
    );
}

#[test]
fn commit_within_estimate_and_cap_logs_nothing() {
    let dir = tmpdir();
    let mut observer = observer_in(dir.path(), settings(1_000_000, 1_000_000_000));
    let dry = DryRun::new(false);
    let decision = observer
        .check(
            BudgetClient::Obs,
            "test-model",
            TokenUsage {
                input: 10,
                output: 0,
            },
        )
        .unwrap();
    let BudgetDecision::Proceed(reservation) = decision else {
        panic!("expected a reservation");
    };
    let cost = observer
        .commit(
            reservation.id,
            TokenUsage {
                input: 10,
                output: 0,
            },
            &dry,
        )
        .unwrap();
    assert_eq!(cost, 10);
    assert_eq!(observer.spent_in_current_month(), (10, 10));
}

#[test]
fn commit_within_estimate_and_cap_logs_no_overshoot() {
    let out = crate::test_support::run_child_test(
        "observer::tests::commit_within_estimate_and_cap_logs_nothing",
    );
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(!stderr.contains("budget overshoot"), "stderr was: {stderr}");
}

#[test]
fn check_token_exhaustion_reason_names_the_overshoot() {
    let dir = tmpdir();
    let mut observer = observer_in(dir.path(), settings(15, u64::MAX / 2));
    let dry = DryRun::new(false);
    observer
        .record_spend(
            BudgetClient::Obs,
            "test-model",
            TokenUsage {
                input: 10,
                output: 0,
            },
            &dry,
        )
        .unwrap();
    let decision = observer
        .check(
            BudgetClient::Obs,
            "test-model",
            TokenUsage {
                input: 10,
                output: 0,
            },
        )
        .unwrap();
    let BudgetDecision::BudgetExhausted { reason } = decision else {
        panic!("expected BudgetExhausted, got {decision:?}");
    };
    assert!(
        reason.contains(
            "month token budget spent: 20 of 15 tokens accounted for (overshoot 5 tokens)"
        ),
        "reason was: {reason}"
    );
}

#[test]
fn check_money_exhaustion_reason_names_the_overshoot() {
    let dir = tmpdir();
    let mut observer = observer_in(dir.path(), settings(u64::MAX / 2, 15));
    let dry = DryRun::new(false);
    observer
        .record_spend(
            BudgetClient::Obs,
            "test-model",
            TokenUsage {
                input: 10,
                output: 0,
            },
            &dry,
        )
        .unwrap();
    let decision = observer
        .check(
            BudgetClient::Obs,
            "test-model",
            TokenUsage {
                input: 10,
                output: 0,
            },
        )
        .unwrap();
    let BudgetDecision::BudgetExhausted { reason } = decision else {
        panic!("expected BudgetExhausted, got {decision:?}");
    };
    assert!(
        reason.contains("month money budget spent: 20 of 15 micro-dollars accounted for (overshoot 5 micro-dollars)"),
        "reason was: {reason}"
    );
}

#[test]
fn expired_reservations_stop_counting_and_are_pruned() {
    let dir = tmpdir();
    let mut observer = observer_in(dir.path(), settings(1_000_000, 1_000_000_000));
    let dry = DryRun::new(false);
    let now = now_unix();
    // A hold granted over an hour ago: leaked, expired.
    observer.reservations.push(Reservation {
        id: 99,
        client: BudgetClient::Obs,
        model: "test-model".to_string(),
        estimate: TokenUsage {
            input: 40,
            output: 0,
        },
        estimate_micros: 40,
        created_secs: now - RESERVATION_TTL_SECS - 1,
    });
    // A live hold still counts; the expired one is pruned by
    // the check and no longer counted.
    let decision = observer
        .check(
            BudgetClient::Obs,
            "test-model",
            TokenUsage {
                input: 10,
                output: 0,
            },
        )
        .unwrap();
    let BudgetDecision::Proceed(live) = decision else {
        panic!("expected a reservation");
    };
    assert_eq!(observer.reserved(), (10, 10));
    assert_eq!(observer.reservations.len(), 1);
    assert_eq!(observer.reservations[0].id, live.id);
    // The expired hold is gone: committing it fails, the live
    // one still commits.
    assert!(
        observer
            .commit(
                99,
                TokenUsage {
                    input: 40,
                    output: 0,
                },
                &dry,
            )
            .is_err()
    );
    assert!(
        observer
            .commit(
                live.id,
                TokenUsage {
                    input: 10,
                    output: 0,
                },
                &dry,
            )
            .is_ok()
    );
}

#[test]
fn update_settings_reloads_caps_and_keeps_ledger_and_reservations() {
    let dir = tmpdir();
    let mut observer = observer_in(dir.path(), settings(1_000_000, 1_000_000_000));
    let dry = DryRun::new(false);
    observer
        .record_spend(
            BudgetClient::Obs,
            "test-model",
            TokenUsage {
                input: 100,
                output: 0,
            },
            &dry,
        )
        .unwrap();
    let decision = observer
        .check(
            BudgetClient::Obs,
            "test-model",
            TokenUsage {
                input: 50,
                output: 0,
            },
        )
        .unwrap();
    let BudgetDecision::Proceed(reservation) = decision else {
        panic!("expected a reservation");
    };
    // Tighten below spent + held: the next check refuses, the
    // ledger and the held reservation survive the reload.
    observer.update_settings(settings(120, 1_000_000_000));
    assert_eq!(observer.spent_in_current_month(), (100, 100));
    assert_eq!(observer.reserved(), (50, 50));
    let decision = observer
        .check(
            BudgetClient::Obs,
            "test-model",
            TokenUsage {
                input: 1,
                output: 0,
            },
        )
        .unwrap();
    assert!(matches!(decision, BudgetDecision::BudgetExhausted { .. }));
    // Loosen again: checks proceed, and the held reservation
    // still commits.
    observer.update_settings(settings(1_000_000, 1_000_000_000));
    let decision = observer
        .check(
            BudgetClient::Obs,
            "test-model",
            TokenUsage {
                input: 1,
                output: 0,
            },
        )
        .unwrap();
    assert!(matches!(decision, BudgetDecision::Proceed(_)));
    assert!(
        observer
            .commit(
                reservation.id,
                TokenUsage {
                    input: 50,
                    output: 0,
                },
                &dry,
            )
            .is_ok()
    );
    assert_eq!(observer.spent_in_current_month(), (150, 150));
}

#[test]
fn ledger_defaults_beside_the_queue_file() {
    let dir = tmpdir();
    let queue = dir.path().join("somewhere").join("queue.json");
    fs::create_dir_all(queue.parent().unwrap()).unwrap();
    let settings = ObserverSettings::default();
    assert_eq!(
        Observer::ledger_path(&settings, queue.to_str().unwrap()),
        queue.parent().unwrap().join("budget.json")
    );
    let configured = ObserverSettings {
        budget_file: "/tmp/elsewhere.json".to_string(),
        ..ObserverSettings::default()
    };
    assert_eq!(
        Observer::ledger_path(&configured, queue.to_str().unwrap()),
        PathBuf::from("/tmp/elsewhere.json")
    );
}

#[test]
fn live_with_unlimited_budget_refuses_to_act() {
    let dir = tmpdir();
    let observer = observer_in(dir.path(), ObserverSettings::default());
    assert!(observer.require_finite_for_live(true).is_err());
    // Report-only and dry-run may run unlimited.
    assert!(observer.require_finite_for_live(false).is_ok());
    // One finite cap is enough: the other dimension stays uncapped.
    let capped = ObserverSettings {
        token_cap: Some(1_000),
        ..ObserverSettings::default()
    };
    let observer = observer_in(dir.path(), capped);
    assert!(observer.require_finite_for_live(true).is_ok());
}

#[test]
fn per_client_spend_with_per_model_pricing() {
    let dir = tmpdir();
    let clock = PinnedToday::pin();
    let mut prices = BTreeMap::new();
    prices.insert(
        "cheap".to_string(),
        ModelPrice {
            input_per_million_micros: 100_000,
            output_per_million_micros: 200_000,
        },
    );
    prices.insert(
        "dear".to_string(),
        ModelPrice {
            input_per_million_micros: 5_000_000,
            output_per_million_micros: 15_000_000,
        },
    );
    let settings = ObserverSettings {
        token_cap: Some(u64::MAX / 2),
        money_cap_micros: Some(u64::MAX / 2),
        model_prices: prices,
        budget_file: String::new(),
        action_unit_model: String::new(),
        action_unit_estimate_input_tokens: 0,
        action_unit_estimate_output_tokens: 0,
        batch_per_package_estimate_input_tokens: 0,
        batch_per_package_estimate_output_tokens: 0,
    };
    let mut observer = observer_in(dir.path(), settings);
    let dry = DryRun::new(false);
    let cheap = observer
        .record_spend(
            BudgetClient::Obs,
            "cheap",
            TokenUsage {
                input: 1_000_000,
                output: 0,
            },
            &dry,
        )
        .unwrap();
    assert_eq!(cheap, 100_000);
    let dear = observer
        .record_spend(
            BudgetClient::GitHub,
            "dear",
            TokenUsage {
                input: 0,
                output: 1_000_000,
            },
            &dry,
        )
        .unwrap();
    assert_eq!(dear, 15_000_000);
    assert_eq!(observer.spent_today(), (2_000_000, 15_100_000));
    // The ledger keeps the clients apart.
    let (year, month, day) = clock.today();
    let day_spend = observer
        .ledger
        .days
        .get(&day_key_from_civil(year, month, day))
        .unwrap();
    assert_eq!(day_spend.clients["obs"].cost_micros, 100_000);
    assert_eq!(day_spend.clients["github"].cost_micros, 15_000_000);
}

#[test]
fn sub_micro_costs_carry_forward_instead_of_truncating() {
    // A cheap model: 100,000 micros per million input tokens, so
    // 5 input tokens cost half a micro-dollar — zero per record
    // without the carry.
    let dir = tmpdir();
    let queue = dir.path().join("queue.json");
    let mut prices = BTreeMap::new();
    prices.insert(
        "cheap".to_string(),
        ModelPrice {
            input_per_million_micros: 100_000,
            output_per_million_micros: 100_000,
        },
    );
    let settings = ObserverSettings {
        token_cap: Some(u64::MAX / 2),
        money_cap_micros: Some(u64::MAX / 2),
        model_prices: prices,
        budget_file: String::new(),
        action_unit_model: String::new(),
        action_unit_estimate_input_tokens: 0,
        action_unit_estimate_output_tokens: 0,
        batch_per_package_estimate_input_tokens: 0,
        batch_per_package_estimate_output_tokens: 0,
    };
    let dry = DryRun::new(false);
    let mut observer = Observer::initialize(&settings, queue.to_str().unwrap(), &dry).unwrap();
    let spend = TokenUsage {
        input: 5,
        output: 0,
    };
    let first = observer
        .record_spend(BudgetClient::Obs, "cheap", spend, &dry)
        .unwrap();
    assert_eq!(first, 0);
    assert_eq!(observer.spent_today(), (5, 0));
    // The half-micro survives a reload: the carry is ledger
    // state, not memory — the next record lands the whole micro.
    drop(observer);
    let mut observer = Observer::load(&settings, queue.to_str().unwrap(), &dry).unwrap();
    let second = observer
        .record_spend(BudgetClient::Obs, "cheap", spend, &dry)
        .unwrap();
    // The return is the recorded cost, carry folded in: a
    // recomputation without the carry would have read 0.
    assert_eq!(second, 1);
    assert_eq!(observer.spent_today(), (10, 1));
}

#[test]
fn sub_micro_carry_survives_the_day_boundary() {
    // A remainder left at midnight joins the next day's first
    // record: the carry lives on the ledger, not on a day's
    // entry, so it is not dropped with the old day.
    let dir = tmpdir();
    let clock = PinnedToday::pin();
    let queue = dir.path().join("queue.json");
    let mut prices = BTreeMap::new();
    prices.insert(
        "cheap".to_string(),
        ModelPrice {
            input_per_million_micros: 100_000,
            output_per_million_micros: 100_000,
        },
    );
    let settings = ObserverSettings {
        token_cap: Some(u64::MAX / 2),
        money_cap_micros: Some(u64::MAX / 2),
        model_prices: prices,
        budget_file: String::new(),
        action_unit_model: String::new(),
        action_unit_estimate_input_tokens: 0,
        action_unit_estimate_output_tokens: 0,
        batch_per_package_estimate_input_tokens: 0,
        batch_per_package_estimate_output_tokens: 0,
    };
    let dry = DryRun::new(false);
    // A ledger whose carry predates today: half a micro-dollar
    // left over from an earlier day's records, no entry today.
    let (year, month, _) = clock.today();
    let ledger = serde_json::json!({
        "version": BUDGET_LEDGER_VERSION,
        "month": month_key(year, month),
        "days": {},
        "carries": {"obs": 500_000},
    });
    let path = Observer::ledger_path(&settings, queue.to_str().unwrap());
    fs::write(&path, serde_json::to_string_pretty(&ledger).unwrap()).unwrap();
    let mut observer = Observer::load(&settings, queue.to_str().unwrap(), &dry).unwrap();
    let spend = TokenUsage {
        input: 5,
        output: 0,
    };
    let cost = observer
        .record_spend(BudgetClient::Obs, "cheap", spend, &dry)
        .unwrap();
    // Half a carried micro plus half a new micro: one whole
    // micro recorded, and the return agrees with the ledger.
    assert_eq!(cost, 1);
    assert_eq!(observer.spent_today(), (5, 1));
}

#[test]
fn unpriced_model_fails_closed() {
    let dir = tmpdir();
    let mut observer = observer_in(dir.path(), settings(300_000, 3_000_000_000));
    let dry = DryRun::new(false);
    let error = observer
        .record_spend(
            BudgetClient::Obs,
            "no-such-model",
            TokenUsage {
                input: 10,
                output: 0,
            },
            &dry,
        )
        .unwrap_err();
    assert!(error.0.contains("no price configured"));
    // Zero tokens need no price: the collectors' polls record here.
    assert_eq!(
        observer
            .record_spend(BudgetClient::Repology, "", TokenUsage::default(), &dry)
            .unwrap(),
        0
    );
}

#[test]
fn dry_run_records_in_memory_only() {
    let dir = tmpdir();
    let queue = dir.path().join("queue.json");
    let settings = settings(300_000, 3_000_000_000);
    let live = DryRun::new(false);
    let mut observer = Observer::initialize(&settings, queue.to_str().unwrap(), &live).unwrap();
    let dry = DryRun::new(true);
    observer
        .record_spend(
            BudgetClient::Obs,
            "test-model",
            TokenUsage {
                input: 50,
                output: 0,
            },
            &dry,
        )
        .unwrap();
    // In memory it counts; on disk the ledger is untouched.
    assert_eq!(observer.spent_today(), (50, 50));
    assert!(
        dry.plan()
            .iter()
            .any(|line| line.contains("would: write budget ledger"))
    );
    drop(observer);
    let reloaded = Observer::load(&settings, queue.to_str().unwrap(), &dry).unwrap();
    assert_eq!(reloaded.spent_today(), (0, 0));
}

#[test]
fn credential_sources_name_no_secrets() {
    for client in BudgetClient::all() {
        let source = client.credential_source();
        assert!(!source.is_empty());
        // A name or a file reference, never a value.
        assert!(!source.contains("password="));
    }
    assert_eq!(
        BudgetClient::Obs.credential_source(),
        "env:GEECTL_OBS_USERNAME/GEECTL_OBS_SSH_KEY"
    );
    assert_eq!(
        BudgetClient::Repology.credential_source(),
        "none (public API)"
    );
}

#[test]
fn settings_parse_from_config_text() {
    let cfg = load_config_text(
        "observer:\n  token_cap: 1000000\n  money_cap_micros: 5000000\n  budget_file: /tmp/budget.json\n  prices:\n    - test-model=1.00:2.00\n",
    )
    .unwrap();
    assert_eq!(cfg.observer.token_cap, Some(1_000_000));
    assert_eq!(cfg.observer.money_cap_micros, Some(5_000_000));
    assert_eq!(cfg.observer.budget_file, "/tmp/budget.json");
    assert_eq!(
        cfg.observer.model_prices["test-model"],
        ModelPrice {
            input_per_million_micros: 1_000_000,
            output_per_million_micros: 2_000_000,
        }
    );
}

#[test]
fn snapshot_reports_month_spend_caps_allowance_and_reservations() {
    // The status snapshot is the money control as the view
    // reads it: month spend against the caps, today against
    // the day's allowances, and the live reservations this
    // observer holds — all through the live-path methods, so
    // the view and the gate can never disagree about "spent".
    let dir = tmpdir();
    let clock = PinnedToday::pin();
    let dry = DryRun::new(false);
    let mut settings = settings(10_000_000, 50_000_000);
    settings.action_unit_model = "test-model".to_string();
    settings.action_unit_estimate_input_tokens = 100_000;
    settings.action_unit_estimate_output_tokens = 50_000;
    let mut observer = observer_in(dir.path(), settings);
    // One action unit's estimate at test-model's price
    // (1.00 in / 2.00 out per million): 100_000 input micros
    // + 100_000 output micros = 200_000 micros held.
    let decision = observer.check_action_unit().unwrap();
    assert!(matches!(decision, BudgetDecision::Proceed(_)));
    observer
        .record_spend(
            BudgetClient::Obs,
            "test-model",
            TokenUsage {
                input: 800_000,
                output: 400_000,
            },
            &dry,
        )
        .unwrap();
    let today = clock.today();
    let snapshot = observer.snapshot_at(now_unix());
    let (year, month, _) = today;
    assert_eq!(snapshot.month, month_key(year, month));
    // Recorded: 800_000 in (800_000 micros) + 400_000 out
    // (800_000 micros).
    assert_eq!(snapshot.spent_month, (1_200_000, 1_600_000));
    assert_eq!(snapshot.month_caps, (Some(10_000_000), Some(50_000_000)));
    assert_eq!(snapshot.spent_today, (1_200_000, 1_600_000));
    // The allowances are the remainder rule over the days left
    // in the month — pinned by the allowance tests, so here
    // the snapshot only has to carry the observer's own values.
    assert_eq!(
        snapshot.daily_allowances,
        (
            observer.daily_allowance_tokens_at(today),
            observer.daily_allowance_micros_at(today)
        )
    );
    // The reservation still held: 100_000 in + 50_000 out
    // tokens, 200_000 micros.
    assert_eq!(snapshot.reserved, (150_000, 200_000));
    // The pacing inputs are the remainder rule's inputs, not a
    // second computation: month budget remaining after this
    // month's spend, and the days remaining in the month.
    let days_left = days_in_month(year, month) - today.2 + 1;
    assert_eq!(
        snapshot.pacing,
        (
            Some(10_000_000 - 1_200_000),
            Some(50_000_000 - 1_600_000),
            days_left
        )
    );
}

#[test]
fn spent_in_current_month_reads_zero_for_a_stale_ledger_month() {
    // The public month-spend read is the guarded one: a ledger
    // whose month is stale reads zero, never last month's
    // spend. The raw sum still holds the stale spend (private)
    // — the guard is what zeroes it.
    let dir = tmpdir();
    let clock = PinnedToday::pin();
    let dry = DryRun::new(false);
    let mut settings = settings(10_000_000, 50_000_000);
    settings.action_unit_model = "test-model".to_string();
    let mut observer = observer_in(dir.path(), settings);
    observer
        .record_spend(
            BudgetClient::Obs,
            "test-model",
            TokenUsage {
                input: 100,
                output: 0,
            },
            &dry,
        )
        .unwrap();
    assert_eq!(observer.spent_in_current_month(), (100, 100));
    let today = clock.today();
    let (past_year, past_month) = if today.1 == 1 {
        (today.0 - 1, 12)
    } else {
        (today.0, today.1 - 1)
    };
    observer.ledger.month = month_key(past_year, past_month);
    assert_eq!(observer.spent_in_current_month(), (0, 0));
    assert_eq!(observer.spent_this_month(), (100, 100));
}

#[test]
fn load_readonly_never_writes_the_ledger() {
    // A status read must not persist a rollover: the file on
    // disk keeps the stale month after a read-only load, and
    // the in-memory observer still reads the current month.
    let dir = tmpdir();
    let clock = PinnedToday::pin();
    let queue = dir.path().join("queue.json");
    let settings = settings(100, 1_000_000_000);
    let (year, month, _) = clock.today();
    let (past_year, past_month) = if month == 1 {
        (year - 1, 12)
    } else {
        (year, month - 1)
    };
    let ledger = serde_json::json!({
        "version": BUDGET_LEDGER_VERSION,
        "month": month_key(past_year, past_month),
        "days": { "2000-01-01": { "clients": { "obs": { "input_tokens": 10, "output_tokens": 0, "cost_micros": 10 } } } },
        "carries": {},
    });
    let path = Observer::ledger_path(&settings, queue.to_str().unwrap());
    fs::write(&path, serde_json::to_string_pretty(&ledger).unwrap()).unwrap();
    let observer = Observer::load_readonly(&settings, queue.to_str().unwrap()).unwrap();
    // The in-memory rollover happened: current month, zero spend.
    assert_eq!(observer.month(), month_key(year, month));
    assert_eq!(observer.spent_in_current_month(), (0, 0));
    // ... but the file on disk is untouched.
    let on_disk: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(on_disk["month"], month_key(past_year, past_month));
    assert_eq!(
        on_disk["days"]["2000-01-01"]["clients"]["obs"]["input_tokens"],
        10
    );
}
#[test]
fn record_metered_actual_records_only_the_overshoot() {
    let (dir, mut observer) = observer_with_estimate(1000, 500);
    let _dir = dir;
    let cost = observer
        .record_metered_actual(
            "test-model",
            TokenUsage {
                input: 1500,
                output: 400,
            },
            &DryRun::new(false),
        )
        .unwrap();
    // Overshoot: 500 input tokens only (output under estimate).
    assert_eq!(cost, 500);
    assert_eq!(observer.spent_today(), (500, 500));
}

#[test]
fn record_metered_actual_under_estimate_records_nothing() {
    let (dir, mut observer) = observer_with_estimate(1000, 500);
    let _dir = dir;
    let cost = observer
        .record_metered_actual(
            "test-model",
            TokenUsage {
                input: 800,
                output: 100,
            },
            &DryRun::new(false),
        )
        .unwrap();
    assert_eq!(cost, 0);
    assert_eq!(observer.spent_today(), (0, 0));
}

#[test]
fn record_metered_actual_unpriced_model_errors() {
    let (dir, mut observer) = observer_with_estimate(1000, 500);
    let _dir = dir;
    let err = observer
        .record_metered_actual(
            "no-such-model",
            TokenUsage {
                input: 5000,
                output: 0,
            },
            &DryRun::new(false),
        )
        .unwrap_err();
    assert!(
        format!("{err:?}").contains("no price"),
        "unexpected error: {err:?}"
    );
}

#[test]
fn full_charge_set_allows_replay_and_retirement_without_eviction() {
    let (_dir, mut observer) = observer_with_estimate(0, 0);
    let dry = DryRun::new(false);
    observer.ledger.pending_charges = (0..MAX_PENDING_CHARGES).map(|i| i.to_string()).collect();
    observer.save(&dry).unwrap();
    let charge = |observer: &mut Observer, key| {
        observer.record_attributed_once(
            "foo",
            "build",
            "opencode",
            &observer.collection_pricing("test-model"),
            TokenSplit {
                input: 1,
                ..Default::default()
            },
            &dry,
            Some(key),
        )
    };
    assert!(charge(&mut observer, "new").is_err());
    assert_eq!(charge(&mut observer, "0").unwrap(), 0);
    observer.retire_charge("1", &dry).unwrap();
    assert_eq!(charge(&mut observer, "new").unwrap(), 1);
    assert_eq!(observer.ledger.pending_charges.len(), MAX_PENDING_CHARGES);
    assert_eq!(observer.spent_today(), (1, 1));
}

#[test]
fn shared_ledger_replays_only_unacknowledged_charges() {
    let dir = tmpdir();
    let dry = DryRun::new(false);
    let mut settings = settings(u64::MAX / 2, u64::MAX / 2);
    settings.action_unit_estimate_input_tokens = 1000;
    settings.action_unit_estimate_output_tokens = 500;
    let a = dir.path().join("a.json");
    let b = dir.path().join("b.json");
    let a = a.to_str().unwrap();
    let b = b.to_str().unwrap();
    let mut first = Observer::initialize(&settings, a, &dry).unwrap();
    let mut second = Observer::load(&settings, b, &dry).unwrap();
    let charge = |observer: &mut Observer, key| {
        observer
            .record_attributed_once(
                "foo",
                "build",
                "opencode",
                &observer.collection_pricing("test-model"),
                TokenSplit {
                    input: 1500,
                    output: 600,
                    ..Default::default()
                },
                &dry,
                Some(key),
            )
            .unwrap()
    };
    assert_eq!(charge(&mut first, "a"), 700);
    drop(first);
    assert_eq!(charge(&mut second, "b"), 700);
    let mut first = Observer::load(&settings, a, &dry).unwrap();
    assert_eq!(charge(&mut first, "a"), 0);
    assert_eq!(first.spent_today(), (1200, 1400));
    first.retire_charge("a", &dry).unwrap();
    assert_eq!(charge(&mut second, "b"), 0);
    second.retire_charge("b", &dry).unwrap();
    let ledger = Observer::load(&settings, a, &dry).unwrap();
    assert!(ledger.ledger.pending_charges.is_empty());
    assert_eq!(ledger.spent_today(), (1200, 1400));
}

#[test]
fn record_attributed_records_full_split_and_overshoot_only_spend() {
    // The collect path: the attribution row carries
    // the full metered split, while the ledger spend is only
    // the overshoot over the action-unit estimate — the two
    // deliberately do not agree.
    let (dir, mut observer) = observer_with_estimate(1000, 500);
    let _dir = dir;
    let cost = observer
        .record_attributed(
            "foo",
            "build",
            "opencode",
            "test-model",
            TokenSplit {
                input: 1500,
                output: 600,
                cache_read: 0,
                cache_write: 0,
            },
            &DryRun::new(false),
        )
        .unwrap();
    // Overshoot: 500 input @ $1.00 + 100 output @ $2.00.
    assert_eq!(cost, 700);
    assert_eq!(observer.spent_today(), (600, 700));
    let rows = observer.snapshot().attribution_today;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].package, "foo");
    assert_eq!(rows[0].step, "build");
    assert_eq!(rows[0].input, 1500);
    assert_eq!(rows[0].output, 600);
    // Full split priced: 1500 @ $1.00 + 600 @ $2.00.
    assert_eq!(rows[0].cost_micros, 2700);
}

#[test]
fn record_attributed_under_estimate_still_records_the_row() {
    // Zero overshoot still lands the row in the current
    // month: the collect path must not lose the metered use
    // just because it cost nothing extra.
    let (dir, mut observer) = observer_with_estimate(1000, 500);
    let _dir = dir;
    let cost = observer
        .record_attributed(
            "foo",
            "build",
            "opencode",
            "test-model",
            TokenSplit {
                input: 800,
                output: 100,
                cache_read: 20,
                cache_write: 5,
            },
            &DryRun::new(false),
        )
        .unwrap();
    assert_eq!(cost, 0);
    assert_eq!(observer.spent_today(), (0, 0));
    let rows = observer.snapshot().attribution_today;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].cache_read, 20);
    assert_eq!(rows[0].cache_write, 5);
    // Cache tokens price at the input price: 800 + 20 + 5
    // @ $1.00, 100 @ $2.00.
    assert_eq!(rows[0].cost_micros, 1025);
}

#[test]
fn reloaded_duplicates_update_first_row_and_snapshot_saturates_in_key_order() {
    let today = (2026, 1, 10);
    let _clock = PinnedToday::pin_at(today);
    let dir = tmpdir();
    let mut obs = observer_in(dir.path(), settings(u64::MAX, u64::MAX));
    let row = TokenAttribution {
        package: "pkg".into(),
        step: "build".into(),
        model: "test-model".into(),
        backend: "z".into(),
        input: 1,
        output: 1,
        cache_read: 1,
        cache_write: 1,
        cost_micros: 5,
        overflow: Some(false),
        overflow_unknown: false,
    };
    let mut other = row.clone();
    other.backend = "a".into();
    let mut max = row.clone();
    max.input = u64::MAX;
    max.output = u64::MAX;
    max.cache_read = u64::MAX;
    max.cache_write = u64::MAX;
    max.cost_micros = u64::MAX;
    let key = day_key_from_civil(2026, 1, 10);
    obs.ledger.days.entry(key.clone()).or_default().attribution =
        vec![row, other.clone(), max.clone()];
    let live = DryRun::new(false);
    obs.save(&live).unwrap();
    obs.reload_ledger().unwrap();
    let split = TokenSplit {
        input: 2,
        ..Default::default()
    };
    obs.record_attributed("pkg", "build", "z", "test-model", split, &live)
        .unwrap();
    obs.reload_ledger().unwrap();
    let rows = &obs.ledger.days[&key].attribution;
    assert_eq!(rows.len(), 3);
    assert_eq!((rows[0].input, rows[0].cost_micros), (3, 7));
    assert_eq!(rows[1], other);
    assert_eq!(rows[2], max);
    let snapshot = obs.snapshot();
    max.overflow = Some(true);
    assert_eq!(snapshot.attribution_today, vec![other, max]);
    assert_eq!(snapshot.attribution_month, snapshot.attribution_today);
}

#[test]
fn daily_counter_overflow_keeps_legacy_uncertainty_after_reload() {
    let today = (2026, 1, 6);
    let _clock = PinnedToday::pin_at(today);
    let dir = tmpdir();
    let mut obs = observer_in(dir.path(), settings(u64::MAX, u64::MAX));
    let live = DryRun::new(false);
    let legacy: TokenAttribution = serde_json::from_value(serde_json::json!({
        "package":"mixed", "step":"build", "model":"test-model", "backend":"z",
        "input":u64::MAX, "output":0, "cache_read":0, "cache_write":0, "cost_micros":1
    }))
    .unwrap();
    obs.ledger
        .days
        .entry("2026-01-06".into())
        .or_default()
        .attribution
        .push(legacy);
    obs.save(&live).unwrap();
    for _ in 0..2 {
        obs.record_attributed(
            "mixed",
            "build",
            "z",
            "test-model",
            TokenSplit {
                input: 1,
                ..Default::default()
            },
            &live,
        )
        .unwrap();
        obs.reload_ledger().unwrap();
        let snapshot = obs.snapshot();
        let totals = package_totals(&snapshot.attribution_today);
        assert_eq!(totals.overflow, ["mixed"]);
        assert!(totals.has_unknown);
        assert!(totals.exact.is_empty());
    }
}

#[test]
fn legacy_attribution_keeps_ambiguous_provenance_across_writes_and_merges() {
    let today = (2026, 1, 10);
    let _clock = PinnedToday::pin_at(today);
    let dir = tmpdir();
    let mut obs = observer_in(dir.path(), settings(u64::MAX, u64::MAX));
    let live = DryRun::new(false);
    let legacy: TokenAttribution = serde_json::from_value(serde_json::json!({
        "package":"old", "step":"build", "model":"test-model", "backend":"z",
        "input":u64::MAX, "cache_read":1, "cache_write":0, "output":0, "cost_micros":1
    }))
    .unwrap();
    let mut exact = legacy.clone();
    exact.package = "exact".into();
    exact.overflow = Some(false);
    let mut folded = legacy.clone();
    folded.package = "folded".into();
    folded.input -= 1;
    folded.cache_read = 2;
    let mut prior = legacy.clone();
    prior.input = 0;
    prior.cache_read = 0;
    prior.output = 1;
    assert_eq!(prior.overflow_status(), Some(false));
    obs.ledger
        .days
        .entry(day_key_from_civil(2026, 1, 9))
        .or_default()
        .attribution
        .push(prior);
    obs.ledger
        .days
        .entry(day_key_from_civil(2026, 1, 10))
        .or_default()
        .attribution = vec![legacy, exact, folded];
    obs.save(&live).unwrap();
    obs.reload_ledger().unwrap();
    obs.record_attributed(
        "old",
        "build",
        "z",
        "test-model",
        TokenSplit {
            output: 1,
            ..Default::default()
        },
        &live,
    )
    .unwrap();
    obs.reload_ledger().unwrap();
    let snapshot = obs.snapshot();
    for rows in [&snapshot.attribution_today, &snapshot.attribution_month] {
        let totals = package_totals(rows);
        assert_eq!(totals.unknown, ["folded", "old"]);
        assert!(totals.overflow.is_empty());
        assert_eq!(totals.exact.len(), 1);
        assert_eq!(totals.exact[0].package, "exact");
        assert_eq!(totals.exact[0].input, u64::MAX);
    }
}

#[test]
fn merging_independently_priced_rows_does_not_reprice_combined_input() {
    let mut first: TokenAttribution = serde_json::from_value(serde_json::json!({
        "package":"pkg", "step":"build", "model":"test-model", "backend":"z",
        "input":u64::MAX - 1, "cache_read":0, "cache_write":0, "output":0, "cost_micros":1
    }))
    .unwrap();
    let mut second = first.clone();
    second.input = 0;
    second.cache_read = 2;
    for marker in [None, Some(false)] {
        first.overflow = marker;
        second.overflow = marker;
        let merged = merge_attribution_rows([&first, &second]);
        let reloaded: TokenAttribution =
            serde_json::from_value(serde_json::to_value(&merged[0]).unwrap()).unwrap();
        assert_eq!(reloaded.overflow, Some(false));
        assert_eq!(package_totals([&reloaded]).exact[0].cost_micros, 2);
    }
}

#[test]
fn failed_collection_write_restores_spend_attribution_and_receipt() {
    let (_dir, mut obs) = observer_with_estimate(0, 0);
    let live = DryRun::new(false);
    let pricing = obs.collection_pricing("test-model");
    let split = TokenSplit {
        input: 17,
        ..Default::default()
    };
    obs.save(&live).unwrap();
    crate::atomic::FAIL_RENAME.set(Some(obs.ledger_path.clone()));
    assert!(
        obs.record_attributed_once("pkg", "build", "z", &pricing, split, &live, Some("run"))
            .is_err()
    );
    assert!(obs.degraded.is_some());
    assert_eq!(obs.spent_today(), (0, 0));
    assert!(obs.snapshot().attribution_today.is_empty());
    assert!(!obs.ledger.pending_charges.contains("run"));
    obs.reload_ledger().unwrap();
    assert_eq!(obs.spent_today(), (0, 0));
}

#[test]
fn failed_external_write_restores_prior_ledger() {
    let (_dir, mut obs) = observer_with_estimate(0, 0);
    let live = DryRun::new(false);
    let split = TokenSplit {
        input: 17,
        ..Default::default()
    };
    obs.record_external_metered("prior", "build", "z", "test-model", split, &live)
        .unwrap();
    let before = serde_json::to_value(&obs.ledger).unwrap();
    crate::atomic::FAIL_RENAME.set(Some(obs.ledger_path.clone()));
    assert!(
        obs.record_external_metered("pkg", "build", "z", "test-model", split, &live)
            .is_err()
    );
    assert!(obs.degraded.is_some());
    assert_eq!(serde_json::to_value(&obs.ledger).unwrap(), before);
}

#[test]
fn pricing_failure_does_not_publish_rollover() {
    let (_dir, mut obs) = observer_with_estimate(100, 0);
    let live = DryRun::new(false);
    let split = TokenSplit {
        input: 17,
        ..Default::default()
    };
    obs.record_external_metered("prior", "build", "z", "test-model", split, &live)
        .unwrap();
    obs.ledger.month = "2001-01".into();
    let before = serde_json::to_value(&obs.ledger).unwrap();
    assert!(
        obs.record_attributed("pkg", "build", "z", "missing", split, &live)
            .is_err()
    );
    assert_eq!(serde_json::to_value(&obs.ledger).unwrap(), before);
    assert!(
        obs.record_external_metered("pkg", "build", "z", "missing", split, &live)
            .is_err()
    );
    assert_eq!(serde_json::to_value(&obs.ledger).unwrap(), before);
    obs.save(&live).unwrap();
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&std::fs::read(&obs.ledger_path).unwrap())
            .unwrap(),
        before
    );
}

#[test]
fn rejected_metered_cost_keeps_overflow_evidence_without_charging_the_ledger() {
    let dir = tmpdir();
    let mut config = settings(u64::MAX, u64::MAX);
    config
        .model_prices
        .get_mut("test-model")
        .unwrap()
        .input_per_million_micros = 2_000_000;
    let mut obs = observer_in(dir.path(), config);
    let live = DryRun::new(false);
    let split = TokenSplit {
        input: u64::MAX,
        cache_read: 1,
        ..Default::default()
    };
    let small = TokenSplit {
        input: 1,
        ..Default::default()
    };
    obs.record_external_metered("ok", "build", "z", "test-model", small, &live)
        .unwrap();
    assert!(
        obs.record_external_metered("missing", "build", "z", "missing", split, &live)
            .is_err()
    );
    assert!(
        obs.record_external_metered("external", "build", "z", "test-model", split, &live)
            .unwrap_err()
            .0
            .contains("overflows")
    );
    assert!(
        obs.record_attributed("collect", "build", "z", "test-model", split, &live)
            .unwrap_err()
            .0
            .contains("overflows")
    );
    obs.reload_ledger().unwrap();
    assert_eq!(obs.spent_today(), (1, 2));
    let snapshot = obs.snapshot();
    for rows in [&snapshot.attribution_today, &snapshot.attribution_month] {
        let totals = package_totals(rows);
        assert_eq!(totals.overflow, ["collect", "external"]);
        assert_eq!(totals.exact.len(), 1);
        assert_eq!(totals.exact[0].package, "ok");
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0].cost_micros, u64::MAX);
    }
}

#[test]
fn attributed_cost_can_overflow_when_the_overshoot_fits() {
    let (_dir, mut obs) = observer_with_estimate(0, 1);
    let split = TokenSplit {
        output: u64::MAX / 2 + 1,
        ..Default::default()
    };
    let cost = obs
        .record_attributed(
            "pkg",
            "build",
            "z",
            "test-model",
            split,
            &DryRun::new(false),
        )
        .unwrap();
    assert_eq!(cost, u64::MAX - 1);
    obs.reload_ledger().unwrap();
    assert_eq!(obs.spent_today().1, cost);
    let snapshot = obs.snapshot();
    assert_eq!(
        package_totals(&snapshot.attribution_today).overflow,
        ["pkg"]
    );
}

#[test]
fn wide_metered_input_prices_the_full_split_when_the_charge_fits() {
    let dir = tmpdir();
    let mut config = settings(u64::MAX, u64::MAX);
    config
        .model_prices
        .get_mut("test-model")
        .unwrap()
        .input_per_million_micros = 500_000;
    let mut obs = observer_in(dir.path(), config);
    let split = TokenSplit {
        input: u64::MAX,
        cache_read: 1,
        cache_write: 1,
        output: 1,
    };
    let live = DryRun::new(false);
    let cost = obs
        .record_external_metered("pkg", "build", "z", "test-model", split, &live)
        .unwrap();
    assert_eq!(cost, (1_u64 << 63) + 2);
    obs.reload_ledger().unwrap();
    assert_eq!(obs.spent_today(), (u64::MAX, cost));
    assert_eq!(obs.ledger.carries[BudgetClient::Obs.name()], 500_000);
    let snapshot = obs.snapshot();
    let totals = package_totals(&snapshot.attribution_today);
    assert_eq!(totals.exact[0].cost_micros, cost);
    assert_eq!(totals.exact[0].input, u64::MAX);
    assert_eq!(totals.exact[0].cache_write, 1);
}

#[test]
fn wide_metered_input_subtracts_estimate_before_narrowing() {
    let (_dir, mut obs) = observer_with_estimate(1, 0);
    let split = TokenSplit {
        input: u64::MAX,
        cache_write: 1,
        ..Default::default()
    };
    let cost = obs
        .record_attributed(
            "pkg",
            "build",
            "z",
            "test-model",
            split,
            &DryRun::new(false),
        )
        .unwrap();
    assert_eq!(cost, u64::MAX);
    obs.reload_ledger().unwrap();
    assert_eq!(obs.spent_today(), (u64::MAX, u64::MAX));
    assert_eq!(
        package_totals(&obs.snapshot().attribution_today).overflow,
        ["pkg"]
    );
}

#[test]
fn wide_metered_input_rejects_unrepresentable_cost_before_accumulation() {
    let today = (2026, 1, 10);
    let _clock = PinnedToday::pin_at(today);
    let dir = tmpdir();
    let mut obs = observer_in(dir.path(), settings(u64::MAX, u64::MAX));
    let live = DryRun::new(false);
    let lossy = TokenSplit {
        input: u64::MAX,
        cache_read: 1,
        ..Default::default()
    };
    obs.ledger
        .carries
        .insert(BudgetClient::Obs.name().into(), 123_456);
    for result in [
        obs.record_external_metered("new", "build", "z", "test-model", lossy, &live),
        obs.record_attributed("collect", "build", "z", "test-model", lossy, &live),
    ] {
        assert!(result.unwrap_err().0.contains("overflows"));
    }
    obs.reload_ledger().unwrap();
    assert_eq!(obs.spent_today(), (0, 0));
    assert_eq!(obs.ledger.carries[BudgetClient::Obs.name()], 123_456);
    let snapshot = obs.snapshot();
    assert_eq!(snapshot.attribution_today[0].overflow, Some(true));
    assert_eq!(
        package_totals(&snapshot.attribution_month).overflow,
        ["collect", "new"]
    );

    let exact = TokenSplit {
        input: u64::MAX - 1,
        ..lossy
    };
    obs.record_attribution_inner_at(
        "exact",
        "build",
        "z",
        &obs.collection_pricing("test-model"),
        exact,
        today,
    )
    .unwrap();
    // A pre-existing zero-cost row isolates pricing loss from counter overflow.
    let existing = &mut obs
        .ledger
        .days
        .get_mut(&day_key_from_civil(2026, 1, 10))
        .unwrap()
        .attribution[0];
    existing.input = 0;
    existing.cache_read = 0;
    existing.cost_micros = 0;
    existing.overflow = Some(false);
    obs.record_attribution_inner_at(
        "new",
        "build",
        "z",
        &obs.collection_pricing("test-model"),
        lossy,
        today,
    )
    .unwrap();
    let snapshot = obs.snapshot();
    let PackageTotals {
        exact: totals,
        overflow,
        ..
    } = package_totals(&snapshot.attribution_today);
    assert_eq!(overflow, ["collect", "new"]);
    assert_eq!(totals.len(), 1);
    assert_eq!(
        (totals[0].package, totals[0].cost_micros),
        ("exact", u64::MAX)
    );
}

#[test]
fn daily_overflow_survives_reload_and_month_merge_distinguishes_exact_max() {
    let today = (2026, 1, 10);
    let _clock = PinnedToday::pin_at(today);
    let dir = tmpdir();
    let mut obs = observer_in(dir.path(), settings(u64::MAX, u64::MAX));
    let live = DryRun::new(false);
    let split = TokenSplit {
        input: 1,
        ..Default::default()
    };
    obs.record_attributed("pkg", "build", "z", "test-model", split, &live)
        .unwrap();
    let key = day_key_from_civil(2026, 1, 10);
    let row = &mut obs.ledger.days.get_mut(&key).unwrap().attribution[0];
    row.cost_micros = u64::MAX;
    let mut prior = row.clone();
    prior.cost_micros = 1;
    obs.ledger
        .days
        .entry(day_key_from_civil(2026, 1, 9))
        .or_default()
        .attribution
        .push(prior);
    obs.save(&live).unwrap();
    obs.reload_ledger().unwrap();
    let snapshot = obs.snapshot();
    assert_eq!(
        package_totals(&snapshot.attribution_today).exact[0].cost_micros,
        u64::MAX
    );
    assert_eq!(snapshot.attribution_month.len(), 1);
    assert_eq!(snapshot.attribution_month[0].overflow, Some(true));
    assert_eq!(
        package_totals(&snapshot.attribution_month).overflow,
        ["pkg"]
    );

    obs.record_attributed("pkg", "build", "z", "test-model", split, &live)
        .unwrap();
    obs.reload_ledger().unwrap();
    let snapshot = obs.snapshot();
    let daily = &snapshot.attribution_today[0];
    assert_eq!((daily.input, daily.cost_micros), (2, u64::MAX));
    assert_eq!(daily.overflow, Some(true));
    assert_eq!(
        package_totals(&snapshot.attribution_today).overflow,
        ["pkg"]
    );
}

#[test]
fn attribution_rows_merge_on_the_key() {
    // Same (package, step, model, backend) sums into one
    // row; a different step is a different row.
    let (dir, mut observer) = observer_with_estimate(1000, 500);
    let _dir = dir;
    let live = DryRun::new(false);
    let split = TokenSplit {
        input: 100,
        output: 50,
        cache_read: 0,
        cache_write: 0,
    };
    observer
        .record_attributed("foo", "build", "opencode", "test-model", split, &live)
        .unwrap();
    observer
        .record_attributed("foo", "build", "opencode", "test-model", split, &live)
        .unwrap();
    observer
        .record_attributed("foo", "gate", "opencode", "test-model", split, &live)
        .unwrap();
    let rows = observer.snapshot().attribution_today;
    assert_eq!(rows.len(), 2);
    let build = rows.iter().find(|row| row.step == "build").unwrap();
    assert_eq!(build.input, 200);
    assert_eq!(build.output, 100);
    let gate = rows.iter().find(|row| row.step == "gate").unwrap();
    assert_eq!(gate.input, 100);
}

#[test]
fn record_external_metered_records_the_full_split() {
    // The external watcher has no dispatch estimate,
    // so the full split is the ledger spend — and the row.
    let dir = tmpdir();
    let mut observer = observer_in(dir.path(), settings(u64::MAX / 2, u64::MAX / 2));
    let cost = observer
        .record_external_metered(
            "foo",
            "build",
            "opencode",
            "test-model",
            TokenSplit {
                input: 100,
                output: 50,
                cache_read: 20,
                cache_write: 5,
            },
            &DryRun::new(false),
        )
        .unwrap();
    assert_eq!(cost, 225);
    assert_eq!(observer.spent_today(), (175, 225));
    let rows = observer.snapshot().attribution_today;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].cost_micros, 225);
}

#[test]
fn attribution_needs_a_price_for_a_nonzero_split() {
    // An unpriced model errors instead of recording at
    // zero; a zero split costs zero and needs no price.
    let (dir, mut observer) = observer_with_estimate(1000, 500);
    let _dir = dir;
    let live = DryRun::new(false);
    let err = observer
        .record_attributed(
            "foo",
            "build",
            "opencode",
            "unpriced-model",
            TokenSplit {
                input: 10,
                output: 0,
                cache_read: 0,
                cache_write: 0,
            },
            &live,
        )
        .unwrap_err();
    assert!(
        format!("{err:?}").contains("no price"),
        "unexpected error: {err:?}"
    );
    assert_eq!(
        observer
            .record_attributed(
                "foo",
                "build",
                "opencode",
                "unpriced-model",
                TokenSplit::default(),
                &live,
            )
            .unwrap(),
        0
    );
    assert!(observer.snapshot().attribution_today.is_empty());
}

#[test]
fn attribution_month_is_empty_for_a_stale_ledger_month() {
    // Month rows merge the current month only: a ledger
    // whose month is stale reads empty for the month, like
    // the month spend, while today's rows still read.
    let (dir, mut observer) = observer_with_estimate(1000, 500);
    let _dir = dir;
    let _clock = PinnedToday::pin();
    observer
        .record_attributed(
            "foo",
            "build",
            "opencode",
            "test-model",
            TokenSplit {
                input: 100,
                output: 50,
                cache_read: 0,
                cache_write: 0,
            },
            &DryRun::new(false),
        )
        .unwrap();
    observer.ledger.month = "2020-01".to_string();
    let snapshot = observer.snapshot_at(now_unix());
    assert_eq!(snapshot.attribution_today.len(), 1);
    assert!(snapshot.attribution_month.is_empty());
}

#[test]
fn old_ledger_without_attribution_loads() {
    // Ledgers written before attribution landed carry no
    // `attribution` field: they load with empty rows, not an
    // error — a failed read must never be treated as zero,
    // but an absent field is an old ledger, not a failure.
    let dir = tmpdir();
    let clock = PinnedToday::pin();
    let queue = dir.path().join("queue.json");
    let settings = settings(100, 1_000_000_000);
    let (year, month, _) = clock.today();
    let ledger = serde_json::json!({
        "version": BUDGET_LEDGER_VERSION,
        "month": month_key(year, month),
        "days": { "2000-01-01": { "clients": { "obs": { "input_tokens": 10, "output_tokens": 0, "cost_micros": 10 } } } },
        "carries": {},
    });
    let path = Observer::ledger_path(&settings, queue.to_str().unwrap());
    fs::write(&path, serde_json::to_string_pretty(&ledger).unwrap()).unwrap();
    let observer = Observer::load_readonly(&settings, queue.to_str().unwrap()).unwrap();
    assert!(observer.snapshot().attribution_today.is_empty());
    assert!(observer.snapshot().attribution_month.is_empty());
}

fn observer_with_estimate(input: u64, output: u64) -> (crate::test_support::TestTempDir, Observer) {
    let mut s = settings(u64::MAX / 2, u64::MAX / 2);
    s.action_unit_estimate_input_tokens = input;
    s.action_unit_estimate_output_tokens = output;
    let dir = tmpdir();
    let observer = observer_in(dir.path(), s);
    (dir, observer)
}

#[test]
fn batch_estimate_scales_and_reserves_whole_or_not_at_all() {
    // Derived increment: members times the base estimate.
    let (_dir, mut observer) = observer_with_estimate(100, 10);
    observer.settings.action_unit_model = "test-model".to_string();
    assert_eq!(observer.batch_action_unit_estimate(1).input, 100);
    assert_eq!(observer.batch_action_unit_estimate(8).input, 800);
    assert_eq!(observer.batch_action_unit_estimate(8).output, 80);
    // Configured increment: base plus per-package.
    observer.settings.batch_per_package_estimate_input_tokens = 25;
    observer.settings.batch_per_package_estimate_output_tokens = 5;
    assert_eq!(observer.batch_action_unit_estimate(8).input, 275);
    assert_eq!(observer.batch_action_unit_estimate(8).output, 45);
    observer.settings.batch_per_package_estimate_input_tokens = 0;
    observer.settings.batch_per_package_estimate_output_tokens = 0;
    // Whole-or-not: a cap that fits a solo unit but not
    // the scaled batch refuses the batch whole. Pinned to
    // 2026-12-27, five days from month end, where the day
    // allowance is exactly the solo estimate (500 over 5
    // days): earlier in the month the solo unit itself
    // would throttle on the day allowance.
    let _clock = PinnedToday::pin_at((2026, 12, 27));
    let dir = tmpdir();
    let mut cfg = settings(500, u64::MAX / 2);
    cfg.action_unit_model = "test-model".to_string();
    cfg.action_unit_estimate_input_tokens = 100;
    cfg.action_unit_estimate_output_tokens = 0;
    let mut capped = observer_in(dir.path(), cfg);
    match capped.check_batch_action_unit(8).unwrap() {
        BudgetDecision::Proceed(_) => panic!("scaled batch must not fit a 500 cap"),
        BudgetDecision::Throttled { .. } | BudgetDecision::BudgetExhausted { .. } => {}
    }
    // The solo unit still fits the same cap.
    match capped.check_action_unit().unwrap() {
        BudgetDecision::Proceed(reservation) => {
            capped.release(reservation.id);
        }
        other => panic!("solo unit fits: {other:?}"),
    }
    // Portions across cycles sum to the scaled estimate
    // exactly once: first member base, rest increment.
    let mut total = 0u64;
    for charged in 0..8 {
        total += observer.batch_estimate_portion(charged, 1).input;
    }
    assert_eq!(total, observer.batch_action_unit_estimate(8).input);
    assert_eq!(
        observer.batch_estimate_portion(0, 3).input + observer.batch_estimate_portion(3, 5).input,
        observer.batch_action_unit_estimate(8).input
    );
    assert_eq!(observer.batch_estimate_portion(8, 0).input, 0);
    // Commit records the scaled reservation spend.
    match observer.check_batch_action_unit(3).unwrap() {
        BudgetDecision::Proceed(reservation) => {
            let before = observer.snapshot().spent_today.0;
            observer
                .commit_estimate(reservation.id, &DryRun::new(false))
                .unwrap();
            let after = observer.snapshot().spent_today.0;
            assert_eq!(after - before, 330);
        }
        other => panic!("batch reservation proceeds: {other:?}"),
    }
}
