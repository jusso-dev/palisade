use jiff::civil;
use jiff::tz::TimeZone;
use proptest::prelude::*;

use super::*;
use crate::scope::facts::TrustedTime;
use crate::scope::model::{Date, DateRange, TimeOfDay, Weekday as W, Window};

const WEEK: [W; 7] = [W::Mon, W::Tue, W::Wed, W::Thu, W::Fri, W::Sat, W::Sun];

fn tz(name: &str) -> TimeZone {
    TimeZone::get(name).unwrap()
}
fn utc() -> TimeZone {
    TimeZone::UTC
}
fn t(s: &str) -> TimeOfDay {
    s.parse().unwrap()
}
fn d(s: &str) -> Date {
    s.parse().unwrap()
}
fn win(days: &[W], start: &str, end: &str) -> Window {
    Window {
        days: days.to_vec(),
        start: t(start),
        end: Some(t(end)),
        duration_mins: None,
    }
}
fn compile(windows: Vec<Window>) -> CompiledSchedule {
    CompiledSchedule::compile(
        &Schedule {
            windows,
            ..Schedule::default()
        },
        TimeZoneBasis::Utc,
    )
}
fn as_utc(dt: civil::DateTime) -> i64 {
    TimeZone::UTC
        .to_ambiguous_timestamp(dt)
        .unambiguous()
        .unwrap()
        .as_second()
}
fn local(tz: &TimeZone, t: i64) -> civil::DateTime {
    tz.to_datetime(jiff::Timestamp::from_second(t).unwrap())
}
fn occurrences(tz: &TimeZone, y: i16, mo: i8, day: i8, h: i8, mi: i8) -> Vec<i64> {
    let want = civil::date(y, mo, day).at(h, mi, 0, 0);
    let base = as_utc(want);
    (-1560..=1560)
        .map(|m| base + m * 60)
        .filter(|&t| local(tz, t) == want)
        .collect()
}
fn instant(tz: &TimeZone, y: i16, mo: i8, day: i8, h: i8, mi: i8) -> i64 {
    occurrences(tz, y, mo, day, h, mi)[0]
}
fn active(s: &CompiledSchedule, tz: &TimeZone, at: i64) -> bool {
    s.is_active(at, tz).unwrap()
}
fn facts(time: Option<TrustedTime>, device: Option<&str>, session: Option<&str>) -> ScopeFacts {
    ScopeFacts {
        time,
        device_time_zone: device.map(str::to_owned),
        session_time_zone: session.map(str::to_owned),
        ..ScopeFacts::default()
    }
}

#[test]
fn boundaries_wrap_durations_dst_and_fractional_offsets() {
    let (u, syd, ny) = (utc(), tz("Australia/Sydney"), tz("America/New_York"));

    // Boundaries, midnight wrap, full-day, 24:00, and multi-day duration
    let s = compile(vec![win(&WEEK, "09:00", "17:00")]);
    let (start, end) = (
        instant(&u, 2026, 3, 2, 9, 0),
        instant(&u, 2026, 3, 2, 17, 0),
    );
    assert!(
        !active(&s, &u, start - 1)
            && active(&s, &u, start)
            && active(&s, &u, end - 1)
            && !active(&s, &u, end)
    );

    let wrap = compile(vec![win(&[W::Fri], "22:00", "06:00")]);
    for (day, h, m, exp) in [
        (6, 5, 59, false),
        (6, 22, 0, true),
        (7, 0, 0, true),
        (7, 5, 59, true),
        (7, 6, 0, false),
    ] {
        assert_eq!(active(&wrap, &u, instant(&u, 2026, 3, day, h, m)), exp);
    }
    let full = compile(vec![win(&[W::Mon], "08:00", "08:00")]);
    assert!(
        active(&full, &u, instant(&u, 2026, 3, 3, 7, 59))
            && !active(&full, &u, instant(&u, 2026, 3, 3, 8, 0))
    );
    let eve = compile(vec![win(&[W::Mon], "18:00", "24:00")]);
    assert!(
        active(&eve, &u, instant(&u, 2026, 3, 2, 23, 59))
            && !active(&eve, &u, instant(&u, 2026, 3, 3, 0, 0))
    );
    let dur = compile(vec![Window {
        days: vec![W::Sun],
        start: t("20:00"),
        end: None,
        duration_mins: Some(36 * 60),
    }]);
    assert!(
        active(&dur, &u, instant(&u, 2026, 3, 9, 12, 0))
            && active(&dur, &u, instant(&u, 2026, 3, 10, 7, 59))
            && !active(&dur, &u, instant(&u, 2026, 3, 10, 8, 0))
    );

    // Sydney fall-back (2026-04-05) & ambiguous first occurrence
    let fall = compile(vec![win(&WEEK, "01:00", "04:00")]);
    let (s0, e0) = (
        instant(&syd, 2026, 4, 5, 1, 0),
        instant(&syd, 2026, 4, 5, 4, 0),
    );
    let both = occurrences(&syd, 2026, 4, 5, 2, 30);
    assert_eq!((e0 - s0, both.len()), (4 * 3600, 2));
    assert!(
        active(&fall, &syd, s0)
            && active(&fall, &syd, both[1])
            && active(&fall, &syd, e0 - 1)
            && !active(&fall, &syd, e0)
    );
    let (starts, ends) = (
        compile(vec![win(&[W::Sun], "02:30", "05:00")]),
        compile(vec![win(&[W::Sun], "00:00", "02:30")]),
    );
    assert!(!active(&starts, &syd, both[0] - 1) && active(&starts, &syd, both[0]));
    assert!(
        active(&ends, &syd, both[0] - 1)
            && !active(&ends, &syd, both[0])
            && !active(&ends, &syd, both[0] + 3600)
    );

    // Sydney spring-forward (2026-10-04)
    let spring = compile(vec![win(&[W::Sun], "02:30", "06:00")]);
    assert!(occurrences(&syd, 2026, 10, 4, 2, 30).is_empty());
    let (t3, t330) = (
        instant(&syd, 2026, 10, 4, 3, 0),
        instant(&syd, 2026, 10, 4, 3, 30),
    );
    assert!(
        !active(&spring, &syd, t3)
            && !active(&spring, &syd, t330 - 1)
            && active(&spring, &syd, t330)
    );
    let over = compile(vec![win(&[W::Sun], "01:00", "04:00")]);
    let (s1, e1) = (
        instant(&syd, 2026, 10, 4, 1, 0),
        instant(&syd, 2026, 10, 4, 4, 0),
    );
    assert_eq!(e1 - s1, 2 * 3600);
    assert!(active(&over, &syd, e1 - 1) && !active(&over, &syd, e1));

    // New York spring-forward (2026-03-08) & fall-back (2026-11-01)
    let ny_gap = compile(vec![win(&WEEK, "02:15", "02:45")]);
    assert!(
        active(&ny_gap, &ny, instant(&ny, 2026, 3, 8, 3, 15))
            && !active(&ny_gap, &ny, instant(&ny, 2026, 3, 8, 3, 45))
    );
    let ny_late = compile(vec![win(&WEEK, "01:30", "03:00")]);
    let ny_first = instant(&ny, 2026, 11, 1, 1, 30);
    assert!(active(&ny_late, &ny, ny_first) && active(&ny_late, &ny, ny_first + 3600));
    assert_eq!(
        instant(&ny, 2026, 11, 1, 3, 0) - ny_first,
        2 * 3600 + 30 * 60
    );

    // Fractional offsets + Lord Howe 30-min DST
    for name in [
        "Australia/Adelaide",
        "Asia/Kathmandu",
        "Asia/Kolkata",
        "Australia/Lord_Howe",
    ] {
        let z = tz(name);
        let st = instant(&z, 2026, 7, 1, 9, 0);
        assert!(!active(&s, &z, st - 1) && active(&s, &z, st), "{name}");
        assert!(
            active(&s, &z, instant(&z, 2026, 7, 1, 16, 59))
                && !active(&s, &z, instant(&z, 2026, 7, 1, 17, 0)),
            "{name}"
        );
    }
    assert_eq!(
        instant(&tz("Asia/Kathmandu"), 2026, 7, 1, 9, 0),
        instant(&u, 2026, 7, 1, 3, 15)
    );
    let (lh, lh_gap) = (
        tz("Australia/Lord_Howe"),
        compile(vec![win(&[W::Sun], "02:10", "05:00")]),
    );
    let moved = instant(&lh, 2026, 10, 4, 2, 40);
    assert!(!active(&lh_gap, &lh, moved - 1) && active(&lh_gap, &lh, moved));
}

#[test]
fn dates_holidays_closes_at_bases_clock_trust_and_parsing() {
    let (u, syd, ny) = (utc(), tz("Australia/Sydney"), tz("America/New_York"));
    let dec = CompiledSchedule::compile(
        &Schedule {
            windows: vec![win(&WEEK, "08:00", "18:00")],
            dates: vec![DateRange {
                from: d("2026-12-01"),
                to: Some(d("2026-12-31")),
            }],
            except_dates: vec![DateRange {
                from: d("2026-12-25"),
                to: Some(d("2026-12-26")),
            }],
            ..Schedule::default()
        },
        TimeZoneBasis::DeviceLocal,
    );
    for (y, mo, day, h, m, exp) in [
        (2026, 12, 24, 9, 0, true),
        (2026, 12, 25, 9, 0, false),
        (2026, 12, 26, 9, 0, false),
        (2026, 12, 31, 17, 59, true),
        (2027, 1, 4, 9, 0, false),
        (2026, 11, 30, 9, 0, false),
    ] {
        assert_eq!(active(&dec, &syd, instant(&syd, y, mo, day, h, m)), exp);
    }
    let xmas_syd = instant(&syd, 2026, 12, 25, 9, 0);
    assert!(!active(&dec, &syd, xmas_syd) && active(&compile(vec![]), &ny, xmas_syd));

    // Holiday cuts wrapping window + closes_at over merged windows
    let hol = CompiledSchedule::compile(
        &Schedule {
            windows: vec![win(&WEEK, "20:00", "04:00")],
            except_dates: vec![DateRange {
                from: d("2026-12-25"),
                to: None,
            }],
            ..Schedule::default()
        },
        TimeZoneBasis::Utc,
    );
    assert!(
        active(&hol, &u, instant(&u, 2026, 12, 24, 23, 59))
            && !active(&hol, &u, instant(&u, 2026, 12, 25, 0, 0))
    );
    assert_eq!(
        hol.closes_at(instant(&u, 2026, 12, 24, 21, 0), &u),
        Some(instant(&u, 2026, 12, 25, 0, 0))
    );

    let merged = compile(vec![
        win(&WEEK, "09:00", "12:00"),
        win(&WEEK, "11:00", "14:00"),
        win(&WEEK, "14:00", "15:00"),
    ]);
    let at = instant(&u, 2026, 3, 2, 9, 30);
    assert_eq!(
        merged.closes_at(at, &u),
        Some(instant(&u, 2026, 3, 2, 15, 0))
    );
    assert_eq!(
        (
            merged.closes_at(instant(&u, 2026, 3, 2, 16, 0), &u),
            compile(vec![]).closes_at(at, &u)
        ),
        (None, None)
    );

    // Time-zone bases, fallback, inheritance, untrusted clocks, unknown zones
    let by_basis = |b| {
        CompiledSchedule::compile(
            &Schedule {
                timezone_basis: Some(b),
                windows: vec![win(&WEEK, "09:00", "17:00")],
                ..Schedule::default()
            },
            TimeZoneBasis::DeviceLocal,
        )
    };
    let time = Some(TrustedTime {
        unix_secs: instant(&syd, 2026, 7, 1, 10, 0),
        trusted: true,
    });
    let f = facts(time, Some("Australia/Sydney"), Some("America/New_York"));
    assert_eq!(
        by_basis(TimeZoneBasis::DeviceLocal)
            .eval(&f, true, Bias::Permissive)
            .0,
        Tri::Match
    );
    assert_eq!(
        by_basis(TimeZoneBasis::Utc)
            .eval(&f, true, Bias::Permissive)
            .0,
        Tri::NoMatch
    );
    assert_eq!(
        by_basis(TimeZoneBasis::UserLocal)
            .eval(&f, true, Bias::Permissive)
            .0,
        Tri::NoMatch
    );
    let (r, notes) = by_basis(TimeZoneBasis::UserLocal).eval(
        &facts(time, Some("Australia/Sydney"), None),
        true,
        Bias::Permissive,
    );
    assert!(r == Tri::Match && notes.contains(ScopeNote::TimezoneFallback));
    let biz = compile(vec![win(&WEEK, "09:00", "17:00")]);
    assert_eq!(biz.eval(&f, true, Bias::Permissive).0, Tri::NoMatch);

    let inside = instant(&u, 2026, 3, 2, 10, 0);
    for uf in [
        facts(
            Some(TrustedTime {
                unix_secs: inside,
                trusted: false,
            }),
            None,
            None,
        ),
        facts(None, None, None),
    ] {
        let (a, notes) = biz.eval(&uf, true, Bias::Permissive);
        assert!(a == Tri::NoMatch && notes.contains(ScopeNote::ClockUntrusted));
        assert_eq!(biz.eval(&uf, true, Bias::Restrictive).0, Tri::Match);
        assert_eq!(
            (
                biz.eval(&uf, false, Bias::Permissive).0,
                biz.eval(&uf, false, Bias::Restrictive).0
            ),
            (Tri::Match, Tri::NoMatch)
        );
    }
    let dev = CompiledSchedule::compile(
        &Schedule {
            windows: vec![win(&WEEK, "09:00", "17:00")],
            ..Schedule::default()
        },
        TimeZoneBasis::DeviceLocal,
    );
    let ok = Some(TrustedTime {
        unix_secs: inside,
        trusted: true,
    });
    for z in [None, Some("Mars/Olympus_Mons")] {
        let (r, notes) = dev.eval(&facts(ok, z, None), true, Bias::Permissive);
        assert!(r == Tri::NoMatch && notes.contains(ScopeNote::ClockUntrusted));
    }

    for bad in ["9:00", "09:60", "24:01", "25:00", "0900", "09:00 ", "ab:cd"] {
        assert!(bad.parse::<TimeOfDay>().is_err(), "{bad}");
    }
    assert_eq!(t("24:00").minutes(), 1440);
    for bad in [
        "2026-02-30",
        "2026-13-01",
        "26-01-01",
        "2026/01/01",
        "2026-1-01",
    ] {
        assert!(bad.parse::<Date>().is_err(), "{bad}");
    }
}

fn reference(windows: &[(u8, u16, u16)], at: i64, tz: &TimeZone) -> bool {
    let today = local(tz, at).date();
    windows.iter().any(|&(days, start, end)| {
        (-1i32..=8).any(|back| {
            let day = today.checked_sub(jiff::Span::new().days(back)).unwrap();
            if days & (1 << (Weekday::of(day) as u8)) == 0 {
                return false;
            }
            let end_day = if end <= start {
                day.tomorrow().unwrap()
            } else {
                day
            };
            compatible(day, start, tz) <= at && at < compatible(end_day, end, tz)
        })
    })
}

fn compatible(day: civil::Date, minutes: u16, tz: &TimeZone) -> i64 {
    let (h, m) = (
        i8::try_from(minutes / 60).unwrap(),
        i8::try_from(minutes % 60).unwrap(),
    );
    if let Some(&first) = occurrences(tz, day.year(), day.month(), day.day(), h, m).first() {
        return first;
    }
    let wanted = day.at(h, m, 0, 0);
    let naive = as_utc(wanted);
    let before = (0..1560)
        .map(|k| naive - 1560 * 60 + k * 60)
        .rfind(|&t| local(tz, t) < wanted)
        .unwrap();
    naive - (as_utc(local(tz, before)) - before)
}

fn zone() -> impl Strategy<Value = TimeZone> {
    proptest::sample::select(vec![
        "UTC",
        "Australia/Sydney",
        "America/New_York",
        "Australia/Adelaide",
        "Asia/Kathmandu",
        "Australia/Lord_Howe",
        "Europe/London",
        "America/Santiago",
    ])
    .prop_map(tz)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn windows_agree_with_the_reference(
        tz in zone(),
        raw in proptest::collection::vec((1u8..128, 0u16..1440, 0u16..1440), 1..4),
        offset in 0i64..(366 * 1440),
    ) {
        let windows = raw.iter().map(|&(days, start, end)| Window {
            days: WEEK.iter().copied().filter(|d| days & (1 << (*d as u8)) != 0).collect(),
            start: TimeOfDay::from_minutes(start).unwrap(),
            end: Some(TimeOfDay::from_minutes(end).unwrap()),
            duration_mins: None,
        }).collect();
        let at = instant(&utc(), 2026, 1, 1, 0, 0) + offset * 60;
        prop_assert_eq!(active(&compile(windows), &tz, at), reference(&raw, at, &tz));
    }

    #[test]
    fn closes_at_is_the_first_inactive_instant(tz in zone(), start in 0u16..1440, len in 1u32..2000, offset in 0i64..(366 * 1440)) {
        let s = compile(vec![Window {
            days: WEEK.to_vec(), start: TimeOfDay::from_minutes(start).unwrap(),
            end: None, duration_mins: Some(len),
        }]);
        let at = instant(&utc(), 2026, 1, 1, 0, 0) + offset * 60;
        if let Some(close) = s.closes_at(at, &tz) {
            prop_assert!(close > at && !active(&s, &tz, close) && active(&s, &tz, close - 1) && active(&s, &tz, at + (close - at) / 2));
        }
    }

    #[test]
    fn times_and_dates_round_trip(m in 0u16..=1440, days in 0i32..2_900_000) {
        let time = TimeOfDay::from_minutes(m).unwrap();
        prop_assert_eq!(time.to_string().parse::<TimeOfDay>().unwrap(), time);
        if let Ok(date) = civil::date(1, 1, 1).checked_add(jiff::Span::new().days(days)) {
            let date = Date(date);
            prop_assert_eq!(date.to_string().parse::<Date>().unwrap(), date);
        }
    }
}
