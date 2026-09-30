//! Timestamps as registries write them (RFC 3339), as Unix seconds. The delay
//! rule compares a publish time with "now", and "now" is always passed in as
//! a value (ADR-0004), so nothing here reads a clock.

/// Days from 1970-01-01 to the given civil date (proleptic Gregorian), after
/// Howard Hinnant's `days_from_civil`.
#[mvl::total]
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 {
        year.saturating_sub(1)
    } else {
        year
    };
    let era = year.div_euclid(400);
    let year_of_era = year.rem_euclid(400);
    let month_index = month.saturating_add(9).rem_euclid(12);
    let day_of_year = month_index
        .saturating_mul(153)
        .saturating_add(2)
        .div_euclid(5)
        .saturating_add(day)
        .saturating_sub(1);
    let day_of_era = year_of_era
        .saturating_mul(365)
        .saturating_add(year_of_era.div_euclid(4))
        .saturating_sub(year_of_era.div_euclid(100))
        .saturating_add(day_of_year);
    era.saturating_mul(146_097)
        .saturating_add(day_of_era)
        .saturating_sub(719_468)
}

/// Seconds since the Unix epoch of an RFC 3339 timestamp such as
/// `2020-10-06T18:44:12Z`, `2026-09-29T20:00:00.123Z` or
/// `2026-09-29T22:00:00+02:00`. `None` for anything else, including a
/// month, day or time out of range.
#[mvl::total]
pub fn parse_rfc3339(text: &str) -> Option<i64> {
    let (date, rest) = text.split_once(['T', 't', ' '])?;
    let mut d = date.split('-');
    let year: i64 = d
        .next()?
        .parse()
        .ok()
        .filter(|y| ![date.len() == 10, (1970..=9999).contains(y)].contains(&false))?;
    let month: i64 = d.next()?.parse().ok()?;
    let day: i64 = d.next()?.parse().ok()?;
    let bad_date = [
        d.next().is_some(),
        !(1..=12).contains(&month),
        !(1..=days_in_month(year, month)).contains(&day),
    ];
    if bad_date.contains(&true) {
        return None;
    }
    // The time of day, then an offset: `Z`, or `+HH:MM` / `-HH:MM`.
    let split = rest.find(['Z', 'z', '+', '-'])?;
    let (clock, zone) = rest.split_at(split);
    let clock = clock.split_once('.').map_or(clock, |(whole, fraction)| {
        if ![
            fraction.chars().all(|c| c.is_ascii_digit()),
            !fraction.is_empty(),
        ]
        .contains(&false)
        {
            whole
        } else {
            ""
        }
    });
    let mut t = clock.split(':');
    let hour: i64 = t.next()?.parse().ok()?;
    let minute: i64 = t.next()?.parse().ok()?;
    let second: i64 = t.next()?.parse().ok()?;
    let bad_time = [
        t.next().is_some(),
        hour > 23,
        minute > 59,
        second > 60,
        clock.len() != 8,
    ];
    if bad_time.contains(&true) {
        return None;
    }
    let offset = match zone {
        "Z" | "z" => 0,
        _ => {
            let sign: i64 = if zone.starts_with('-') { -1 } else { 1 };
            let (h, m) = zone.get(1..)?.split_once(':')?;
            if [h.len() != 2, m.len() != 2].contains(&true) {
                return None;
            }
            let (h, m): (i64, i64) = (h.parse().ok()?, m.parse().ok()?);
            if [h > 23, m > 59].contains(&true) {
                return None;
            }
            sign.saturating_mul(h.saturating_mul(3600).saturating_add(m.saturating_mul(60)))
        }
    };
    let seconds = days_from_civil(year, month, day)
        .saturating_mul(86_400)
        .saturating_add(hour.saturating_mul(3600))
        .saturating_add(minute.saturating_mul(60))
        .saturating_add(second);
    Some(seconds.saturating_sub(offset))
}

/// The civil date of a day number counted from 1970-01-01, after Howard
/// Hinnant's `civil_from_days`: the inverse of `days_from_civil`.
#[mvl::total]
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days.saturating_add(719_468);
    let era = z.div_euclid(146_097);
    let day_of_era = z.rem_euclid(146_097);
    let year_of_era = day_of_era
        .saturating_sub(day_of_era.div_euclid(1460))
        .saturating_add(day_of_era.div_euclid(36_524))
        .saturating_sub(day_of_era.div_euclid(146_096))
        .div_euclid(365);
    let year = year_of_era.saturating_add(era.saturating_mul(400));
    let day_of_year = day_of_era.saturating_sub(
        year_of_era
            .saturating_mul(365)
            .saturating_add(year_of_era.div_euclid(4))
            .saturating_sub(year_of_era.div_euclid(100)),
    );
    let mp = day_of_year
        .saturating_mul(5)
        .saturating_add(2)
        .div_euclid(153);
    let day = day_of_year
        .saturating_sub(mp.saturating_mul(153).saturating_add(2).div_euclid(5))
        .saturating_add(1);
    let month = if mp < 10 {
        mp.saturating_add(3)
    } else {
        mp.saturating_sub(9)
    };
    let year = if month <= 2 {
        year.saturating_add(1)
    } else {
        year
    };
    (year, month, day)
}

/// Unix seconds as an RFC 3339 UTC timestamp, `2026-09-30T12:34:56Z`: the
/// form logs and sidecars carry. Instants before 1970 clamp to the epoch.
#[mvl::total]
pub fn format_rfc3339(seconds: i64) -> String {
    let seconds = seconds.max(0);
    let (year, month, day) = civil_from_days(seconds.div_euclid(86_400));
    let in_day = seconds.rem_euclid(86_400);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        in_day.div_euclid(3600),
        in_day.rem_euclid(3600).div_euclid(60),
        in_day.rem_euclid(60)
    )
}

#[mvl::total]
fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        // Leap: divisible by 400, or by 4 but not by 100.
        2 if matches!(
            (
                year.rem_euclid(4),
                year.rem_euclid(100),
                year.rem_euclid(400)
            ),
            (_, _, 0) | (0, 1..=99, _)
        ) =>
        {
            29
        }
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}
