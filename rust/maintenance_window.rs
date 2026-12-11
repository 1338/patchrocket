use serde_json::Value;

use crate::approval::Error;

const WEEK: i64 = 7 * 24 * 60 * 60;
const MAX_REPEATS: i64 = 8;

#[derive(Clone, serde::Deserialize, serde::Serialize)]
pub(crate) struct Window {
    pub(crate) starts_at: i64,
    pub(crate) ends_at: i64,
    #[serde(default)]
    repeat_weeks: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) schedule: Option<ScheduleReference>,
}

#[derive(Clone, serde::Deserialize, serde::Serialize)]
pub(crate) struct ScheduleReference {
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) revision: u64,
}

pub(crate) fn parse(
    start: &str,
    end: &str,
    repeats: &str,
    now: i64,
) -> Result<Option<Window>, Error> {
    let repeat_weeks = if repeats.is_empty() {
        0
    } else {
        repeats
            .parse::<i64>()
            .ok()
            .filter(|value| (0..=MAX_REPEATS).contains(value))
            .ok_or("Enter between 0 and 8 additional weekly windows.")?
    };
    if start.is_empty() && end.is_empty() {
        if repeat_weeks != 0 {
            return Err("Enter the first UTC maintenance window before repeating it.".into());
        }
        return Ok(None);
    }
    let timestamp = |value| {
        chrono::NaiveDateTime::parse_from_str(value, "%Y-%m-%dT%H:%M")
            .ok()
            .map(|date| date.and_utc().timestamp())
    };
    let (starts_at, ends_at) = timestamp(start)
        .zip(timestamp(end))
        .ok_or("Enter both UTC maintenance window dates.")?;
    if ends_at <= starts_at || ends_at <= now {
        return Err(
            "The maintenance window must end after it starts and after the current time.".into(),
        );
    }
    if repeat_weeks > 0 && ends_at - starts_at >= WEEK {
        return Err("A weekly maintenance window must be shorter than seven days.".into());
    }
    Ok(Some(Window {
        starts_at,
        ends_at,
        repeat_weeks,
        schedule: None,
    }))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
pub(crate) struct Occurrence {
    pub(crate) starts_at: i64,
    pub(crate) ends_at: i64,
}

#[derive(Clone, Copy)]
pub(crate) enum State {
    Unscheduled,
    Waiting(Occurrence),
    Open(Occurrence),
    Closed,
    Invalid,
}

impl State {
    pub(crate) fn occurrence(self) -> Option<Occurrence> {
        match self {
            Self::Waiting(window) | Self::Open(window) => Some(window),
            _ => None,
        }
    }
}

pub(crate) fn state(window: &Value, now: i64) -> State {
    if window.is_null() {
        return State::Unscheduled;
    }
    let Some((start, end)) = window["starts_at"].as_i64().zip(window["ends_at"].as_i64()) else {
        return State::Invalid;
    };
    let repeats = if window["repeat_weeks"].is_null() {
        Some(0)
    } else {
        window["repeat_weeks"].as_i64()
    };
    let Some(repeats) = repeats.filter(|repeats| (0..=MAX_REPEATS).contains(repeats)) else {
        return State::Invalid;
    };
    if start >= end
        || (repeats > 0 && end.saturating_sub(start) >= WEEK)
        || end.checked_add(repeats * WEEK).is_none()
    {
        return State::Invalid;
    }
    let first = Occurrence {
        starts_at: start,
        ends_at: end,
    };
    if now < start {
        return State::Waiting(first);
    }
    if repeats == 0 {
        return if now < end {
            State::Open(first)
        } else {
            State::Closed
        };
    }
    let index = now.saturating_sub(start) / WEEK;
    if index > repeats {
        return State::Closed;
    }
    let current = Occurrence {
        starts_at: start + index * WEEK,
        ends_at: end + index * WEEK,
    };
    if now < current.ends_at {
        State::Open(current)
    } else if index == repeats {
        State::Closed
    } else {
        State::Waiting(Occurrence {
            starts_at: current.starts_at + WEEK,
            ends_at: current.ends_at + WEEK,
        })
    }
}

pub(crate) fn overlap(windows: &[Value], now: i64) -> Option<Occurrence> {
    if windows.is_empty() {
        return None;
    }
    let mut at = now;
    loop {
        let mut starts_at = i64::MIN;
        let mut ends_at = i64::MAX;
        for window in windows {
            let occurrence = state(window, at).occurrence()?;
            starts_at = starts_at.max(occurrence.starts_at);
            ends_at = ends_at.min(occurrence.ends_at);
        }
        if starts_at < ends_at {
            return Some(Occurrence { starts_at, ends_at });
        }
        // Every returned occurrence ends after at, so a failed overlap advances at.
        at = starts_at;
    }
}

#[test]
fn weekly_windows_are_half_open_and_end_after_the_last_occurrence() {
    use serde_json::json;
    let window = json!({"starts_at":100,"ends_at":200,"repeat_weeks":2});
    assert!(matches!(state(&window, 99), State::Waiting(_)));
    assert!(matches!(state(&window, 100), State::Open(_)));
    assert_eq!(
        state(&window, 200).occurrence(),
        Some(Occurrence {
            starts_at: 100 + WEEK,
            ends_at: 200 + WEEK
        })
    );
    assert!(matches!(state(&window, 100 + WEEK), State::Open(_)));
    assert!(matches!(state(&window, 200 + 2 * WEEK), State::Closed));
    assert!(matches!(
        state(&json!({"starts_at":100,"ends_at":200}), 200),
        State::Closed
    ));
    assert!(matches!(
        state(
            &json!({"starts_at":100,"ends_at":100 + WEEK,"repeat_weeks":1}),
            100
        ),
        State::Invalid
    ));
}

#[test]
fn finds_common_windows_across_repeats_and_rejects_touching_boundaries() {
    use serde_json::json;

    let first = json!({"starts_at":100,"ends_at":200,"repeat_weeks":2});
    let repeat = json!({"starts_at":150 + WEEK,"ends_at":250 + WEEK});
    assert_eq!(
        overlap(&[first.clone(), repeat.clone()], 90),
        Some(Occurrence {
            starts_at: 150 + WEEK,
            ends_at: 200 + WEEK
        }),
    );
    assert_eq!(
        overlap(&[first.clone(), repeat], 175 + WEEK),
        Some(Occurrence {
            starts_at: 150 + WEEK,
            ends_at: 200 + WEEK
        }),
    );
    let touching = json!({"starts_at":200,"ends_at":300,"repeat_weeks":2});
    assert_eq!(overlap(&[first, touching], 100), None);
}
