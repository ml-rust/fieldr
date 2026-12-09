//! IEC 60870-5-104 `CP56Time2a` 7-byte calendar timestamp codec.

use fieldr_core::{FieldError, FieldResult};
use serde::{Deserialize, Serialize};

/// Wire length in bytes of a `CP56Time2a` timestamp.
pub const CP56TIME2A_LEN: usize = 7;

const MS_PER_MINUTE: i64 = 60_000;
const MS_PER_HOUR: i64 = 3_600_000;
const MS_PER_DAY: i64 = 86_400_000;
const YEAR_BASE: i64 = 2000;
const MAX_YEAR_OFFSET: u8 = 99;
const MAX_MS_OF_MIN: u16 = 59_999;

/// Decoded IEC 60870-5-101/104 `CP56Time2a` 7-byte calendar timestamp (`2000..=2099`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Cp56Time2a {
    /// Milliseconds within the current minute (`0..=59_999`).
    pub ms_of_min: u16,
    /// Minute (`0..=59`).
    pub minute: u8,
    /// Invalid timestamp flag (`IV`: `true` if clock is unsynchronized or invalid).
    pub invalid: bool,
    /// Hour of day (`0..=23`).
    pub hour: u8,
    /// Summer time / daylight-saving flag (`SU`).
    pub summer_time: bool,
    /// Day of month (`1..=31`, validated against month and leap year).
    pub day_of_month: u8,
    /// Day of week (`0` = not used, `1..=7` = Monday..Sunday).
    pub day_of_week: u8,
    /// Month (`1..=12`).
    pub month: u8,
    /// Year offset from 2000 (`0..=99`, representing `2000..=2099`).
    pub year: u8,
}

impl Cp56Time2a {
    /// Validate all calendar and time-of-day fields against Gregorian leap-year rules.
    ///
    /// # Errors
    ///
    /// Returns [`FieldError::InvalidFrame`] if any field is out of range or `day_of_month`
    /// exceeds the days in `(2000 + year, month)`.
    pub fn validate(&self) -> FieldResult<()> {
        if self.ms_of_min > MAX_MS_OF_MIN {
            return Err(FieldError::InvalidFrame(format!(
                "CP56Time2a ms_of_min {} out of 0..={MAX_MS_OF_MIN} range",
                self.ms_of_min
            )));
        }
        if self.minute > 59 {
            return Err(FieldError::InvalidFrame(format!(
                "CP56Time2a minute {} out of 0..=59 range",
                self.minute
            )));
        }
        if self.hour > 23 {
            return Err(FieldError::InvalidFrame(format!(
                "CP56Time2a hour {} out of 0..=23 range",
                self.hour
            )));
        }
        if self.day_of_week > 7 {
            return Err(FieldError::InvalidFrame(format!(
                "CP56Time2a day_of_week {} out of 0..=7 range",
                self.day_of_week
            )));
        }
        if !(1..=12).contains(&self.month) {
            return Err(FieldError::InvalidFrame(format!(
                "CP56Time2a month {} out of 1..=12 range",
                self.month
            )));
        }
        if self.year > MAX_YEAR_OFFSET {
            return Err(FieldError::InvalidFrame(format!(
                "CP56Time2a year {} out of 0..={MAX_YEAR_OFFSET} range",
                self.year
            )));
        }
        let full_year = YEAR_BASE + i64::from(self.year);
        let max_day = days_in_month(full_year, self.month);
        if !(1..=max_day).contains(&self.day_of_month) {
            return Err(FieldError::InvalidFrame(format!(
                "CP56Time2a day {} invalid for {full_year}-{:02} (1..={max_day})",
                self.day_of_month, self.month
            )));
        }
        Ok(())
    }

    /// Encode this timestamp into 7 little-endian `CP56Time2a` wire bytes.
    ///
    /// # Errors
    ///
    /// Returns [`FieldError::InvalidFrame`] if any calendar or time field fails validation.
    pub fn encode(&self) -> FieldResult<[u8; CP56TIME2A_LEN]> {
        self.validate()?;
        let ms = self.ms_of_min.to_le_bytes();
        let b2 = (u8::from(self.invalid) << 7) | self.minute;
        let b3 = (u8::from(self.summer_time) << 7) | self.hour;
        let b4 = ((self.day_of_week & 0x07) << 5) | self.day_of_month;
        Ok([ms[0], ms[1], b2, b3, b4, self.month, self.year])
    }

    /// Decode a 7-byte `CP56Time2a` wire slice.
    ///
    /// # Errors
    ///
    /// Returns [`FieldError::InvalidLength`] if `bytes.len() != 7`, or
    /// [`FieldError::InvalidFrame`] if any decoded field violates calendar bounds.
    pub fn decode(bytes: &[u8]) -> FieldResult<Self> {
        if bytes.len() != CP56TIME2A_LEN {
            return Err(FieldError::InvalidLength {
                expected: CP56TIME2A_LEN,
                actual: bytes.len(),
            });
        }
        let ts = Self {
            ms_of_min: u16::from_le_bytes([bytes[0], bytes[1]]),
            minute: bytes[2] & 0x3F,
            invalid: (bytes[2] & 0x80) != 0,
            hour: bytes[3] & 0x1F,
            summer_time: (bytes[3] & 0x80) != 0,
            day_of_month: bytes[4] & 0x1F,
            day_of_week: (bytes[4] >> 5) & 0x07,
            month: bytes[5] & 0x0F,
            year: bytes[6] & 0x7F,
        };
        ts.validate()?;
        Ok(ts)
    }

    /// Convert this calendar timestamp to milliseconds since the Unix epoch (`1970-01-01`).
    ///
    /// Preserves conversion even when `self.invalid` is `true`; callers should inspect
    /// `self.invalid` separately to assign [`fieldr_core::Quality::Bad`].
    ///
    /// # Errors
    ///
    /// Returns [`FieldError::InvalidFrame`] if calendar validation fails.
    pub fn to_utc_millis(&self) -> FieldResult<i64> {
        self.validate()?;
        let days = days_from_civil(
            YEAR_BASE + i64::from(self.year),
            self.month,
            self.day_of_month,
        );
        Ok(days * MS_PER_DAY
            + i64::from(self.hour) * MS_PER_HOUR
            + i64::from(self.minute) * MS_PER_MINUTE
            + i64::from(self.ms_of_min))
    }

    /// Convert this calendar timestamp to nanoseconds since the Unix epoch.
    ///
    /// # Errors
    ///
    /// Returns [`FieldError::InvalidFrame`] if validation fails or nanoseconds overflow `i64`.
    pub fn to_timestamp_ns(&self) -> FieldResult<i64> {
        self.to_utc_millis()?.checked_mul(1_000_000).ok_or_else(|| {
            FieldError::InvalidFrame("CP56Time2a timestamp overflows i64 nanoseconds".to_owned())
        })
    }

    /// Construct a UTC `CP56Time2a` from milliseconds since the Unix epoch (`2000..=2099`).
    ///
    /// Populates `day_of_week` (`1..=7`, Monday..Sunday) and sets `invalid = false` and
    /// `summer_time = false`.
    ///
    /// # Errors
    ///
    /// Returns [`FieldError::InvalidFrame`] if `utc_ms` lies outside `2000-01-01T00:00:00.000Z`
    /// through `2099-12-31T23:59:59.999Z`.
    pub fn from_utc_millis(utc_ms: i64) -> FieldResult<Self> {
        let min_ms = days_from_civil(YEAR_BASE, 1, 1) * MS_PER_DAY;
        let max_ms = days_from_civil(YEAR_BASE + 100, 1, 1) * MS_PER_DAY - 1;
        if !(min_ms..=max_ms).contains(&utc_ms) {
            return Err(FieldError::InvalidFrame(format!(
                "UTC timestamp {utc_ms} ms out of CP56Time2a 2000..=2099 range"
            )));
        }

        let days = utc_ms.div_euclid(MS_PER_DAY);
        let ms_of_day = utc_ms.rem_euclid(MS_PER_DAY);
        let (full_year, month, day_of_month) = civil_from_days(days)?;

        let year = u8::try_from(full_year - YEAR_BASE).map_err(|_| {
            FieldError::InvalidFrame(format!("year {full_year} out of CP56Time2a range"))
        })?;
        let hour = u8::try_from(ms_of_day / MS_PER_HOUR)
            .map_err(|_| FieldError::InvalidFrame("hour out of u8 range".to_owned()))?;
        let rem_hour = ms_of_day % MS_PER_HOUR;
        let minute = u8::try_from(rem_hour / MS_PER_MINUTE)
            .map_err(|_| FieldError::InvalidFrame("minute out of u8 range".to_owned()))?;
        let ms_of_min = u16::try_from(rem_hour % MS_PER_MINUTE)
            .map_err(|_| FieldError::InvalidFrame("ms_of_min out of u16 range".to_owned()))?;
        let day_of_week = u8::try_from((days + 3).rem_euclid(7) + 1)
            .map_err(|_| FieldError::InvalidFrame("day_of_week out of u8 range".to_owned()))?;

        Ok(Self {
            ms_of_min,
            minute,
            invalid: false,
            hour,
            summer_time: false,
            day_of_month,
            day_of_week,
            month,
            year,
        })
    }
}

const fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

const fn days_in_month(year: i64, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

// Howard Hinnant civil-from-days / days-from-civil algorithms (proleptic Gregorian, epoch 1970).
const fn days_from_civil(year: i64, month: u8, day: u8) -> i64 {
    let m = month as i64;
    let d = day as i64;
    let y = year - if m <= 2 { 1 } else { 0 };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(days_since_epoch: i64) -> FieldResult<(i64, u8, u8)> {
    let z = days_since_epoch + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    let month = u8::try_from(m)
        .map_err(|_| FieldError::InvalidFrame("civil month out of u8 range".to_owned()))?;
    let day = u8::try_from(d)
        .map_err(|_| FieldError::InvalidFrame("civil day out of u8 range".to_owned()))?;
    Ok((year, month, day))
}

#[cfg(test)]
mod tests {
    use fieldr_core::{FieldError, FieldResult};

    use super::{CP56TIME2A_LEN, Cp56Time2a};

    #[test]
    fn wire_and_utc_roundtrip_for_leap_and_boundary_years() -> FieldResult<()> {
        let cases = [
            // 2000-01-01T00:00:00.000Z (Saturday, year 2000 is leap)
            (946_684_800_000i64, 0u8, 1u8, 1u8, 6u8, 0u8, 0u8, 0u16),
            // 2000-02-29T23:59:59.999Z (Tuesday, leap day in 2000)
            (
                951_868_799_999i64,
                0u8,
                2u8,
                29u8,
                2u8,
                23u8,
                59u8,
                59_999u16,
            ),
            // 2024-02-29T12:34:56.789Z (Thursday, leap day in 2024)
            (
                1_709_210_096_789i64,
                24u8,
                2u8,
                29u8,
                4u8,
                12u8,
                34u8,
                56_789u16,
            ),
            // 2099-12-31T23:59:59.999Z (Thursday, upper bound of CP56Time2a)
            (
                4_102_444_799_999i64,
                99u8,
                12u8,
                31u8,
                4u8,
                23u8,
                59u8,
                59_999u16,
            ),
        ];

        for (utc_ms, year, month, day, dow, hour, minute, ms_of_min) in cases {
            let ts = Cp56Time2a::from_utc_millis(utc_ms)?;
            assert_eq!(ts.year, year);
            assert_eq!(ts.month, month);
            assert_eq!(ts.day_of_month, day);
            assert_eq!(ts.day_of_week, dow);
            assert_eq!(ts.hour, hour);
            assert_eq!(ts.minute, minute);
            assert_eq!(ts.ms_of_min, ms_of_min);
            assert!(!ts.invalid);
            assert!(!ts.summer_time);

            let wire = ts.encode()?;
            assert_eq!(wire.len(), CP56TIME2A_LEN);
            let decoded = Cp56Time2a::decode(&wire)?;
            assert_eq!(decoded, ts);
            assert_eq!(decoded.to_utc_millis()?, utc_ms);
            assert_eq!(decoded.to_timestamp_ns()?, utc_ms * 1_000_000);
        }
        Ok(())
    }

    #[test]
    fn preserves_invalid_and_summer_time_flags() -> FieldResult<()> {
        let ts = Cp56Time2a {
            ms_of_min: 12_345,
            minute: 7,
            invalid: true,
            hour: 15,
            summer_time: true,
            day_of_month: 20,
            day_of_week: 0,
            month: 7,
            year: 24,
        };
        let wire = ts.encode()?;
        let decoded = Cp56Time2a::decode(&wire)?;
        assert_eq!(decoded, ts);
        assert!(decoded.invalid);
        assert!(decoded.summer_time);
        assert_eq!(decoded.day_of_week, 0);
        assert!(decoded.to_utc_millis().is_ok());
        Ok(())
    }

    #[test]
    fn rejects_invalid_dates_and_ranges() {
        let base = Cp56Time2a {
            ms_of_min: 0,
            minute: 0,
            invalid: false,
            hour: 0,
            summer_time: false,
            day_of_month: 1,
            day_of_week: 1,
            month: 1,
            year: 24,
        };

        // Non-leap Feb 29 (2023 and 2099)
        assert!(matches!(
            Cp56Time2a {
                month: 2,
                day_of_month: 29,
                year: 23,
                ..base
            }
            .encode(),
            Err(FieldError::InvalidFrame(_))
        ));
        assert!(matches!(
            Cp56Time2a {
                month: 2,
                day_of_month: 29,
                year: 99,
                ..base
            }
            .encode(),
            Err(FieldError::InvalidFrame(_))
        ));
        // April 31, month 0/13, day 0, hour 24, minute 60, ms 60_000, year 100, dow 8
        let mutators: [fn(&mut Cp56Time2a); 9] = [
            |t| {
                t.month = 4;
                t.day_of_month = 31;
            },
            |t| t.month = 0,
            |t| t.month = 13,
            |t| t.day_of_month = 0,
            |t| t.hour = 24,
            |t| t.minute = 60,
            |t| t.ms_of_min = 60_000,
            |t| t.year = 100,
            |t| t.day_of_week = 8,
        ];
        for mutate in mutators {
            let mut bad = base;
            mutate(&mut bad);
            assert!(matches!(bad.encode(), Err(FieldError::InvalidFrame(_))));
        }

        // Wire Feb 29 in non-leap year 2099
        let bad_wire = [0x00, 0x00, 0x00, 0x00, 29, 2, 99];
        assert!(matches!(
            Cp56Time2a::decode(&bad_wire),
            Err(FieldError::InvalidFrame(_))
        ));

        // Wrong wire length
        assert!(matches!(
            Cp56Time2a::decode(&[0; 6]),
            Err(FieldError::InvalidLength {
                expected: 7,
                actual: 6,
            })
        ));

        // UTC range bounds (before 2000 and after 2099)
        assert!(matches!(
            Cp56Time2a::from_utc_millis(946_684_800_000 - 1),
            Err(FieldError::InvalidFrame(_))
        ));
        assert!(matches!(
            Cp56Time2a::from_utc_millis(4_102_444_800_000),
            Err(FieldError::InvalidFrame(_))
        ));
    }
}
