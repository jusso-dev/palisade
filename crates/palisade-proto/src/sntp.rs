//! The SNTP packet codec (RFC 4330, the client side of RFC 5905).

#![forbid(unsafe_code)]

/// The length of an SNTP packet without extensions.
pub const PACKET_LEN: usize = 48;
/// The NTP port.
pub const PORT: u16 = 123;

const NTP_UNIX_OFFSET: i128 = 2_208_988_800;
const MICROS_PER_SECOND: i128 = 1_000_000;
const ERA_MICROS: i128 = (1_i128 << 32) * MICROS_PER_SECOND;
const LI_UNSYNCHRONISED: u8 = 3;
const MODE_CLIENT: u8 = 3;
const MODE_SERVER: u8 = 4;
const VERSION: u8 = 4;

/// A 64-bit NTP timestamp: seconds since 1900 in the high 32 bits, fraction in the low 32.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NtpTimestamp(pub u64);

impl NtpTimestamp {
    /// The NTP timestamp of `unix_micros` (microseconds since 1970), wrapped into its era.
    #[must_use]
    pub fn from_unix_micros(unix_micros: i64) -> Self {
        let in_era =
            (i128::from(unix_micros) + NTP_UNIX_OFFSET * MICROS_PER_SECOND).rem_euclid(ERA_MICROS);
        let (seconds, micros) = (in_era / MICROS_PER_SECOND, in_era % MICROS_PER_SECOND);
        let fraction = ((micros << 32) + MICROS_PER_SECOND - 1) / MICROS_PER_SECOND;
        Self(u64::try_from((seconds << 32) | fraction).unwrap_or(u64::MAX))
    }

    /// Microseconds since 1970, in the era that puts the result closest to `near_unix_micros`.
    #[must_use]
    pub fn to_unix_micros(self, near_unix_micros: i64) -> i64 {
        let in_era = i128::from(self.0 >> 32) * MICROS_PER_SECOND
            + ((i128::from(self.0 & 0xffff_ffff) * MICROS_PER_SECOND) >> 32);
        let near = i128::from(near_unix_micros) + NTP_UNIX_OFFSET * MICROS_PER_SECOND;
        let era = (near - in_era + ERA_MICROS / 2).div_euclid(ERA_MICROS);
        let unix = in_era + era * ERA_MICROS - NTP_UNIX_OFFSET * MICROS_PER_SECOND;
        i64::try_from(unix).unwrap_or(if unix < 0 { i64::MIN } else { i64::MAX })
    }
}

/// An SNTP client request whose transmit timestamp is `transmit`.
#[must_use]
pub fn request(transmit: NtpTimestamp) -> [u8; PACKET_LEN] {
    let mut packet = [0u8; PACKET_LEN];
    let [first, .., t0, t1, t2, t3, t4, t5, t6, t7] = &mut packet;
    *first = (VERSION << 3) | MODE_CLIENT;
    for (slot, byte) in [t0, t1, t2, t3, t4, t5, t6, t7]
        .into_iter()
        .zip(transmit.0.to_be_bytes())
    {
        *slot = byte;
    }
    packet
}

/// A checked server reply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reply {
    /// The server's stratum, 1 to 15.
    pub stratum: u8,
    /// When the server received the request.
    pub receive: NtpTimestamp,
    /// When the server sent the reply.
    pub transmit: NtpTimestamp,
}

impl Reply {
    /// Checks `packet` as the reply to the request sent with `sent`.
    pub fn parse(packet: &[u8], sent: NtpTimestamp) -> Result<Self, SntpError> {
        let packet: &[u8; PACKET_LEN] = packet.try_into().map_err(|_| SntpError::Length)?;
        let [first, stratum, ..] = *packet;
        let (leap, version, mode) = (first >> 6, (first >> 3) & 0b111, first & 0b111);
        if !matches!(version, 3 | 4) {
            return Err(SntpError::Version(version));
        }
        if mode != MODE_SERVER {
            return Err(SntpError::Mode(mode));
        }
        if stratum == 0 {
            return Err(SntpError::KissOfDeath);
        }
        if leap == LI_UNSYNCHRONISED || stratum > 15 {
            return Err(SntpError::Unsynchronised);
        }
        let ts = |at: usize| {
            let mut b = [0u8; 8];
            if let Some(f) = packet.get(at..at + 8) {
                b.copy_from_slice(f);
            }
            NtpTimestamp(u64::from_be_bytes(b))
        };
        let (originate, receive, transmit) = (ts(24), ts(32), ts(40));
        if originate != sent {
            return Err(SntpError::NotOurs);
        }
        if receive.0 == 0 || transmit.0 == 0 {
            return Err(SntpError::ZeroTimestamp);
        }
        if transmit.0.wrapping_sub(receive.0) > (1 << 63) {
            return Err(SntpError::SentBeforeReceived);
        }
        Ok(Self {
            stratum,
            receive,
            transmit,
        })
    }

    /// Local clock offset from server in microseconds: `((T2 - T1) + (T3 - T4)) / 2`.
    #[must_use]
    pub fn offset_micros(&self, t1: i64, t4: i64) -> i64 {
        let (t2, t3) = (
            i128::from(self.receive.to_unix_micros(t1)),
            i128::from(self.transmit.to_unix_micros(t4)),
        );
        let offset = ((t2 - i128::from(t1)) + (t3 - i128::from(t4))) / 2;
        i64::try_from(offset).unwrap_or(if offset < 0 { i64::MIN } else { i64::MAX })
    }

    /// Round-trip delay in microseconds, `(T4 - T1) - (T3 - T2)`, never below zero.
    #[must_use]
    pub fn delay_micros(&self, t1: i64, t4: i64) -> i64 {
        let (t2, t3) = (
            i128::from(self.receive.to_unix_micros(t1)),
            i128::from(self.transmit.to_unix_micros(t4)),
        );
        i64::try_from(((i128::from(t4) - i128::from(t1)) - (t3 - t2)).max(0)).unwrap_or(i64::MAX)
    }
}

/// Why a reply was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SntpError {
    /// Not exactly [`PACKET_LEN`] bytes.
    Length,
    /// Not version 3 or 4.
    Version(u8),
    /// Not mode 4 (server).
    Mode(u8),
    /// Stratum 0: a kiss-o'-death or unspecified.
    KissOfDeath,
    /// The server's clock is not synchronised.
    Unsynchronised,
    /// The originate timestamp is not the one the request sent.
    NotOurs,
    /// The receive or transmit timestamp is zero.
    ZeroTimestamp,
    /// The transmit timestamp is before the receive timestamp.
    SentBeforeReceived,
}

crate::impl_display_error!(SntpError {
    Self::Length => "the reply is not {PACKET_LEN} bytes",
    Self::Version(v) => "unsupported NTP version {v}",
    Self::Mode(m) => "the reply has mode {m}, not server (4)",
    Self::KissOfDeath => "the server sent a kiss-o'-death (stratum 0)",
    Self::Unsynchronised => "the server's clock is not synchronised",
    Self::NotOurs => "the reply does not answer this request",
    Self::ZeroTimestamp => "the reply has a zero timestamp",
    Self::SentBeforeReceived => "the reply was sent before it was received",
});

#[cfg(test)]
mod tests {
    #![allow(clippy::indexing_slicing)]
    use super::*;

    const SECOND: i64 = 1_000_000;
    const NOW: i64 = 1_795_478_400 * SECOND;

    fn reply(sent: NtpTimestamp, t2: i64, t3: i64) -> [u8; PACKET_LEN] {
        let mut p = [0u8; PACKET_LEN];
        p[0] = (VERSION << 3) | MODE_SERVER;
        p[1] = 2;
        p[24..32].copy_from_slice(&sent.0.to_be_bytes());
        p[32..40].copy_from_slice(&NtpTimestamp::from_unix_micros(t2).0.to_be_bytes());
        p[40..48].copy_from_slice(&NtpTimestamp::from_unix_micros(t3).0.to_be_bytes());
        p
    }

    #[test]
    fn timestamps_and_request_layout() {
        assert_eq!(NtpTimestamp::from_unix_micros(0).0, 2_208_988_800 << 32);
        let half = (2_208_988_800 << 32) | (1 << 31);
        assert_eq!(NtpTimestamp::from_unix_micros(SECOND / 2).0, half);
        assert_eq!(NtpTimestamp(half).to_unix_micros(0), SECOND / 2);

        let wrap = (1_i64 << 32) * SECOND - 2_208_988_800 * SECOND;
        for t in [
            NOW,
            0,
            -SECOND,
            wrap - 1,
            wrap,
            wrap + 1,
            wrap + 10 * 365 * 86_400 * SECOND,
            NOW + 123_456,
        ] {
            let ntp = NtpTimestamp::from_unix_micros(t);
            assert_eq!(
                (
                    ntp.to_unix_micros(t),
                    ntp.to_unix_micros(t + 3 * 3600 * SECOND),
                    ntp.to_unix_micros(t - 3 * 3600 * SECOND)
                ),
                (t, t, t),
                "{t}"
            );
        }
        assert_eq!(NtpTimestamp::from_unix_micros(wrap).0 >> 32, 0);
        let _ = (
            NtpTimestamp(u64::MAX).to_unix_micros(i64::MAX),
            NtpTimestamp(0).to_unix_micros(i64::MIN),
            NtpTimestamp::from_unix_micros(i64::MIN),
        );

        let sent = NtpTimestamp::from_unix_micros(NOW);
        let r = request(sent);
        assert_eq!(r[0], 0b00_100_011);
        assert!(r[1..40].iter().all(|&b| b == 0) && r[40..] == sent.0.to_be_bytes());
    }

    #[test]
    fn offset_delay_and_validation() {
        let sent = NtpTimestamp::from_unix_micros(NOW);
        let (t2, t3, t4) = (NOW + 1_540_000, NOW + 1_550_000, NOW + 90_000);
        let r = Reply::parse(&reply(sent, t2, t3), sent).unwrap();
        assert_eq!(
            (r.stratum, r.offset_micros(NOW, t4), r.delay_micros(NOW, t4)),
            (2, 1_500_000, 80_000)
        );
        assert_eq!(
            Reply::parse(&reply(sent, NOW - 2 * SECOND, NOW - 2 * SECOND), sent)
                .unwrap()
                .offset_micros(NOW, NOW),
            -2 * SECOND
        );
        assert_eq!(
            Reply::parse(&reply(sent, NOW, NOW + SECOND), sent)
                .unwrap()
                .delay_micros(NOW, NOW),
            0
        );

        let good = reply(sent, NOW, NOW);
        let with = |f: fn(&mut [u8; PACKET_LEN])| {
            let mut p = good;
            f(&mut p);
            Reply::parse(&p, sent)
        };
        assert_eq!(Reply::parse(&good[..47], sent), Err(SntpError::Length));
        assert_eq!(
            Reply::parse(&[good.as_slice(), &[0]].concat(), sent),
            Err(SntpError::Length)
        );
        assert_eq!(
            Reply::parse(&reply(sent, NOW, NOW - SECOND), sent),
            Err(SntpError::SentBeforeReceived)
        );
        type Mutator = fn(&mut [u8; 48]);
        let ok_cases: [Mutator; 4] = [
            |p| p[0] = (3 << 3) | 4,
            |p| p[1] = 15,
            |p| p[0] |= 0b01 << 6,
            |p| p[0] |= 0b10 << 6,
        ];
        for ok_fn in ok_cases {
            with(ok_fn).unwrap();
        }
        let cases: [(Mutator, SntpError); 10] = [
            (|p| p[0] = (2 << 3) | 4, SntpError::Version(2)),
            (|p| p[0] = (5 << 3) | 4, SntpError::Version(5)),
            (|p| p[0] = (4 << 3) | 3, SntpError::Mode(3)),
            (|p| p[0] = (4 << 3) | 5, SntpError::Mode(5)),
            (|p| p[1] = 0, SntpError::KissOfDeath),
            (|p| p[1] = 16, SntpError::Unsynchronised),
            (|p| p[0] |= 0b11 << 6, SntpError::Unsynchronised),
            (|p| p[31] ^= 1, SntpError::NotOurs),
            (|p| p[32..40].fill(0), SntpError::ZeroTimestamp),
            (|p| p[40..48].fill(0), SntpError::ZeroTimestamp),
        ];
        for (f, err) in cases {
            assert_eq!(with(f), Err(err));
            assert!(!err.to_string().is_empty());
        }
        assert!(
            !SntpError::Length.to_string().is_empty()
                && !SntpError::SentBeforeReceived.to_string().is_empty()
        );
    }
}
