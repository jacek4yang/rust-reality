//! Bound a BBR startup burst on an already backlogged download.
//!
//! The transfer stays pinned while an optional observer checks the same
//! socket. Source silence, a pending write and cancellation all leave
//! restoration independent of the next successful splice.
use std::{future::poll_fn, pin::pin, task::Poll, time::Duration};

use rr_linux::socket::{self, TcpDelivery};
use tokio::{
    net::TcpStream,
    time::{Instant, sleep_until},
};

use super::TransferLedger;

pub(super) async fn watch<T>(
    socket: &TcpStream,
    ledger: &TransferLedger,
    transfer: impl Future<Output = T>,
) -> T {
    let mut transfer = pin!(transfer);
    // The transfer owns its byte and timeout state for this entire operation.
    let completed = poll_fn(|cx| match transfer.as_mut().poll(cx) {
        Poll::Ready(result) => Poll::Ready(Some(result)),
        Poll::Pending if ledger.outbound_to_inbound() >= 512 * 1024 => Poll::Ready(None),
        Poll::Pending => Poll::Pending,
    })
    .await;
    if let Some(result) = completed {
        return result;
    }
    if let Some(first) = first_sample(socket) {
        tokio::select! {
            biased;
            result = &mut transfer => return result,
            () = Box::pin(observe(socket, ledger, first)) => {}
        }
    }
    transfer.await
}

fn first_sample(stream: &TcpStream) -> Option<TcpDelivery> {
    let sample = socket::tcp_delivery(stream).ok()?;
    (eligible(sample) && sample.not_sent > 0 && socket::tcp_uses_bbr(stream).ok()?)
        .then_some(sample)
}

fn eligible(sample: TcpDelivery) -> bool {
    // Half a round must be long enough for millisecond timers. Allow
    // at least four rounds before the absolute deadline on slow links.
    sample.total_retrans == 0
        && sample.max_pacing_rate == u64::MAX
        && (32_000..=300_000).contains(&sample.min_rtt_us)
        && sample.rtt_us > 0
}

fn baseline(sample: TcpDelivery) -> bool {
    sample.rtt_us <= sample.min_rtt_us + sample.min_rtt_us / 24
}

async fn observe(stream: &TcpStream, ledger: &TransferLedger, mut previous: TcpDelivery) {
    // One bounded search. Small exchanges never arm a timer and a
    // monitor cannot outlive the transfer that owns the socket.
    let mut saw_baseline = baseline(previous);
    let mut then = Instant::now();
    // Include the initial observation in the sample budget.
    for _ in 1..18 {
        let step = Duration::from_micros(u64::from(previous.min_rtt_us / 2).min(50_000));
        sleep_until(then + step).await;
        let now = Instant::now();
        let Ok(sample) = socket::tcp_delivery(stream) else {
            return;
        };
        if !eligible(sample)
            || sample.not_sent == 0
            || ledger.outbound_to_inbound() > 14 * 1024 * 1024
        {
            return;
        }
        if saw_baseline && let Some(rate) = ceiling(previous, sample, now - then, step) {
            limit(stream, rate, sample, now).await;
            return;
        }
        saw_baseline =
            (saw_baseline && !sample.app_limited && now - then <= step * 3 / 2) || baseline(sample);
        previous = sample;
        then = now;
    }
}

fn ceiling(
    previous: TcpDelivery,
    sample: TcpDelivery,
    elapsed: Duration,
    step: Duration,
) -> Option<u64> {
    let floor = sample.min_rtt_us;
    let speed = sample.bytes_per_second;
    let pace = sample.pacing_bytes_per_second;
    // Require an acknowledged bandwidth-delay product and agreement
    // between the ACK clock and the kernel delivery estimate.
    if sample.app_limited
        || speed == 0
        || sample.rtt_us <= previous.rtt_us
        || sample.rtt_us < floor + floor / 16
        || elapsed < step
        || elapsed > step * 3 / 2
        || pace < speed.checked_mul(5)? / 2
        || pace > speed.checked_mul(33)? / 10
        || sample.bytes_acked < speed.checked_mul(u64::from(floor))? / 1_000_000
    {
        return None;
    }
    let ack = acknowledged(previous, sample, elapsed)?;
    if ack == 0 || ack < speed * 9 / 10 || ack > speed * 5 / 4 {
        return None;
    }
    // Leave room for delivery to grow. A conservative estimate can
    // otherwise pin startup to the rate of an earlier, smaller window.
    speed.max(ack).checked_mul(11).map(|n| n / 10)
}

fn acknowledged(previous: TcpDelivery, sample: TcpDelivery, elapsed: Duration) -> Option<u64> {
    sample
        .bytes_acked
        .checked_sub(previous.bytes_acked)?
        .checked_mul(1_000_000)?
        .checked_div(u64::try_from(elapsed.as_micros()).ok()?)
}

struct Pacing<'a> {
    stream: &'a TcpStream,
    installed: u64,
}

impl Drop for Pacing<'_> {
    fn drop(&mut self) {
        // A transient syscall failure gets one retry. Never replace a limit
        // changed by another owner while this guard was active.
        for _ in 0..2 {
            if let Ok(sample) = socket::tcp_delivery(self.stream)
                && (sample.max_pacing_rate != self.installed
                    || socket::set_max_pacing_rate(self.stream, u64::MAX).is_ok())
            {
                break;
            }
        }
    }
}

async fn limit(stream: &TcpStream, rate: u64, mut previous: TcpDelivery, mut then: Instant) {
    if socket::set_max_pacing_rate(stream, rate).is_err() {
        return;
    }
    let _guard = Pacing {
        stream,
        installed: rate,
    };
    let floor = previous.min_rtt_us;
    let rtt = Duration::from_micros(u64::from(floor));
    let until = then + (9 * rtt).min(Duration::from_millis(1200));
    loop {
        sleep_until(until.min(then + rtt / 2)).await;
        let now = Instant::now();
        if now >= until {
            return;
        }
        let Ok(sample) = socket::tcp_delivery(stream) else {
            return;
        };
        if release(previous, sample, rate, floor, now - then) {
            return;
        }
        previous = sample;
        then = now;
    }
}

fn release(
    previous: TcpDelivery,
    sample: TcpDelivery,
    rate: u64,
    floor: u32,
    elapsed: Duration,
) -> bool {
    // Leave promptly if BBR has entered drain, the backlog disappeared,
    // or the ACK clock shows the bottleneck has sped up.
    sample.max_pacing_rate != rate
        || sample.total_retrans > 0
        || sample.rtt_us <= floor + floor / 40
        || sample.pacing_bytes_per_second < rate / 2
        || sample.not_sent == 0
        || acknowledged(previous, sample, elapsed)
            .is_none_or(|ack| ack > rate + rate / 4 || ack == 0)
}

#[cfg(test)]
mod tests;
