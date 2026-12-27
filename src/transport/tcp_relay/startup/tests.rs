use super::*;
use tokio::net::TcpListener;

const STEP: Duration = Duration::from_millis(50);
const RATE: u64 = 11_000_000;

fn base() -> TcpDelivery {
    TcpDelivery {
        bytes_acked: 2_000_000,
        bytes_per_second: 10_000_000,
        min_rtt_us: 100_000,
        rtt_us: 101_000,
        pacing_bytes_per_second: 28_800_000,
        not_sent: 256_000,
        max_pacing_rate: u64::MAX,
        ..TcpDelivery::default()
    }
}

#[test]
fn startup_requires_unlimited_loss_free_long_path() {
    let good = base();
    assert!(eligible(good) && baseline(good));
    for sample in [
        TcpDelivery {
            min_rtt_us: 20_000,
            ..good
        },
        TcpDelivery {
            min_rtt_us: 300_001,
            ..good
        },
        TcpDelivery {
            max_pacing_rate: RATE,
            ..good
        },
        TcpDelivery {
            total_retrans: 1,
            ..good
        },
        TcpDelivery { rtt_us: 0, ..good },
    ] {
        assert!(!eligible(sample));
    }
}

#[test]
fn queue_growth_needs_consistent_ack_and_delivery_estimates() {
    let good = TcpDelivery {
        rtt_us: 112_000,
        bytes_acked: 2_500_000,
        ..base()
    };
    assert!(!baseline(good));
    assert_eq!(ceiling(base(), good, STEP, STEP), Some(RATE));
    assert_eq!(ceiling(base(), good, 2 * STEP, STEP), None);
    assert_eq!(ceiling(good, good, STEP, STEP), None);
    for sample in [
        TcpDelivery {
            app_limited: true,
            ..good
        },
        TcpDelivery {
            pacing_bytes_per_second: RATE,
            ..good
        },
        TcpDelivery {
            pacing_bytes_per_second: u64::MAX,
            ..good
        },
        TcpDelivery {
            bytes_per_second: 0,
            ..good
        },
        TcpDelivery {
            bytes_per_second: u64::MAX,
            ..good
        },
        TcpDelivery {
            bytes_acked: u64::MAX,
            ..good
        },
        TcpDelivery {
            bytes_acked: 2_050_000,
            ..good
        },
        TcpDelivery {
            bytes_acked: 2_900_000,
            ..good
        },
        TcpDelivery {
            rtt_us: 102_000,
            ..good
        },
    ] {
        assert_eq!(ceiling(base(), sample, STEP, STEP), None);
    }
    assert_eq!(acknowledged(good, base(), STEP), None);
    assert_eq!(acknowledged(base(), good, Duration::ZERO), None);
}

#[test]
fn release_on_idle_loss_drain_rate_change_or_foreign_limit() {
    let active = TcpDelivery {
        rtt_us: 180_000,
        bytes_acked: 2_500_000,
        max_pacing_rate: RATE,
        pacing_bytes_per_second: RATE,
        ..base()
    };
    let done = |next| release(base(), next, RATE, 100_000, STEP);
    assert!(!done(active));
    for sample in [
        TcpDelivery {
            max_pacing_rate: RATE / 2,
            ..active
        },
        TcpDelivery {
            bytes_acked: 2_800_000,
            ..active
        },
        TcpDelivery {
            bytes_acked: 2_000_000,
            ..active
        },
        TcpDelivery {
            pacing_bytes_per_second: RATE / 3,
            ..active
        },
        TcpDelivery {
            total_retrans: 1,
            ..active
        },
        TcpDelivery {
            rtt_us: 101_000,
            ..active
        },
        TcpDelivery {
            not_sent: 0,
            ..active
        },
    ] {
        assert!(done(sample));
    }
}

#[tokio::test(start_paused = true)]
#[cfg(target_pointer_width = "64")]
async fn cancellation_and_a_silent_source_cannot_keep_the_limit() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let stream = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let _peer = listener.accept().await.unwrap();
    let current = || socket::tcp_delivery(&stream).unwrap().max_pacing_rate;
    if current() != u64::MAX {
        return;
    }
    for external in [None, Some(RATE / 3)] {
        let mut task = Box::pin(limit(&stream, RATE, base(), Instant::now()));
        tokio::select! {
            biased;
            () = &mut task => panic!("expected the pacing interval to start"),
            () = tokio::task::yield_now() => {}
        }
        assert_eq!(current(), RATE);
        if let Some(changed) = external {
            socket::set_max_pacing_rate(&stream, changed).unwrap();
        }
        drop(task);
        assert_eq!(current(), external.unwrap_or(u64::MAX));
        socket::set_max_pacing_rate(&stream, u64::MAX).unwrap();
    }
    let now = Instant::now();
    limit(&stream, RATE, base(), now).await;
    assert!(now.elapsed() >= STEP && now.elapsed() <= STEP * 2);
    assert_eq!(current(), u64::MAX);
}
