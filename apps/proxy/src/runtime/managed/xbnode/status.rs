use std::{path::PathBuf, sync::Arc, time::Duration};

use panel_adapters::Xboard;
use tokio::{sync::watch, time::sleep};
use tokio_util::sync::CancellationToken;

use super::super::system_status::Sampler;

pub(super) async fn report(
    panel: Arc<Xboard>,
    config: PathBuf,
    name: String,
    mut schedule: watch::Receiver<Option<Duration>>,
    stop: CancellationToken,
) {
    let mut sampler = Sampler::new(&config);
    let mut delay = Duration::ZERO;
    loop {
        let interval = *schedule.borrow_and_update();
        tokio::select! {
            _ = stop.cancelled() => break,
            changed = schedule.changed() => {
                if changed.is_err() { break; }
                delay = Duration::ZERO;
                continue;
            },
            _ = sleep(delay), if interval.is_some() => {}
        }
        delay = interval.expect("machine has an active report schedule");
        let report = async { panel.machine_status(sampler.sample().await?).await };
        tokio::select! {
            _ = stop.cancelled() => break,
            result = report => {
                if let Err(error) = result { log::warn!("{name}: Xboard machine status: {error:#}"); }
            }
        }
    }
}
