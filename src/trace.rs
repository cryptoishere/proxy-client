use tracing_appender::rolling;
use tracing_subscriber::{
    layer::SubscriberExt,
    util::SubscriberInitExt,
};

pub fn init(filename: Option<&str>) {
    std::fs::create_dir_all("logs")
        .expect("failed to create logs directory");

    let file_appender = rolling::never("logs", filename.unwrap_or("app.log"));
    let (non_blocking, guard) =
        tracing_appender::non_blocking(file_appender);

    tracing_subscriber::registry()
        .with(
            tracing_subscriber::fmt::layer()
                .with_writer(non_blocking)
                .with_ansi(false),
        )
        .with(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "off".into()),
        )
        .init();

    // Keep the worker guard alive for the lifetime of the application.
    std::mem::forget(guard);
}
