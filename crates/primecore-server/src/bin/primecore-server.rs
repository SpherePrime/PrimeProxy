//! Головной бинарь HTTP-двери: поднимает axum на PRIMECORE_PORT.
#[tokio::main]
async fn main() {
    if let Err(error) = primecore_server::run().await {
        eprintln!("Ошибка ядра PrimeBypass: {error}");
        std::process::exit(1);
    }
}
