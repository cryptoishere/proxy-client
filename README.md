# Browser Client Example

This example demonstrates how to initialize and run a `BrowserClient` with an Iroh relay, remote endpoint, SOCKS5 proxy, and tunnel encryption configuration.

For detailed setup and configuration of the official client binaries, please refer to [CLIENT.md](CLIENT.md).

## Getting Client Credentials

Before starting the client, you must register a proxy client or retrieve your existing credentials through the SmartHoldem platform.

**Client Onboarding:**  
[https://crypto-ig.com/web-data/proxy/client](https://crypto-ig.com/web-data/proxy/client)

The Client Onboarding page allows you to:

- Register a new proxy client.
- Retrieve credentials for an existing client using your wallet address and onboarding password.
- Select the reservation units available for your client.
- Configure automatic credential rotation.
- Configure random node fallback.

### Required Credentials

After registering or accessing your existing client, retrieve the following values from the platform:

| Environment Variable | Required | Description |
|---|---|---|
| `TARGET_ENDPOINT_X1_SOCKS5_13` | Yes | Remote Iroh endpoint ID assigned to your client. |
| `TUNNEL_ENCRYPTION_SECRET` | Yes | Base64-encoded tunnel authentication secret. |
| `TUNNEL_KDF_ENCRYPTION_SECRET` | Yes | Base64-encoded tunnel key derivation secret. |
| `REGISTRATION_IDENT_ADDRESS` | Yes | SmartHoldem wallet identity address associated with your client. |

**Important:** Proxy credentials are withheld until the associated SmartHoldem wallet has been funded on-chain.

### Wallet Requirements

The wallet address is your SmartHoldem (STH) chain identity:

- A 34-character Base58 string beginning with `S`.
- Used as the login identity for the proxy client.
- Publicly visible, while proxy credentials are protected by your onboarding password.

You can manage your wallet and check your balance at [wallet.smartholdem.io](https://wallet.smartholdem.io).

If you need STH to unlock the client program, the community Telegram channel provides information about the free faucet:

[SmartHoldem Community Telegram](https://t.me/smartholdem)

**Password security:** The onboarding password is separate from your wallet private key or seed phrase. It protects access to your proxy credentials. Passwords cannot be recovered or reset. Keep your password in a secure location.

## Example

```rust
fn main() -> std::io::Result<()> {
    proxy_client::trace::init(Some("ctapp.log"));

    // let (send, recv) = tokio::sync::oneshot::channel();

    let relay_url = std::env::var("RELAY_URL_PUBLIC")
        .unwrap_or("https://smartholdem-block.duckdns.org:3341".to_string())
        .parse()
        .map_err(|e| std::io::Error::other(format!("RELAY_URL_PUBLIC: {e}")))?;

    let remote_id_str = std::env::var("TARGET_ENDPOINT_X1_SOCKS5_13")
        .map_err(|_| std::io::Error::other("TARGET_ENDPOINT_X1_SOCKS5_13 not set"))?;
    let remote_id = remote_id_str
        .parse()
        .map_err(|e| std::io::Error::other(format!("remote endpoint id: {e}")))?;

    let address_lookup_url: &str = proxy_client::iroh_address_lookup_url();

    let encoded_secret = std::env::var("TUNNEL_ENCRYPTION_SECRET")
        .map_err(|_| std::io::Error::other("TUNNEL_ENCRYPTION_SECRET not set"))?;
    let tunnel_auth = proxy_client::ProxySecret::from_base64(&encoded_secret).unwrap();

    let encoded_secret = std::env::var("TUNNEL_KDF_ENCRYPTION_SECRET")
        .map_err(|_| std::io::Error::other("TUNNEL_KDF_ENCRYPTION_SECRET not set"))?;
    let tunnel_kdf = proxy_client::ProxySecret::from_base64(&encoded_secret).unwrap();

    let ident_address = std::env::var("REGISTRATION_IDENT_ADDRESS")
        .map_err(|_| std::io::Error::other("REGISTRATION_IDENT_ADDRESS not set"))?;

    let bind_host = std::env::var("CLIENT_SOCKET_ADDRESS_BIND")
        .ok();
    let bind_port = std::env::var("CLIENT_SOCKET_PORT_BIND")
        .ok();
    let bhp = bind_host.zip(bind_port);

    let Some(bhp) = bhp else {
        return Err(std::io::Error::other("CLIENT_SOCKET_ADDRESS_BIND|CLIENT_SOCKET_PORT_BIND not set"));
    };

    let advertise_addr_host = std::env::var("IROH_ADVERTISE_HOST").ok();
    let advertise_addr_port = std::env::var("IROH_ADVERTISE_PORT").ok();
    let adv = advertise_addr_host.zip(advertise_addr_port);

    let hub_attest_url = std::env::var("HUB_ATTEST_URL")
        .unwrap_or("https://crypto-ig.com/api/v1/reports/bandwidth/attest".to_string());

    let config = proxy_client::BrowserClientConfig {
        listen_addr: "127.0.0.1:1080".parse().unwrap(),
        internal_attest_listen_addr: "127.0.0.1:1081".parse().unwrap(),
        remote_id,
        address: ident_address,
        tunnel_auth,
        tunnel_kdf,
        bandwith_reporter: None,
        iroh: proxy_client::IrohClientConfig {
            key_path: std::path::PathBuf::from("endpoint_client_tunnel_key"),
            relay_url,
            pkarr_url: Some(address_lookup_url.to_string()),
            socket_address_to_bind: format!("{}:{}", bhp.0, bhp.1),
            socket_address_subnet_prefix: Some(24),
            socket_address_is_default: true,
            advertise_socket_address: adv.map(|e| format!("{}:{}", e.0, e.1)),
        },
        client_type: 0x01,
        hub_attest_url: Some(hub_attest_url),
    };

    let client = proxy_client::BrowserClient::spawn(config)?;
    println!("local SOCKS5 relay: {}", client.local_addr());

    // In production install SIGINT/SIGTERM; example only.
    std::thread::sleep(std::time::Duration::from_secs(3600));
    client.shutdown();
    client.join()?;

    Ok(())
}
```

## Configuration

The client reads its configuration from environment variables.

| Variable | Required | Description |
|---|---|---|
| `RELAY_URL_PUBLIC` | No | Public Iroh relay URL. Defaults to `https://smartholdem-block.duckdns.org:3341`. |
| `TARGET_ENDPOINT_X1_SOCKS5_13` | Yes | Remote Iroh endpoint ID. Obtain from Client Onboarding. |
| `TUNNEL_ENCRYPTION_SECRET` | Yes | Base64-encoded tunnel authentication secret. Obtain from Client Onboarding. |
| `TUNNEL_KDF_ENCRYPTION_SECRET` | Yes | Base64-encoded tunnel key derivation secret. Obtain from Client Onboarding. |
| `REGISTRATION_IDENT_ADDRESS` | Yes | SmartHoldem identity address associated with your client. |
| `CLIENT_SOCKET_ADDRESS_BIND` | Yes | Local socket bind address. |
| `CLIENT_SOCKET_PORT_BIND` | Yes | Local socket bind port. |
| `IROH_ADVERTISE_HOST` | No | Advertised Iroh socket host. |
| `IROH_ADVERTISE_PORT` | No | Advertised Iroh socket port. |
| `HUB_ATTEST_URL` | No | Bandwidth attestation API URL. |

## Default Network Configuration

| Parameter | Value |
|---|---|
| SOCKS5 listen address | `127.0.0.1:1080` |
| Internal attestation address | `127.0.0.1:1081` |
| Socket subnet prefix | `24` |
| Client type | `0x01` |
| Iroh key file | `endpoint_client_tunnel_key` |

## Iroh Address Lookup

The address lookup service depends on the enabled Cargo feature:

- `iroh-prod` – Uses the production N0 DNS PKARR relay. (NB! All services currently `#[cfg(not(feature = "iroh-prod"))]`)
- Without `iroh-prod` – Uses the staging N0 DNS PKARR relay.

## Client Lifecycle

The example follows these steps:

1. Initialize tracing.
2. Load relay and remote endpoint configuration.
3. Load tunnel encryption secrets.
4. Configure the local socket binding and advertised address.
5. Initialize `BrowserClientConfig`.
6. Spawn the browser client.
7. Log the local SOCKS5 relay address.
8. Shut down and join the client.

## SOCKS5 Usage

Once the client is running, applications can use the local SOCKS5 proxy:

```bash
curl --proxy socks5h://127.0.0.1:1080 https://example.com
```

The `socks5h` scheme ensures that DNS resolution is performed through the proxy.

## Notes

- Register your proxy client or retrieve existing credentials through [Client Onboarding](https://crypto-ig.com/web-data/proxy/client).
- All required environment variables must be configured before starting the client.
- The two tunnel encryption secrets must be valid Base64-encoded values.
- The bind host and port must both be provided.
- The advertised Iroh address is optional and is only configured when both host and port are provided.
- Proxy credentials become available after the associated wallet has been funded on-chain.
- The example uses a one-hour sleep for demonstration purposes. Production applications should implement proper SIGINT/SIGTERM handling.
- Keep tunnel encryption secrets and onboarding passwords private. Never commit them to source control.

For official client binary installation and configuration, see [CLIENT.md](CLIENT.md).
