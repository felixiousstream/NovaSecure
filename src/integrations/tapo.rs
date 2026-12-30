use std::{net::Ipv4Addr, time::Duration};

use tapo::{ApiClient, Error};
use tokio_stream::StreamExt;

#[derive(Debug)]
pub struct DiscoveredTapoDevice {
    pub id: String,
    pub model: String,
    pub name: String,
    pub address: Ipv4Addr,
    pub port: u16,
}

pub async fn discover(
    email: String,
    password: String,
    target: Ipv4Addr,
    timeout_seconds: u64,
) -> Result<Vec<DiscoveredTapoDevice>, Error> {
    let mut discovery = ApiClient::new(email, password)
        .with_timeout(Duration::from_secs(timeout_seconds))
        .discover_devices(target.to_string(), timeout_seconds)
        .await?;

    let mut devices = Vec::new();
    while let Some(result) = discovery.next().await {
        let result = result.map_err(|error| error.source)?;
        let (address, port) = result.address();
        let address = address.parse().map_err(|error| Error::Validation {
            field: "address".to_string(),
            message: format!("Tapo discovery returned an invalid IP address: {error}"),
        })?;
        let model = result.model().trim().to_string();
        let name = normalized_name(result.nickname(), &model);
        let id = normalized_identity(result.device_id(), address, port);

        devices.push(DiscoveredTapoDevice {
            id,
            model,
            name,
            address,
            port,
        });
    }

    Ok(devices)
}

pub fn supports_power_control(model: &str) -> bool {
    matches!(model, "P100" | "P105" | "P110" | "P115" | "P125" | "TP10")
}

pub async fn read_plug_power(
    email: &str,
    password: &str,
    model: &str,
    address: Ipv4Addr,
    port: u16,
) -> Result<bool, Error> {
    macro_rules! read_state {
        ($device:expr) => {
            Ok::<bool, Error>($device.await?.get_device_info().await?.device_on)
        };
    }

    match model {
        "P100" => read_state!(client(email, password).p100(endpoint(address, port))),
        "P105" => read_state!(client(email, password).p105(endpoint(address, port))),
        "P110" => read_state!(client(email, password).p110(endpoint(address, port))),
        "P115" => read_state!(client(email, password).p115(endpoint(address, port))),
        "P125" => read_state!(client(email, password).p125(endpoint(address, port))),
        "TP10" => read_state!(client(email, password).tp10(endpoint(address, port))),
        _ => Err(Error::UnsupportedProtocol {
            protocol: "model",
            description: format!("Power state is not implemented for Tapo model {model}."),
        }),
    }
}

pub async fn set_plug_power(
    email: &str,
    password: &str,
    model: &str,
    address: Ipv4Addr,
    port: u16,
    enabled: bool,
) -> Result<bool, Error> {
    macro_rules! operate {
        ($device:expr) => {{
            let device = $device.await?;
            if enabled {
                device.on().await?;
            } else {
                device.off().await?;
            }
            Ok::<bool, Error>(device.get_device_info().await?.device_on)
        }};
    }

    match model {
        "P100" => operate!(client(email, password).p100(endpoint(address, port))),
        "P105" => operate!(client(email, password).p105(endpoint(address, port))),
        "P110" => operate!(client(email, password).p110(endpoint(address, port))),
        "P115" => operate!(client(email, password).p115(endpoint(address, port))),
        "P125" => operate!(client(email, password).p125(endpoint(address, port))),
        "TP10" => operate!(client(email, password).tp10(endpoint(address, port))),
        _ => Err(Error::UnsupportedProtocol {
            protocol: "model",
            description: format!("Power control is not implemented for Tapo model {model}."),
        }),
    }
}

fn endpoint(address: Ipv4Addr, port: u16) -> String {
    format!("{address}:{port}")
}

fn client(email: &str, password: &str) -> ApiClient {
    ApiClient::new(email, password).with_timeout(Duration::from_secs(8))
}

fn normalized_name(nickname: &str, model: &str) -> String {
    let nickname = nickname.trim();
    if nickname.is_empty() {
        if model.is_empty() {
            "Tapo device".to_string()
        } else {
            model.to_string()
        }
    } else {
        nickname.to_string()
    }
}

fn normalized_identity(device_id: &str, address: Ipv4Addr, port: u16) -> String {
    let device_id = device_id.trim();
    if device_id.is_empty() {
        format!("{address}:{port}")
    } else {
        device_id.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uses_stable_device_identity_when_available() {
        assert_eq!(
            normalized_identity("  tapo-device-123 ", Ipv4Addr::LOCALHOST, 80),
            "tapo-device-123"
        );
    }

    #[test]
    fn falls_back_to_address_when_device_identity_is_missing() {
        assert_eq!(
            normalized_identity("", Ipv4Addr::new(192, 168, 1, 25), 20002),
            "192.168.1.25:20002"
        );
    }

    #[test]
    fn falls_back_to_model_for_empty_nickname() {
        assert_eq!(normalized_name("  ", "P110"), "P110");
        assert_eq!(normalized_name("", ""), "Tapo device");
    }

    #[test]
    fn only_advertises_power_control_for_models_with_handlers() {
        for model in ["P100", "P105", "P110", "P115", "P125", "TP10"] {
            assert!(supports_power_control(model));
        }
        for model in ["P110M", "P125M", "P300", "C210", "unknown"] {
            assert!(!supports_power_control(model));
        }
    }
}
