//! Transport and unlock RPC for Bitwarden's SDK IPC.
//! See <https://contributing.bitwarden.com/architecture/deep-dives/ipc/>.

use anyhow::Context as _;
use serde::{Deserialize, Serialize};
use tokio::net::UnixStream;
use zeroize::Zeroizing;

use super::{
    decode_user_key, read_frame, write_frame, UnlockError,
    NO_RESPONSE_TIMEOUT,
};

pub(super) const HANDSHAKE_TIMEOUT: std::time::Duration =
    std::time::Duration::from_secs(2);
const NOISE_SUITE: &str = "Noise_NN_25519_AESGCM_SHA256";
const NOISE_MAX_FRAME: usize = 65_535;
const REQUEST_TYPE: &str = "UnlockBiometrics";

#[derive(Serialize, Deserialize)]
enum SdkMessage {
    HandshakeStart {
        ciphersuite: String,
        noise_frame: Vec<u8>,
    },
    HandshakeFinish(Vec<u8>),
    TransportFrame {
        payload: serde_bytes::ByteBuf,
        nonce: u64,
    },
    CryptoInvalidated,
}

pub struct Channel {
    stream: UnixStream,
    transport: snow::StatelessTransportState,
    pub(super) user_id: String,
}

impl Channel {
    pub(super) async fn handshake(
        mut stream: UnixStream,
        user_id: String,
    ) -> anyhow::Result<Self> {
        write_frame(&mut stream, super::CLI_ANNOUNCEMENT).await?;

        let mut handshake =
            snow::Builder::new(NOISE_SUITE.parse()?).build_initiator()?;
        let mut buffer = [0; 128];
        let len = handshake.write_message(&[], &mut buffer)?;
        send(
            &mut stream,
            &SdkMessage::HandshakeStart {
                ciphersuite: NOISE_SUITE.into(),
                noise_frame: buffer[..len].to_vec(),
            },
            None,
        )
        .await?;

        loop {
            if let SdkMessage::HandshakeFinish(bytes) =
                receive(&mut stream, None).await?
            {
                handshake.read_message(&bytes, &mut buffer)?;
                break;
            }
        }
        log::debug!("Bitwarden Desktop SDK IPC channel established");
        Ok(Self {
            stream,
            transport: handshake.into_stateless_transport_mode()?,
            user_id,
        })
    }

    pub(super) async fn unlock(
        mut self,
    ) -> Result<rbw::locked::Keys, UnlockError> {
        let result = match tokio::time::timeout(
            NO_RESPONSE_TIMEOUT,
            self.request_unlock(),
        )
        .await
        {
            Ok(Ok(result)) => result,
            Ok(Err(error)) => return Err(UnlockError::Channel(error)),
            Err(_) => return Err(UnlockError::TimedOut),
        };

        // The renderer retains the session after the socket closes.
        let _ = tokio::time::timeout(
            std::time::Duration::from_millis(100),
            send(&mut self.stream, &SdkMessage::CryptoInvalidated, None),
        )
        .await;
        result
    }

    async fn request_unlock(
        &mut self,
    ) -> anyhow::Result<Result<rbw::locked::Keys, UnlockError>> {
        #[derive(Deserialize)]
        struct Reply<'a> {
            request_id: &'a str,
            request_type: &'a str,
            #[serde(borrow)]
            result: Result<UnlockReply<'a>, serde_json::Value>,
        }

        #[derive(Deserialize)]
        struct UnlockReply<'a> {
            user_key: Option<&'a str>,
        }

        let request_id = uuid::Uuid::new_v4().to_string();
        let response_topic = format!("RpcResponseMessage:{request_id}");
        let request = serde_json::to_vec(&serde_json::json!({
            "request": {"user_id": self.user_id},
            "request_id": request_id,
            "request_type": REQUEST_TYPE,
            "response_topic": response_topic,
        }))?;
        // A fresh session sends exactly one RPC. The SDK's first nonce is 1.
        let mut ciphertext = vec![0; NOISE_MAX_FRAME];
        let len =
            self.transport.write_message(1, &request, &mut ciphertext)?;
        ciphertext.truncate(len);
        send(
            &mut self.stream,
            &SdkMessage::TransportFrame {
                payload: ciphertext.into(),
                nonce: 1,
            },
            Some("RpcRequestMessage"),
        )
        .await?;
        log::debug!("sent biometric unlock request over Bitwarden SDK IPC");

        loop {
            match receive(&mut self.stream, Some(&response_topic)).await? {
                SdkMessage::TransportFrame { payload, nonce }
                    if nonce > 0 =>
                {
                    let mut plaintext =
                        Zeroizing::new(vec![0; NOISE_MAX_FRAME]);
                    let len = self.transport.read_message(
                        nonce,
                        &payload,
                        &mut plaintext,
                    )?;
                    let reply: Reply<'_> =
                        serde_json::from_slice(&plaintext[..len])?;
                    anyhow::ensure!(
                        reply.request_id == request_id
                            && reply.request_type == REQUEST_TYPE,
                        "unexpected Bitwarden Desktop SDK IPC response"
                    );
                    return Ok(match reply.result {
                        Ok(UnlockReply {
                            user_key: Some(key),
                        }) => decode_user_key(key),
                        Ok(UnlockReply { user_key: None }) => {
                            Err(UnlockError::Refused(
                                "Bitwarden Desktop declined biometric unlock"
                                    .into(),
                            ))
                        }
                        Err(error) => {
                            // SDK errors are either unit names or maps from
                            // the error name to its details.
                            let kind = match &error {
                                serde_json::Value::String(name) => {
                                    Some(name.as_str())
                                }
                                serde_json::Value::Object(details) => {
                                    details.keys().next().map(String::as_str)
                                }
                                _ => None,
                            }
                            .unwrap_or("unknown error");
                            Err(UnlockError::Refused(format!(
                                "Bitwarden Desktop SDK IPC rejected biometric unlock ({kind:?})"
                            )))
                        }
                    });
                }
                SdkMessage::CryptoInvalidated => {
                    anyhow::bail!(
                        "Bitwarden Desktop invalidated its SDK IPC session"
                    );
                }
                _ => {}
            }
        }
    }
}

async fn send(
    stream: &mut UnixStream,
    frame: &SdkMessage,
    topic: Option<&str>,
) -> anyhow::Result<()> {
    let mut payload = Vec::new();
    ciborium::into_writer(frame, &mut payload)?;
    let message = serde_json::to_vec(&serde_json::json!({
        "type": "bitwarden-ipc-message",
        "message": {"destination": "DesktopRenderer", "payload": payload, "topic": topic},
    }))?;
    write_frame(stream, &message).await
}

async fn receive(
    stream: &mut UnixStream,
    topic: Option<&str>,
) -> anyhow::Result<SdkMessage> {
    loop {
        let message: serde_json::Value =
            serde_json::from_slice(&read_frame(stream).await?)?;
        if message["type"] != "forwarded-bitwarden-ipc-message"
            || message["originalSource"] != "DesktopRenderer"
            || !message["message"]["destination"]["Cli"].is_object()
        {
            continue;
        }
        let incoming = &message["message"];
        let incoming_topic = incoming["topic"].as_str();
        if incoming_topic.is_some() && incoming_topic != topic {
            continue;
        }
        let payload: Vec<u8> =
            serde_json::from_value(incoming["payload"].clone())?;
        let frame = ciborium::from_reader(payload.as_slice())
            .context("invalid Bitwarden Desktop SDK IPC frame")?;
        if incoming_topic == topic
            || matches!(frame, SdkMessage::CryptoInvalidated)
        {
            return Ok(frame);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn read_request(
        stream: &mut UnixStream,
        topic: Option<&str>,
    ) -> SdkMessage {
        let frame = read_frame(stream).await.unwrap();
        let message: serde_json::Value =
            serde_json::from_slice(&frame).unwrap();
        assert_eq!(message["type"], "bitwarden-ipc-message");
        assert_eq!(message["message"]["destination"], "DesktopRenderer");
        assert_eq!(message["message"]["topic"].as_str(), topic);
        let payload: Vec<u8> =
            serde_json::from_value(message["message"]["payload"].clone())
                .unwrap();
        ciborium::from_reader(payload.as_slice()).unwrap()
    }

    async fn write_reply(
        stream: &mut UnixStream,
        frame: &SdkMessage,
        topic: Option<&str>,
    ) {
        let mut payload = Vec::new();
        ciborium::into_writer(frame, &mut payload).unwrap();
        let message = serde_json::to_vec(&serde_json::json!({
            "type": "forwarded-bitwarden-ipc-message",
            "originalSource": "DesktopRenderer",
            "message": {"destination": {"Cli": {"id": {"Id": 1}}}, "payload": payload, "topic": topic},
        }))
        .unwrap();
        write_frame(stream, &message).await.unwrap();
    }

    const USER_ID: &str = "11111111-2222-3333-4444-555555555555";

    fn desktop_with_reply(
        result: serde_json::Value,
    ) -> (UnixStream, tokio::task::JoinHandle<UnixStream>) {
        let (client, mut desktop) = UnixStream::pair().unwrap();
        let responder = tokio::spawn(async move {
            assert_eq!(
                read_frame(&mut desktop).await.unwrap(),
                br#"{"clientType":"cli"}"#,
            );
            let SdkMessage::HandshakeStart {
                ciphersuite,
                noise_frame,
            } = read_request(&mut desktop, None).await
            else {
                panic!("expected SDK handshake");
            };
            let mut handshake =
                snow::Builder::new(ciphersuite.parse().unwrap())
                    .build_responder()
                    .unwrap();
            let mut buffer = vec![0; NOISE_MAX_FRAME];
            handshake.read_message(&noise_frame, &mut buffer).unwrap();
            let len = handshake.write_message(&[], &mut buffer).unwrap();
            write_reply(
                &mut desktop,
                &SdkMessage::HandshakeFinish(buffer[..len].to_vec()),
                None,
            )
            .await;

            let transport =
                handshake.into_stateless_transport_mode().unwrap();
            let SdkMessage::TransportFrame { payload, nonce } =
                read_request(&mut desktop, Some("RpcRequestMessage")).await
            else {
                panic!("expected encrypted SDK request");
            };
            let len = transport
                .read_message(nonce, &payload, &mut buffer)
                .unwrap();
            let request: serde_json::Value =
                serde_json::from_slice(&buffer[..len]).unwrap();
            assert_eq!(request["request_type"], "UnlockBiometrics");
            assert_eq!(request["request"]["user_id"], USER_ID);
            assert_eq!(nonce, 1);
            let reply = serde_json::to_vec(&serde_json::json!({
                "request_id": request["request_id"],
                "request_type": "UnlockBiometrics",
                "result": result,
            }))
            .unwrap();
            let len =
                transport.write_message(1, &reply, &mut buffer).unwrap();
            write_reply(
                &mut desktop,
                &SdkMessage::TransportFrame {
                    payload: buffer[..len].to_vec().into(),
                    nonce: 1,
                },
                request["response_topic"].as_str(),
            )
            .await;
            desktop
        });
        (client, responder)
    }

    #[tokio::test]
    async fn sdk_handshake_and_unlock() {
        let (client, responder) = desktop_with_reply(serde_json::json!({
            "Ok": {"user_key": rbw::base64::encode([42; 64])},
        }));
        let channel = Channel::handshake(client, USER_ID.to_string())
            .await
            .unwrap();
        let (keys, cached) =
            super::super::DesktopChannel::Sdk(channel).unlock().await;
        let keys = keys.unwrap();
        assert_eq!(keys.enc_key(), &[42; 32]);
        assert_eq!(keys.mac_key(), &[42; 32]);
        assert!(cached.is_none());
        let mut desktop = responder.await.unwrap();
        assert!(matches!(
            read_request(&mut desktop, None).await,
            SdkMessage::CryptoInvalidated
        ));
    }

    #[tokio::test]
    async fn sdk_reports_rpc_error() {
        let (client, responder) = desktop_with_reply(serde_json::json!({
            "Err": "NoHandlerFound",
        }));
        let channel = Channel::handshake(client, USER_ID.to_string())
            .await
            .unwrap();
        let Err(UnlockError::Refused(message)) = channel.unlock().await
        else {
            panic!("expected a terminal Desktop error");
        };
        assert!(message.contains("NoHandlerFound"), "{message}");
        responder.await.unwrap();
    }
}
