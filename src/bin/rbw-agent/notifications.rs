use futures_util::{SinkExt as _, StreamExt as _};

#[derive(Clone, Copy, Debug)]
pub enum Message {
    Sync,
    Logout,
}

// the server echoes a SignalR ping (vaultwarden) or sends its own every 15
// seconds (Bitwarden), so a silent socket is a dead one, for example after a
// suspend or a network change, even when TCP has not noticed yet
const PING_INTERVAL: std::time::Duration = std::time::Duration::from_secs(15);
const DEAD_AFTER: std::time::Duration = std::time::Duration::from_secs(45);
// a SignalR ping message, [6], in the messagepack protocol with its length
const PING: &[u8] = &[0x02, 0x91, 0x06];

type Channels = std::sync::Arc<
    tokio::sync::RwLock<Vec<tokio::sync::mpsc::UnboundedSender<Message>>>,
>;

pub struct Handler {
    task: Option<tokio::task::JoinHandle<()>>,
    sending_channels: Channels,
}

impl Handler {
    pub fn new() -> Self {
        Self {
            task: None,
            sending_channels: std::sync::Arc::new(tokio::sync::RwLock::new(
                Vec::new(),
            )),
        }
    }

    pub async fn connect(
        &mut self,
        url: String,
    ) -> Result<(), Box<dyn std::error::Error>> {
        self.disconnect();
        let url = url::Url::parse(url.as_str())?;
        let (ws_stream, _response) =
            tokio_tungstenite::connect_async(url.as_str()).await?;
        self.task =
            Some(tokio::spawn(run(ws_stream, self.sending_channels.clone())));
        Ok(())
    }

    pub fn is_connected(&self) -> bool {
        self.task.as_ref().is_some_and(|task| !task.is_finished())
    }

    // dropping the socket closes the connection
    pub fn disconnect(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }

    pub async fn get_channel(
        &self,
    ) -> tokio::sync::mpsc::UnboundedReceiver<Message> {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        self.sending_channels.write().await.push(tx);
        rx
    }
}

async fn run(
    ws_stream: tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >,
    sending_channels: Channels,
) {
    use tokio_tungstenite::tungstenite::Message as WsMessage;

    let (mut write, mut read) = ws_stream.split();
    if let Err(e) = write
        .send(WsMessage::Text(
            "{\"protocol\":\"messagepack\",\"version\":1}\x1e".into(),
        ))
        .await
    {
        eprintln!("websocket error: {e}");
        return;
    }
    let mut ping = tokio::time::interval(PING_INTERVAL);
    ping.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut last_seen = tokio::time::Instant::now();
    loop {
        tokio::select! {
            message = read.next() => match message {
                Some(Ok(message)) => {
                    last_seen = tokio::time::Instant::now();
                    if let Some(message) = parse_message(message) {
                        for channel in sending_channels.read().await.iter() {
                            // a closed receiver only means nobody listens
                            let _ = channel.send(message);
                        }
                    }
                }
                Some(Err(e)) => {
                    eprintln!("websocket error: {e}");
                    return;
                }
                None => return,
            },
            _ = ping.tick() => {
                if last_seen.elapsed() > DEAD_AFTER {
                    eprintln!("websocket silent for {}s, dropping it", DEAD_AFTER.as_secs());
                    return;
                }
                if let Err(e) = write.send(WsMessage::Binary(PING.to_vec().into())).await {
                    eprintln!("websocket error: {e}");
                    return;
                }
            }
        }
    }
}

fn parse_message(
    message: tokio_tungstenite::tungstenite::Message,
) -> Option<Message> {
    let tokio_tungstenite::tungstenite::Message::Binary(data) = message
    else {
        return None;
    };

    // the first few bytes with the 0x80 bit set, plus one byte terminating the length contain the length of the message
    let len_buffer_length = data.iter().position(|&x| (x & 0x80) == 0)? + 1;

    let unpacked_messagepack =
        rmpv::decode::read_value(&mut &data[len_buffer_length..]).ok()?;

    let unpacked_message = unpacked_messagepack.as_array()?;
    let message_type = unpacked_message.first()?.as_u64()?;
    // invocation
    if message_type != 1 {
        return None;
    }
    let target = unpacked_message.get(3)?.as_str()?;
    if target != "ReceiveMessage" {
        return None;
    }

    let args = unpacked_message.get(4)?.as_array()?;
    let map = args.first()?.as_map()?;
    for (k, v) in map {
        if k.as_str()? == "Type" {
            let ty = v.as_i64()?;
            return match ty {
                11 => Some(Message::Logout),
                _ => Some(Message::Sync),
            };
        }
    }

    None
}
