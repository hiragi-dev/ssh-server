use anyhow::Result;
use futures::SinkExt;
use portable_pty::{CommandBuilder, NativePtySystem, PtySize, PtySystem};
use pseudoterminal::CommandExt;
use pty::fork::Fork;
use std::io::{Read, Write};
use std::{
    process::Command,
    sync::atomic::{AtomicU32, Ordering},
};
use tokio::io::AsyncWrite;
use tokio::sync::mpsc::WeakUnboundedSender;
use tokio::sync::mpsc::error::SendError;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::mpsc::{self, UnboundedReceiver, UnboundedSender},
    task::spawn_blocking,
};
use tokio_util::{
    bytes::{Bytes, BytesMut},
    codec::Framed,
};

use crate::{
    ChannelData, ChannelOpenRequest, ChannelRequest, ChannelType, Codec, MessageNumber,
    RawMessageBuilder,
};

static CHANNEL_NUMBER: AtomicU32 = AtomicU32::new(0);

pub struct Channel {
    pub sender_channel: u32,
    pub recipient_channel: u32,
    pub mode: ChannelMode,
}

pub enum ChannelMode {
    None,
    Shell { writer: Box<dyn Write + 'static> },
}

impl Channel {
    pub async fn new(recipient_channel: u32, codec_tx: UnboundedSender<Bytes>) -> Self {
        let sender_channel = CHANNEL_NUMBER.fetch_add(1, Ordering::SeqCst);

        let pty_system = NativePtySystem::default();
        let pair = pty_system
            .openpty(PtySize {
                rows: 24,
                cols: 80,
                pixel_width: 0,
                pixel_height: 0,
            })
            .unwrap();

        let cmd = CommandBuilder::new("bash");
        let mut child = pair.slave.spawn_command(cmd).unwrap();
        drop(pair.slave);

        let mut reader = pair.master.try_clone_reader().unwrap();
        let mut writer = pair.master.take_writer().unwrap();

        tokio::spawn(async move {
            let mut buffer = [0u8; 1024];
            loop {
                match reader.read(&mut buffer) {
                    Ok(0) => break, // EOF
                    Ok(n) => {
                        println!("-->{:?}", String::from_utf8_lossy(&buffer[..n]));
                        Channel::send(
                            recipient_channel,
                            Bytes::copy_from_slice(&buffer[..n]),
                            &codec_tx,
                        )
                        .await
                        .unwrap();
                    }
                    Err(e) => {
                        eprintln!("Error reading from PTY: {}", e);
                        break;
                    }
                }
            }
        });

        Channel {
            sender_channel,
            recipient_channel,
            mode: ChannelMode::Shell { writer },
        }
    }

    pub async fn send(
        recipient_channel: u32,
        payload: Bytes,
        codec_tx: &UnboundedSender<Bytes>,
    ) -> Result<()> {
        let raw_msg = RawMessageBuilder::new(MessageNumber::SSH_MSG_CHANNEL_DATA)
            .put_u32(recipient_channel)
            .put_ssh_string(payload)
            .build();

        codec_tx.send(raw_msg.to_bytes())?;

        Ok(())
    }

    pub async fn process(
        &mut self,
        data: &ChannelData,
        // codec: &mut Framed<TcpStream, Codec>,
    ) -> Result<()> {
        match &mut self.mode {
            ChannelMode::Shell { writer } => {
                writer.write_all(&data.data)?;
            }
            _ => {}
        }

        Ok(())
    }
}
