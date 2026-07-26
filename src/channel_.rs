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
    Shell {
        buffer: Vec<String>,
        reader: Box<dyn Read>,
        writer: Box<dyn Write + 'static>,
    },
}

impl Channel {
    pub async fn new(recipient_channel: u32) -> Self {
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

        Channel {
            sender_channel,
            recipient_channel,
            mode: ChannelMode::Shell {
                buffer: Vec::new(),
                reader,
                writer,
            },
        }
    }

    pub async fn send(
        recipient_channel: u32,
        payload: Bytes,
        codec: &mut Framed<TcpStream, Codec>,
    ) -> Result<()> {
        let raw_msg = RawMessageBuilder::new(MessageNumber::SSH_MSG_CHANNEL_DATA)
            .put_u32(recipient_channel)
            .put_ssh_string(payload)
            .build();

        codec.send(raw_msg.to_bytes()).await?;

        Ok(())
    }

    pub async fn process(
        &mut self,
        data: &ChannelData,
        codec: &mut Framed<TcpStream, Codec>,
    ) -> Result<()> {
        match &mut self.mode {
            ChannelMode::Shell {
                buffer,
                reader,
                writer,
            } => {
                buffer.push(data.data.clone());

                // echo back
                match data.data.clone().as_str() {
                    "\r" => {
                        Channel::send(self.recipient_channel, Bytes::from("\r\n"), codec).await?;

                        buffer.push("\n".to_string());

                        writer.write_all(buffer.join("").as_bytes()).unwrap();
                        writer.flush().unwrap();

                        std::thread::sleep(std::time::Duration::from_millis(300));

                        // println!("==={:#?}", &output);
                        let mut buf = [0; 1024 * 10];
                        let n = reader.read(&mut buf).unwrap();

                        println!("{:?}", String::from_utf8_lossy(&buf[..n]));

                        buf[n] = b'\r';
                        buf[n + 1] = b'\n';

                        Channel::send(
                            self.recipient_channel,
                            BytesMut::from(&buf[..n]).into(),
                            codec,
                        )
                        .await?;

                        buffer.clear();
                    }
                    c => {
                        let c = c.to_string();

                        Channel::send(self.recipient_channel, Bytes::from(c), codec).await?;
                    }
                }

                println!("{:?}", buffer);
            }
            _ => {}
        }

        Ok(())
    }
}
