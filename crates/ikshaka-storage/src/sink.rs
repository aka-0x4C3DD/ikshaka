use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use ikshaka_core::{CoreError, EventEnvelope};
use tokio::fs::OpenOptions;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

use crate::fs_util::{
    ensure_non_symlink, ensure_private_dir, map_open_error, require_non_blank, set_unix_mode,
    storage_err,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SinkExportReceipt {
    pub records_exported: usize,
    pub bytes_written: u64,
    pub destination: String,
}

/// Pure-Rust NDJSON append exporter for external analytical object/lake ingestion.
#[derive(Debug, Clone)]
pub struct NdjsonFileSink {
    path: PathBuf,
}

impl NdjsonFileSink {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub async fn export_batch(
        &self,
        events: &[EventEnvelope],
    ) -> Result<SinkExportReceipt, CoreError> {
        let destination = self.path.display().to_string();
        if events.is_empty() {
            return Ok(SinkExportReceipt {
                records_exported: 0,
                bytes_written: 0,
                destination,
            });
        }

        let payload = serialize_ndjson_batch(events)?;
        if let Some(parent) = self.path.parent() {
            ensure_private_dir(parent)?;
        }
        ensure_non_symlink(&self.path)?;

        let mut opts = OpenOptions::new();
        opts.create(true).append(true);
        #[cfg(unix)]
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);

        let mut file = opts
            .open(&self.path)
            .await
            .map_err(|e| map_open_error("open ndjson sink file", &self.path, e))?;
        set_unix_mode(&self.path, 0o600)?;

        file.write_all(&payload)
            .await
            .map_err(|e| storage_err("write ndjson sink batch", e))?;
        file.flush()
            .await
            .map_err(|e| storage_err("flush ndjson sink batch", e))?;
        file.sync_data()
            .await
            .map_err(|e| storage_err("sync ndjson sink batch", e))?;

        Ok(SinkExportReceipt {
            records_exported: events.len(),
            bytes_written: u64::try_from(payload.len()).unwrap_or(u64::MAX),
            destination,
        })
    }
}

/// Pure-Rust HTTP/1.1 NDJSON batch exporter over TCP for ClickHouse/OTLP/BYO analytical collectors.
#[derive(Debug, Clone)]
pub struct HttpBatchSink {
    addr: SocketAddr,
    host_header: String,
    path: String,
    timeout: Duration,
}

impl HttpBatchSink {
    pub fn new(
        addr: SocketAddr,
        host_header: impl Into<String>,
        path: impl Into<String>,
    ) -> Result<Self, CoreError> {
        let host_header = host_header.into();
        let path = path.into();
        require_non_blank("host_header", &host_header)?;
        require_non_blank("path", &path)?;
        if host_header.contains(['\r', '\n']) {
            return Err(CoreError::Validation {
                field: "host_header".to_owned(),
                reason: "header contains CR/LF".to_owned(),
            });
        }
        if !path.starts_with('/') || path.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(CoreError::Validation {
                field: "path".to_owned(),
                reason: "path must start with `/` without whitespace or control chars".to_owned(),
            });
        }

        Ok(Self {
            addr,
            host_header,
            path,
            timeout: Duration::from_secs(10),
        })
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub async fn export_batch(
        &self,
        events: &[EventEnvelope],
    ) -> Result<SinkExportReceipt, CoreError> {
        let destination = format!("http://{}{}", self.addr, self.path);
        if events.is_empty() {
            return Ok(SinkExportReceipt {
                records_exported: 0,
                bytes_written: 0,
                destination,
            });
        }

        let body = serialize_ndjson_batch(events)?;
        let header = format!(
            "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/x-ndjson\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            self.path,
            self.host_header,
            body.len()
        );
        let bytes_written = u64::try_from(body.len()).unwrap_or(u64::MAX);

        let status_line = tokio::time::timeout(self.timeout, async {
            let mut stream = TcpStream::connect(self.addr)
                .await
                .map_err(|e| CoreError::Transport(format!("connect `{destination}`: {e}")))?;
            stream
                .write_all(header.as_bytes())
                .await
                .map_err(|e| CoreError::Transport(format!("write HTTP header: {e}")))?;
            stream
                .write_all(&body)
                .await
                .map_err(|e| CoreError::Transport(format!("write HTTP body: {e}")))?;
            stream
                .flush()
                .await
                .map_err(|e| CoreError::Transport(format!("flush HTTP stream: {e}")))?;

            let mut reader = BufReader::new(stream).take(4096);
            let mut line = String::new();
            reader
                .read_line(&mut line)
                .await
                .map_err(|e| CoreError::Transport(format!("read HTTP status line: {e}")))?;
            Ok::<String, CoreError>(line)
        })
        .await
        .map_err(|_| {
            CoreError::Transport(format!(
                "HTTP batch export to `{destination}` timed out after {:?}",
                self.timeout
            ))
        })??;

        let code = parse_http_status_code(&status_line).ok_or_else(|| {
            CoreError::Transport(format!(
                "invalid HTTP status line from `{destination}`: `{}`",
                status_line.trim()
            ))
        })?;
        if !(200..300).contains(&code) {
            return Err(CoreError::Transport(format!(
                "sink `{destination}` returned HTTP {code}"
            )));
        }

        Ok(SinkExportReceipt {
            records_exported: events.len(),
            bytes_written,
            destination,
        })
    }
}

fn serialize_ndjson_batch(events: &[EventEnvelope]) -> Result<Vec<u8>, CoreError> {
    let mut out = Vec::new();
    for event in events {
        event.verify_integrity()?;
        serde_json::to_writer(&mut out, event)?;
        out.push(b'\n');
    }
    Ok(out)
}

fn parse_http_status_code(status_line: &str) -> Option<u16> {
    let mut parts = status_line.split_whitespace();
    let version = parts.next()?;
    if !version.starts_with("HTTP/1.") {
        return None;
    }
    parts.next()?.parse::<u16>().ok()
}
