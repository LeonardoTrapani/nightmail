//! Warm offline headless-Chromium Chrome DevTools Protocol (CDP) renderer for visual preview images
//! (`renderCampaignPreviewImage`, `renderCampaignTemplatePreviewImage`).
//!
//! Connects strictly to the operator-configured loopback literal (`127.0.0.1` or `[::1]`) from
//! `NIGHTMAIL_BROWSER_CDP_URL` using a minimal RFC 6455 client WebSocket over `tokio::net::TcpStream`
//! (no extra WebSocket crate). Each render:
//! 1. Requires a caller-held bounded concurrency permit from `Renderer::reserve` (via `try_acquire_owned`,
//!    never queued -> `CdpError::Busy`), acquired before reading inline assets and held through storing the PNG.
//! 2. Fetches `/json/version` and verifies `webSocketDebuggerUrl` stays on the exact same `SocketAddr`.
//! 3. Creates an isolated incognito browser context (`Target.createBrowserContext { disposeOnDetach: true }`).
//! 4. Opens `about:blank` at `720x900` (`deviceScaleFactor: 1`), disables JS, and blocks all non-`data:`/`about:`
//!    network requests via `Network.setBlockedURLs`.
//! 5. Loads the HTML via `Page.setDocumentContent`, waits for that session's `Page.loadEventFired` within the
//!    shared deadline, locates `body > table` via `DOM.querySelector` + `DOM.getBoxModel` (no JS evaluation),
//!    and captures a PNG via `Page.captureScreenshot` (`captureBeyondViewport: true`, `<= 8 MiB`, `10 s` deadline).
//! 6. Always disposes the browser context before returning.

use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use ring::digest::{SHA1_FOR_LEGACY_USE_ONLY, digest};
use ring::rand::{SecureRandom, SystemRandom};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::{Instant, timeout_at};

use crate::config::BrowserCdpUrl;

pub(crate) const VIEWPORT_WIDTH: u32 = 720;
pub(crate) const VIEWPORT_HEIGHT: u32 = 900;
pub(crate) const MAX_IMAGE_BYTES: usize = 8 * 1024 * 1024;
pub(crate) const MAX_CONCURRENT_RENDERS: usize = 2;
pub(crate) const RENDER_TIMEOUT: Duration = Duration::from_secs(10);

const CLEANUP_TIMEOUT: Duration = Duration::from_millis(750);
const MAX_HTTP_HEAD_BYTES: usize = 16 * 1024;
const MAX_VERSION_BODY_BYTES: usize = 64 * 1024;
/// Enough for an 8 MiB PNG encoded as base64 (~11.2 MiB) plus the CDP JSON-RPC envelope.
const MAX_WS_MESSAGE_BYTES: usize = 16 * 1024 * 1024;
const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

const BLOCKED_URLS: &[&str] = &[
    "http://*",
    "https://*",
    "ws://*",
    "wss://*",
    "file://*",
    "ftp://*",
    "blob:*",
    "filesystem:*",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CdpError {
    Busy,
    Timeout,
    ImageTooLarge,
    SelectorNotFound,
    Protocol(&'static str),
    Transport,
}

/// Held slot from `Renderer::reserve`; dropping it releases the render concurrency permit.
#[derive(Debug)]
pub(crate) struct RenderPermit(#[allow(dead_code)] OwnedSemaphorePermit);

#[derive(Debug)]
pub(crate) struct Renderer {
    slots: Arc<Semaphore>,
    render_timeout: Duration,
}

impl Default for Renderer {
    fn default() -> Self {
        Self::new(MAX_CONCURRENT_RENDERS, RENDER_TIMEOUT)
    }
}

impl Renderer {
    pub(crate) fn new(max_concurrent: usize, render_timeout: Duration) -> Self {
        Self {
            slots: Arc::new(Semaphore::new(max_concurrent.max(1))),
            render_timeout,
        }
    }

    /// Reserves one render slot without waiting, returning `CdpError::Busy` when all slots are held.
    pub(crate) fn reserve(&self) -> Result<RenderPermit, CdpError> {
        self.slots
            .clone()
            .try_acquire_owned()
            .map(RenderPermit)
            .map_err(|_| CdpError::Busy)
    }

    /// Renders `html` offline under a caller-held `RenderPermit` and screenshots `body > table` as a
    /// PNG (`<= 8 MiB`). The caller keeps the permit alive until the rendered preview is stored.
    pub(crate) async fn render_email_table(
        &self,
        _permit: &RenderPermit,
        cdp: &BrowserCdpUrl,
        html: &str,
    ) -> Result<Vec<u8>, CdpError> {
        let deadline = Instant::now() + self.render_timeout;
        let ws_path = fetch_ws_path(cdp, deadline).await?;
        let mut ws = WsClient::connect(cdp.addr(), cdp.authority(), &ws_path, deadline).await?;
        let mut next_id = 1u64;
        let mut context_id: Option<String> = None;
        let result = render_session(&mut ws, &mut next_id, &mut context_id, html, deadline).await;
        // Always dispose the isolated browser context even on error or deadline expiry.
        if let Some(ctx) = context_id {
            let cleanup_deadline = Instant::now() + CLEANUP_TIMEOUT;
            let _ = ws
                .call(
                    &mut next_id,
                    None,
                    "Target.disposeBrowserContext",
                    json!({ "browserContextId": ctx }),
                    cleanup_deadline,
                )
                .await
                .ok();
        }
        let close_deadline = Instant::now() + Duration::from_millis(200);
        let _ = ws.close(close_deadline).await.ok();
        result
    }
}

async fn render_session(
    ws: &mut WsClient,
    next_id: &mut u64,
    context_id: &mut Option<String>,
    html: &str,
    deadline: Instant,
) -> Result<Vec<u8>, CdpError> {
    let created = ws
        .call(
            next_id,
            None,
            "Target.createBrowserContext",
            json!({ "disposeOnDetach": true }),
            deadline,
        )
        .await?;
    let ctx = created
        .get("browserContextId")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or(CdpError::Protocol("missing_browser_context_id"))?
        .to_owned();
    *context_id = Some(ctx.clone());

    let target = ws
        .call(
            next_id,
            None,
            "Target.createTarget",
            json!({
                "url": "about:blank",
                "width": VIEWPORT_WIDTH,
                "height": VIEWPORT_HEIGHT,
                "browserContextId": ctx,
            }),
            deadline,
        )
        .await?;
    let target_id = target
        .get("targetId")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or(CdpError::Protocol("missing_target_id"))?
        .to_owned();

    let attached = ws
        .call(
            next_id,
            None,
            "Target.attachToTarget",
            json!({ "targetId": target_id, "flatten": true }),
            deadline,
        )
        .await?;
    let session = attached
        .get("sessionId")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or(CdpError::Protocol("missing_session_id"))?
        .to_owned();
    let sid = Some(session.as_str());

    let _ = ws
        .call(next_id, sid, "Page.enable", json!({}), deadline)
        .await?;
    let _ = ws
        .call(next_id, sid, "DOM.enable", json!({}), deadline)
        .await?;
    let _ = ws
        .call(next_id, sid, "Network.enable", json!({}), deadline)
        .await?;
    let _ = ws
        .call(
            next_id,
            sid,
            "Emulation.setScriptExecutionDisabled",
            json!({ "value": true }),
            deadline,
        )
        .await?;
    let _ = ws
        .call(
            next_id,
            sid,
            "Network.setBlockedURLs",
            json!({ "urls": BLOCKED_URLS }),
            deadline,
        )
        .await?;
    let _ = ws
        .call(
            next_id,
            sid,
            "Emulation.setDeviceMetricsOverride",
            json!({
                "width": VIEWPORT_WIDTH,
                "height": VIEWPORT_HEIGHT,
                "deviceScaleFactor": 1,
                "mobile": false,
            }),
            deadline,
        )
        .await?;

    let tree = ws
        .call(next_id, sid, "Page.getFrameTree", json!({}), deadline)
        .await?;
    let frame_id = tree
        .pointer("/frameTree/frame/id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or(CdpError::Protocol("missing_frame_id"))?
        .to_owned();

    // Arm before Page.setDocumentContent so a stale about:blank loadEventFired is ignored and an
    // interleaved Page.loadEventFired arriving ahead of the command reply is captured.
    ws.begin_load_wait(&session);
    let _ = ws
        .call(
            next_id,
            sid,
            "Page.setDocumentContent",
            json!({ "frameId": frame_id, "html": html }),
            deadline,
        )
        .await?;
    ws.wait_for_load_event(deadline).await?;

    let doc = ws
        .call(
            next_id,
            sid,
            "DOM.getDocument",
            json!({ "depth": 2, "pierce": false }),
            deadline,
        )
        .await?;
    let root_id = doc
        .pointer("/root/nodeId")
        .and_then(Value::as_i64)
        .filter(|&id| id > 0)
        .ok_or(CdpError::Protocol("missing_root_node"))?;

    let found = ws
        .call(
            next_id,
            sid,
            "DOM.querySelector",
            json!({ "nodeId": root_id, "selector": "body > table" }),
            deadline,
        )
        .await?;
    let table_id = found.get("nodeId").and_then(Value::as_i64).unwrap_or(0);
    if table_id <= 0 {
        return Err(CdpError::SelectorNotFound);
    }

    let box_model = ws
        .call(
            next_id,
            sid,
            "DOM.getBoxModel",
            json!({ "nodeId": table_id }),
            deadline,
        )
        .await?;
    let quad = box_model
        .pointer("/model/border")
        .and_then(Value::as_array)
        .ok_or(CdpError::Protocol("missing_box_model"))?;
    let (x, y, width, height) = quad_bounds(quad)?;

    let shot = ws
        .call(
            next_id,
            sid,
            "Page.captureScreenshot",
            json!({
                "format": "png",
                "fromSurface": true,
                "captureBeyondViewport": true,
                "clip": {
                    "x": x,
                    "y": y,
                    "width": width,
                    "height": height,
                    "scale": 1,
                },
            }),
            deadline,
        )
        .await?;
    let encoded = shot
        .get("data")
        .and_then(Value::as_str)
        .ok_or(CdpError::Protocol("missing_screenshot_data"))?;
    if encoded.len() / 4 * 3 > MAX_IMAGE_BYTES + 3 {
        return Err(CdpError::ImageTooLarge);
    }
    let png = BASE64
        .decode(encoded.as_bytes())
        .map_err(|_| CdpError::Protocol("invalid_screenshot_base64"))?;
    if png.is_empty() {
        return Err(CdpError::Protocol("empty_screenshot"));
    }
    if png.len() > MAX_IMAGE_BYTES {
        return Err(CdpError::ImageTooLarge);
    }
    Ok(png)
}

fn quad_bounds(quad: &[Value]) -> Result<(f64, f64, f64, f64), CdpError> {
    if quad.len() != 8 {
        return Err(CdpError::Protocol("invalid_box_quad"));
    }
    let mut xs = [0.0f64; 4];
    let mut ys = [0.0f64; 4];
    for i in 0..4 {
        let x = quad[i * 2]
            .as_f64()
            .filter(|v| v.is_finite())
            .ok_or(CdpError::Protocol("invalid_box_coord"))?;
        let y = quad[i * 2 + 1]
            .as_f64()
            .filter(|v| v.is_finite())
            .ok_or(CdpError::Protocol("invalid_box_coord"))?;
        xs[i] = x;
        ys[i] = y;
    }
    let min_x = xs.into_iter().fold(f64::INFINITY, f64::min);
    let max_x = xs.into_iter().fold(f64::NEG_INFINITY, f64::max);
    let min_y = ys.into_iter().fold(f64::INFINITY, f64::min);
    let max_y = ys.into_iter().fold(f64::NEG_INFINITY, f64::max);
    let width = max_x - min_x;
    let height = max_y - min_y;
    if !(width > 0.0 && height > 0.0 && width.is_finite() && height.is_finite()) {
        return Err(CdpError::SelectorNotFound);
    }
    Ok((min_x, min_y, width, height))
}

async fn at_deadline<T>(
    deadline: Instant,
    fut: impl std::future::Future<Output = Result<T, CdpError>>,
) -> Result<T, CdpError> {
    timeout_at(deadline, fut)
        .await
        .map_err(|_| CdpError::Timeout)?
}

async fn fetch_ws_path(cdp: &BrowserCdpUrl, deadline: Instant) -> Result<String, CdpError> {
    let mut stream = at_deadline(deadline, async {
        TcpStream::connect(cdp.addr())
            .await
            .map_err(|_| CdpError::Transport)
    })
    .await?;
    stream.set_nodelay(true).unwrap_or_default();
    let req = format!(
        "GET /json/version HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nAccept: application/json\r\n\r\n",
        cdp.authority()
    );
    at_deadline(deadline, async {
        stream
            .write_all(req.as_bytes())
            .await
            .map_err(|_| CdpError::Transport)
    })
    .await?;

    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    let limit = MAX_HTTP_HEAD_BYTES + MAX_VERSION_BODY_BYTES;
    loop {
        let n = at_deadline(deadline, async {
            stream
                .read(&mut chunk)
                .await
                .map_err(|_| CdpError::Transport)
        })
        .await?;
        if n == 0 {
            break;
        }
        if raw.len() + n > limit {
            return Err(CdpError::Protocol("version_response_too_large"));
        }
        raw.extend_from_slice(&chunk[..n]);
    }
    let sep = find_crlfcrlf(&raw).ok_or(CdpError::Protocol("invalid_version_http"))?;
    let head =
        std::str::from_utf8(&raw[..sep]).map_err(|_| CdpError::Protocol("version_head_utf8"))?;
    let body = &raw[sep + 4..];
    let status_line = head.lines().next().unwrap_or_default();
    if !status_line.starts_with("HTTP/1.1 200") && !status_line.starts_with("HTTP/1.0 200") {
        return Err(CdpError::Protocol("version_http_status"));
    }
    let is_chunked = head.lines().skip(1).any(|line| {
        line.split_once(':').is_some_and(|(k, v)| {
            k.trim().eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
        })
    });
    let decoded;
    let json_bytes = if is_chunked {
        decoded = decode_chunked(body, MAX_VERSION_BODY_BYTES)?;
        decoded.as_slice()
    } else {
        if body.len() > MAX_VERSION_BODY_BYTES {
            return Err(CdpError::Protocol("version_body_too_large"));
        }
        body
    };
    let parsed: Value =
        serde_json::from_slice(json_bytes).map_err(|_| CdpError::Protocol("version_json"))?;
    let ws_url = parsed
        .get("webSocketDebuggerUrl")
        .and_then(Value::as_str)
        .ok_or(CdpError::Protocol("missing_ws_url"))?;
    validate_same_loopback_ws(ws_url, cdp.addr())
}

fn validate_same_loopback_ws(ws_url: &str, expected: SocketAddr) -> Result<String, CdpError> {
    let rest = ws_url
        .strip_prefix("ws://")
        .ok_or(CdpError::Protocol("ws_scheme_not_ws"))?;
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => return Err(CdpError::Protocol("ws_missing_path")),
    };
    if authority.contains('@')
        || authority.contains('%')
        || path.contains('\r')
        || path.contains('\n')
        || !path.bytes().all(|b| (0x21..=0x7e).contains(&b))
    {
        return Err(CdpError::Protocol("ws_url_invalid"));
    }
    let addr: SocketAddr = authority
        .parse()
        .map_err(|_| CdpError::Protocol("ws_authority_not_literal"))?;
    if !matches!(
        addr.ip(),
        IpAddr::V4(Ipv4Addr::LOCALHOST) | IpAddr::V6(Ipv6Addr::LOCALHOST)
    ) || addr != expected
    {
        return Err(CdpError::Protocol("ws_authority_mismatch"));
    }
    Ok(path.to_owned())
}

fn decode_chunked(mut input: &[u8], max_bytes: usize) -> Result<Vec<u8>, CdpError> {
    let mut out = Vec::new();
    loop {
        let Some(pos) = input.windows(2).position(|w| w == b"\r\n") else {
            return Err(CdpError::Protocol("chunked_eof"));
        };
        let size_str = std::str::from_utf8(&input[..pos])
            .map_err(|_| CdpError::Protocol("chunked_size"))?
            .split(';')
            .next()
            .unwrap_or_default()
            .trim();
        let size =
            usize::from_str_radix(size_str, 16).map_err(|_| CdpError::Protocol("chunked_size"))?;
        input = &input[pos + 2..];
        if size == 0 {
            return Ok(out);
        }
        if out.len().saturating_add(size) > max_bytes || input.len() < size + 2 {
            return Err(CdpError::Protocol("chunked_bounds"));
        }
        out.extend_from_slice(&input[..size]);
        if &input[size..size + 2] != b"\r\n" {
            return Err(CdpError::Protocol("chunked_crlf"));
        }
        input = &input[size + 2..];
    }
}

fn find_crlfcrlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

struct WsClient {
    stream: TcpStream,
    buf: VecDeque<u8>,
    rng: SystemRandom,
    load_session: Option<String>,
    load_fired: bool,
}

impl WsClient {
    async fn connect(
        addr: SocketAddr,
        authority: &str,
        path: &str,
        deadline: Instant,
    ) -> Result<Self, CdpError> {
        let mut stream = at_deadline(deadline, async {
            TcpStream::connect(addr)
                .await
                .map_err(|_| CdpError::Transport)
        })
        .await?;
        stream.set_nodelay(true).unwrap_or_default();
        let rng = SystemRandom::new();
        let mut nonce = [0u8; 16];
        rng.fill(&mut nonce)
            .map_err(|_| CdpError::Protocol("rng_failed"))?;
        let key = BASE64.encode(nonce);
        let mut accept_in = Vec::with_capacity(key.len() + WS_GUID.len());
        accept_in.extend_from_slice(key.as_bytes());
        accept_in.extend_from_slice(WS_GUID.as_bytes());
        let expected_accept = BASE64.encode(digest(&SHA1_FOR_LEGACY_USE_ONLY, &accept_in).as_ref());

        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: {authority}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
        );
        at_deadline(deadline, async {
            stream
                .write_all(req.as_bytes())
                .await
                .map_err(|_| CdpError::Transport)
        })
        .await?;

        let mut raw = Vec::with_capacity(512);
        let mut tmp = [0u8; 1024];
        let sep = loop {
            if let Some(pos) = find_crlfcrlf(&raw) {
                break pos;
            }
            if raw.len() >= MAX_HTTP_HEAD_BYTES {
                return Err(CdpError::Protocol("ws_handshake_too_large"));
            }
            let n = at_deadline(deadline, async {
                stream.read(&mut tmp).await.map_err(|_| CdpError::Transport)
            })
            .await?;
            if n == 0 {
                return Err(CdpError::Protocol("ws_handshake_eof"));
            }
            raw.extend_from_slice(&tmp[..n]);
        };
        let head = std::str::from_utf8(&raw[..sep])
            .map_err(|_| CdpError::Protocol("ws_handshake_utf8"))?;
        let mut lines = head.lines();
        let status = lines.next().unwrap_or_default();
        if !status.starts_with("HTTP/1.1 101") {
            return Err(CdpError::Protocol("ws_handshake_status"));
        }
        let mut has_upgrade = false;
        let mut has_conn = false;
        let mut accept_ok = false;
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                let k = k.trim();
                let v = v.trim();
                if k.eq_ignore_ascii_case("upgrade") && v.eq_ignore_ascii_case("websocket") {
                    has_upgrade = true;
                } else if k.eq_ignore_ascii_case("connection")
                    && v.split(',')
                        .any(|t| t.trim().eq_ignore_ascii_case("upgrade"))
                {
                    has_conn = true;
                } else if k.eq_ignore_ascii_case("sec-websocket-accept") && v == expected_accept {
                    accept_ok = true;
                }
            }
        }
        if !(has_upgrade && has_conn && accept_ok) {
            return Err(CdpError::Protocol("ws_handshake_headers"));
        }
        let mut buf = VecDeque::new();
        buf.extend(&raw[sep + 4..]);
        Ok(Self {
            stream,
            buf,
            rng,
            load_session: None,
            load_fired: false,
        })
    }

    fn begin_load_wait(&mut self, session_id: &str) {
        self.load_session = Some(session_id.to_owned());
        self.load_fired = false;
    }

    fn record_event(&mut self, val: &Value) {
        if val.get("id").is_none()
            && val.get("method").and_then(Value::as_str) == Some("Page.loadEventFired")
            && self.load_session.is_some()
            && val.get("sessionId").and_then(Value::as_str) == self.load_session.as_deref()
        {
            self.load_fired = true;
        }
    }

    async fn wait_for_load_event(&mut self, deadline: Instant) -> Result<(), CdpError> {
        while !self.load_fired {
            let text = self.read_text(deadline).await?;
            let val: Value =
                serde_json::from_str(&text).map_err(|_| CdpError::Protocol("cdp_decode"))?;
            self.record_event(&val);
        }
        Ok(())
    }

    async fn read_exact(&mut self, out: &mut [u8], deadline: Instant) -> Result<(), CdpError> {
        let mut filled = 0;
        while filled < out.len() && !self.buf.is_empty() {
            if let Some(b) = self.buf.pop_front() {
                out[filled] = b;
                filled += 1;
            }
        }
        while filled < out.len() {
            let n = at_deadline(deadline, async {
                self.stream
                    .read(&mut out[filled..])
                    .await
                    .map_err(|_| CdpError::Transport)
            })
            .await?;
            if n == 0 {
                return Err(CdpError::Protocol("ws_eof"));
            }
            filled += n;
        }
        Ok(())
    }

    async fn write_frame(
        &mut self,
        opcode: u8,
        payload: &[u8],
        deadline: Instant,
    ) -> Result<(), CdpError> {
        let mut mask = [0u8; 4];
        self.rng
            .fill(&mut mask)
            .map_err(|_| CdpError::Protocol("rng_failed"))?;
        let mut header = [0u8; 14];
        header[0] = 0x80 | (opcode & 0x0f);
        let len = payload.len();
        let hlen = if len <= 125 {
            header[1] = 0x80 | (len as u8);
            2
        } else if len <= 65_535 {
            header[1] = 0x80 | 126;
            let be = (len as u16).to_be_bytes();
            header[2] = be[0];
            header[3] = be[1];
            4
        } else {
            header[1] = 0x80 | 127;
            let be = (len as u64).to_be_bytes();
            header[2..10].copy_from_slice(&be);
            10
        };
        header[hlen..hlen + 4].copy_from_slice(&mask);
        let mut masked = Vec::with_capacity(len);
        for (i, &b) in payload.iter().enumerate() {
            masked.push(b ^ mask[i & 3]);
        }
        let head_slice = &header[..hlen + 4];
        at_deadline(deadline, async {
            self.stream
                .write_all(head_slice)
                .await
                .map_err(|_| CdpError::Transport)?;
            if !masked.is_empty() {
                self.stream
                    .write_all(&masked)
                    .await
                    .map_err(|_| CdpError::Transport)?;
            }
            Ok(())
        })
        .await
    }

    async fn read_text(&mut self, deadline: Instant) -> Result<String, CdpError> {
        let mut assembled = Vec::new();
        let mut in_text = false;
        loop {
            let mut hdr = [0u8; 2];
            self.read_exact(&mut hdr, deadline).await?;
            let fin = (hdr[0] & 0x80) != 0;
            let rsv = hdr[0] & 0x70;
            let opcode = hdr[0] & 0x0f;
            let masked = (hdr[1] & 0x80) != 0;
            if rsv != 0 || masked {
                return Err(CdpError::Protocol("ws_invalid_frame"));
            }
            let raw_len = hdr[1] & 0x7f;
            let len: usize = if raw_len <= 125 {
                usize::from(raw_len)
            } else if raw_len == 126 {
                let mut ext = [0u8; 2];
                self.read_exact(&mut ext, deadline).await?;
                usize::from(u16::from_be_bytes(ext))
            } else {
                let mut ext = [0u8; 8];
                self.read_exact(&mut ext, deadline).await?;
                let v = u64::from_be_bytes(ext);
                usize::try_from(v).map_err(|_| CdpError::Protocol("ws_frame_too_large"))?
            };
            let is_control = (opcode & 0x08) != 0;
            if is_control && (!fin || len > 125) {
                return Err(CdpError::Protocol("ws_invalid_control"));
            }
            if len > MAX_WS_MESSAGE_BYTES
                || (!is_control && assembled.len().saturating_add(len) > MAX_WS_MESSAGE_BYTES)
            {
                return Err(CdpError::ImageTooLarge);
            }
            let mut payload = vec![0u8; len];
            if len > 0 {
                self.read_exact(&mut payload, deadline).await?;
            }
            match opcode {
                0x08 => return Err(CdpError::Protocol("ws_closed")),
                0x09 => {
                    self.write_frame(0x0a, &payload, deadline).await?;
                }
                0x0a => {}
                0x01 if !in_text => {
                    assembled.extend_from_slice(&payload);
                    if fin {
                        return String::from_utf8(assembled)
                            .map_err(|_| CdpError::Protocol("ws_text_utf8"));
                    }
                    in_text = true;
                }
                0x00 if in_text => {
                    assembled.extend_from_slice(&payload);
                    if fin {
                        return String::from_utf8(assembled)
                            .map_err(|_| CdpError::Protocol("ws_text_utf8"));
                    }
                }
                _ => return Err(CdpError::Protocol("ws_unexpected_opcode")),
            }
        }
    }

    async fn call(
        &mut self,
        next_id: &mut u64,
        session_id: Option<&str>,
        method: &str,
        params: Value,
        deadline: Instant,
    ) -> Result<Value, CdpError> {
        let id = *next_id;
        *next_id = next_id.saturating_add(1);
        let msg = match session_id {
            Some(sid) => json!({ "id": id, "sessionId": sid, "method": method, "params": params }),
            None => json!({ "id": id, "method": method, "params": params }),
        };
        let encoded = serde_json::to_vec(&msg).map_err(|_| CdpError::Protocol("cdp_encode"))?;
        self.write_frame(0x01, &encoded, deadline).await?;
        loop {
            let text = self.read_text(deadline).await?;
            let val: Value =
                serde_json::from_str(&text).map_err(|_| CdpError::Protocol("cdp_decode"))?;
            if val.get("id").and_then(Value::as_u64) != Some(id) {
                self.record_event(&val);
                continue;
            }
            if val.get("error").is_some() {
                return Err(CdpError::Protocol("cdp_command_error"));
            }
            return Ok(val.get("result").cloned().unwrap_or(Value::Null));
        }
    }

    async fn close(&mut self, deadline: Instant) -> Result<(), CdpError> {
        let _ = self.write_frame(0x08, &[], deadline).await.ok();
        at_deadline(deadline, async {
            self.stream
                .shutdown()
                .await
                .map_err(|_| CdpError::Transport)
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use tokio::net::TcpListener;

    async fn read_ws_client_frame(stream: &mut TcpStream) -> Option<(u8, Vec<u8>)> {
        let mut hdr = [0u8; 2];
        stream.read_exact(&mut hdr).await.ok()?;
        let opcode = hdr[0] & 0x0f;
        assert_ne!(hdr[1] & 0x80, 0, "client frames must be masked");
        let raw = hdr[1] & 0x7f;
        let len = if raw <= 125 {
            usize::from(raw)
        } else if raw == 126 {
            let mut ext = [0u8; 2];
            stream.read_exact(&mut ext).await.ok()?;
            usize::from(u16::from_be_bytes(ext))
        } else {
            let mut ext = [0u8; 8];
            stream.read_exact(&mut ext).await.ok()?;
            u64::from_be_bytes(ext) as usize
        };
        let mut mask = [0u8; 4];
        stream.read_exact(&mut mask).await.ok()?;
        let mut data = vec![0u8; len];
        if len > 0 {
            stream.read_exact(&mut data).await.ok()?;
        }
        for (i, b) in data.iter_mut().enumerate() {
            *b ^= mask[i & 3];
        }
        Some((opcode, data))
    }

    async fn write_ws_server_frame(stream: &mut TcpStream, fin: bool, opcode: u8, payload: &[u8]) {
        let mut out = Vec::with_capacity(payload.len() + 10);
        out.push(if fin { 0x80 } else { 0x00 } | opcode);
        if payload.len() <= 125 {
            out.push(payload.len() as u8);
        } else if payload.len() <= 65_535 {
            out.push(126);
            out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        } else {
            out.push(127);
            out.extend_from_slice(&(payload.len() as u64).to_be_bytes());
        }
        out.extend_from_slice(payload);
        stream.write_all(&out).await.unwrap();
    }

    #[derive(Clone, Copy)]
    enum LoadEvent {
        Interleaved,
        Delayed(u64),
        Never,
    }

    async fn render_once(
        renderer: &Renderer,
        url: &BrowserCdpUrl,
        html: &str,
    ) -> Result<Vec<u8>, CdpError> {
        let permit = renderer.reserve()?;
        renderer.render_email_table(&permit, url, html).await
    }

    async fn spawn_mock_cdp(
        missing_table: bool,
        png_bytes: Vec<u8>,
        override_ws_url: Option<String>,
        delay_ms: u64,
        load_event: LoadEvent,
    ) -> (SocketAddr, Arc<Mutex<Vec<String>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let methods = Arc::new(Mutex::new(Vec::new()));
        let methods_bg = methods.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener.accept().await else {
                    break;
                };
                let methods = methods_bg.clone();
                let png = png_bytes.clone();
                let ov = override_ws_url.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    if req.starts_with("GET /json/version ") {
                        let url =
                            ov.unwrap_or_else(|| format!("ws://{addr}/devtools/browser/test"));
                        let body = json!({ "webSocketDebuggerUrl": url }).to_string();
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = s.write_all(resp.as_bytes()).await.ok();
                        return;
                    }
                    let key = req
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.eq_ignore_ascii_case("sec-websocket-key")
                                .then(|| v.trim().to_owned())
                        })
                        .unwrap();
                    let accept = BASE64.encode(
                        digest(
                            &SHA1_FOR_LEGACY_USE_ONLY,
                            format!("{key}{WS_GUID}").as_bytes(),
                        )
                        .as_ref(),
                    );
                    let resp = format!(
                        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
                    );
                    s.write_all(resp.as_bytes()).await.unwrap();
                    if delay_ms > 0 {
                        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                    }
                    let mut pending_load: Option<std::pin::Pin<Box<tokio::time::Sleep>>> = None;
                    loop {
                        let frame = if let Some(timer) = pending_load.as_mut() {
                            tokio::select! {
                                frame = read_ws_client_frame(&mut s) => frame,
                                () = timer.as_mut() => {
                                    pending_load = None;
                                    let other = json!({ "method": "Page.loadEventFired", "sessionId": "sid_other", "params": {} }).to_string();
                                    write_ws_server_frame(&mut s, true, 0x01, other.as_bytes()).await;
                                    methods.lock().unwrap().push("event:Page.loadEventFired".to_owned());
                                    let ev = json!({ "method": "Page.loadEventFired", "sessionId": "sid_1", "params": {} }).to_string();
                                    write_ws_server_frame(&mut s, true, 0x01, ev.as_bytes()).await;
                                    continue;
                                }
                            }
                        } else {
                            read_ws_client_frame(&mut s).await
                        };
                        let Some((op, data)) = frame else {
                            break;
                        };
                        if op == 0x08 || op == 0x0a {
                            continue;
                        }
                        let msg: Value = serde_json::from_slice(&data).unwrap();
                        let id = msg["id"].as_u64().unwrap();
                        let method = msg["method"].as_str().unwrap().to_owned();
                        methods.lock().unwrap().push(method.clone());
                        if method == "Page.setDocumentContent"
                            && matches!(load_event, LoadEvent::Interleaved)
                        {
                            // Exercise ping/pong + interleaved event before replying.
                            write_ws_server_frame(&mut s, true, 0x09, b"hi").await;
                            let ev = json!({ "method": "Page.loadEventFired", "sessionId": "sid_1", "params": {} })
                                .to_string();
                            write_ws_server_frame(&mut s, true, 0x01, ev.as_bytes()).await;
                        }
                        let result = match method.as_str() {
                            "Target.createBrowserContext" => json!({ "browserContextId": "ctx_1" }),
                            "Target.createTarget" => json!({ "targetId": "tgt_1" }),
                            "Target.attachToTarget" => json!({ "sessionId": "sid_1" }),
                            "Page.getFrameTree" => {
                                json!({ "frameTree": { "frame": { "id": "frm_1" } } })
                            }
                            "DOM.getDocument" => json!({ "root": { "nodeId": 10 } }),
                            "DOM.querySelector" => {
                                json!({ "nodeId": if missing_table { 0 } else { 42 } })
                            }
                            "DOM.getBoxModel" => {
                                json!({ "model": { "border": [0, 10, 600, 10, 600, 410, 0, 410] } })
                            }
                            "Page.captureScreenshot" => json!({ "data": BASE64.encode(&png) }),
                            _ => json!({}),
                        };
                        let reply = json!({ "id": id, "result": result }).to_string();
                        if method == "Page.captureScreenshot" && reply.len() > 20 {
                            let (a, b) = reply.as_bytes().split_at(reply.len() / 2);
                            write_ws_server_frame(&mut s, false, 0x01, a).await;
                            write_ws_server_frame(&mut s, true, 0x00, b).await;
                        } else {
                            write_ws_server_frame(&mut s, true, 0x01, reply.as_bytes()).await;
                        }
                        if method == "Page.enable" && matches!(load_event, LoadEvent::Delayed(_)) {
                            // Stale about:blank load event before Page.setDocumentContent must be ignored.
                            let stale = json!({ "method": "Page.loadEventFired", "sessionId": "sid_1", "params": {} }).to_string();
                            write_ws_server_frame(&mut s, true, 0x01, stale.as_bytes()).await;
                        }
                        if method == "Page.setDocumentContent"
                            && let LoadEvent::Delayed(ms) = load_event
                        {
                            let dcl = json!({ "method": "Page.domContentEventFired", "sessionId": "sid_1", "params": {} }).to_string();
                            write_ws_server_frame(&mut s, true, 0x01, dcl.as_bytes()).await;
                            pending_load =
                                Some(Box::pin(tokio::time::sleep(Duration::from_millis(ms))));
                        }
                    }
                });
            }
        });
        (addr, methods)
    }

    #[tokio::test]
    async fn renders_table_and_disposes_context() {
        let sample = b"\x89PNG\r\n\x1a\nhello".to_vec();
        let (addr, methods) =
            spawn_mock_cdp(false, sample.clone(), None, 0, LoadEvent::Interleaved).await;
        let url = BrowserCdpUrl::parse(&format!("http://{addr}")).unwrap();
        let renderer = Renderer::new(2, Duration::from_secs(5));
        let png = render_once(&renderer, &url, "<table><tr><td>ok</td></tr></table>")
            .await
            .unwrap();
        assert_eq!(png, sample);
        let seen = methods.lock().unwrap().clone();
        assert!(seen.contains(&"Emulation.setScriptExecutionDisabled".to_owned()));
        assert!(seen.contains(&"Network.setBlockedURLs".to_owned()));
        assert_eq!(
            seen.last().map(String::as_str),
            Some("Target.disposeBrowserContext")
        );
    }

    #[tokio::test]
    async fn waits_for_matching_load_event_and_times_out_when_missing() {
        let sample = b"\x89PNG\r\n\x1a\ndelayed".to_vec();
        let (addr, methods) =
            spawn_mock_cdp(false, sample.clone(), None, 0, LoadEvent::Delayed(60)).await;
        let url = BrowserCdpUrl::parse(&format!("http://{addr}")).unwrap();
        let renderer = Renderer::new(2, Duration::from_secs(5));
        let png = render_once(&renderer, &url, "<table><tr><td>ok</td></tr></table>")
            .await
            .unwrap();
        assert_eq!(png, sample);
        let seen = methods.lock().unwrap().clone();
        let set_pos = seen
            .iter()
            .position(|m| m == "Page.setDocumentContent")
            .unwrap();
        let load_pos = seen
            .iter()
            .position(|m| m == "event:Page.loadEventFired")
            .unwrap();
        let doc_pos = seen.iter().position(|m| m == "DOM.getDocument").unwrap();
        assert!(set_pos < load_pos && load_pos < doc_pos, "{seen:?}");

        let (hang_addr, hang_methods) =
            spawn_mock_cdp(false, vec![1], None, 0, LoadEvent::Never).await;
        let hang_url = BrowserCdpUrl::parse(&format!("http://{hang_addr}")).unwrap();
        let err = render_once(
            &Renderer::new(2, Duration::from_millis(80)),
            &hang_url,
            "<table></table>",
        )
        .await
        .unwrap_err();
        assert_eq!(err, CdpError::Timeout);
        let hang_seen = hang_methods.lock().unwrap().clone();
        assert!(
            !hang_seen.iter().any(|m| m == "DOM.getDocument"),
            "{hang_seen:?}"
        );
        assert_eq!(
            hang_seen.last().map(String::as_str),
            Some("Target.disposeBrowserContext")
        );
    }

    #[tokio::test]
    async fn missing_selector_still_disposes_context() {
        let (addr, methods) =
            spawn_mock_cdp(true, vec![1, 2, 3], None, 0, LoadEvent::Interleaved).await;
        let url = BrowserCdpUrl::parse(&format!("http://{addr}")).unwrap();
        let renderer = Renderer::new(2, Duration::from_secs(5));
        let err = render_once(&renderer, &url, "<p>no table</p>")
            .await
            .unwrap_err();
        assert_eq!(err, CdpError::SelectorNotFound);
        let seen = methods.lock().unwrap().clone();
        assert_eq!(
            seen.last().map(String::as_str),
            Some("Target.disposeBrowserContext")
        );
    }

    #[tokio::test]
    async fn rejects_mismatched_ws_host_oversize_png_and_busy() {
        let (bad_addr, _) = spawn_mock_cdp(
            false,
            vec![1],
            Some("ws://169.254.169.254:9222/devtools/browser/x".to_owned()),
            0,
            LoadEvent::Interleaved,
        )
        .await;
        let bad_url = BrowserCdpUrl::parse(&format!("http://{bad_addr}")).unwrap();
        assert_eq!(
            render_once(
                &Renderer::new(2, Duration::from_secs(2)),
                &bad_url,
                "<table></table>"
            )
            .await
            .unwrap_err(),
            CdpError::Protocol("ws_authority_mismatch")
        );

        let (big_addr, _) = spawn_mock_cdp(
            false,
            vec![0u8; MAX_IMAGE_BYTES + 1],
            None,
            0,
            LoadEvent::Interleaved,
        )
        .await;
        let big_url = BrowserCdpUrl::parse(&format!("http://{big_addr}")).unwrap();
        assert_eq!(
            render_once(
                &Renderer::new(2, Duration::from_secs(5)),
                &big_url,
                "<table></table>"
            )
            .await
            .unwrap_err(),
            CdpError::ImageTooLarge
        );

        let (slow_addr, _) =
            spawn_mock_cdp(false, vec![1, 2], None, 0, LoadEvent::Interleaved).await;
        let slow_url = BrowserCdpUrl::parse(&format!("http://{slow_addr}")).unwrap();
        let one = Renderer::new(1, Duration::from_secs(5));
        let permit = one.reserve().unwrap();
        assert_eq!(one.reserve().unwrap_err(), CdpError::Busy);
        assert_eq!(
            one.render_email_table(&permit, &slow_url, "<table></table>")
                .await
                .unwrap(),
            vec![1, 2]
        );
        // Slot stays held after render_email_table returns until the caller drops the permit (e.g. after S3 PUT).
        assert_eq!(one.reserve().unwrap_err(), CdpError::Busy);
        drop(permit);
        assert!(one.reserve().is_ok());
    }
}
