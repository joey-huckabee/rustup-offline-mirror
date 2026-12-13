//! Bridge ureq's HTTP transport to our explicit Rustls configuration.
//!
//! ureq 3's TLS settings cannot add trust anchors to Mozilla's store. This small
//! adapter preserves our existing RootCertStore and diagnostics verifier, leaving
//! every TLS decision to Rustls. It uses ureq's TCP/CONNECT transports and timeouts.
use rustls::{pki_types::ServerName, ClientConfig, ClientConnection, StreamOwned};
use std::{
    fmt,
    io::{Read, Write},
    sync::Arc,
};
use ureq::unversioned::{
    resolver::DefaultResolver,
    transport::{
        time, Buffers, ConnectProxyConnector, ConnectionDetails, Connector, Either, LazyBuffers,
        NextTimeout, TcpConnector, Transport, TransportAdapter,
    },
};

pub(super) fn agent(config: ureq::config::Config, tls: Arc<ClientConfig>) -> ureq::Agent {
    let connector =
        ().chain(ConnectProxyConnector::default())
            .chain(TcpConnector::default())
            .chain(TlsConnector(tls));
    ureq::Agent::with_parts(config, connector, DefaultResolver::default())
}
struct TlsConnector(Arc<ClientConfig>);
impl fmt::Debug for TlsConnector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TlsConnector")
    }
}
impl<In: Transport> Connector<In> for TlsConnector {
    type Out = Either<In, TlsTransport>;
    fn connect(
        &self,
        details: &ConnectionDetails,
        chained: Option<In>,
    ) -> Result<Option<Self::Out>, ureq::Error> {
        let Some(transport) = chained else {
            return Ok(None);
        };
        if !details.needs_tls() || transport.is_tls() {
            return Ok(Some(Either::A(transport)));
        }
        let host = details
            .uri
            .host()
            .ok_or(ureq::Error::Tls("missing TLS host"))?;
        let host = host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(host);
        let name = ServerName::try_from(host.to_owned())
            .map_err(|_| ureq::Error::Tls("invalid TLS host"))?;
        let mut connection = ClientConnection::new(self.0.clone(), name)?;
        let mut socket = TransportAdapter::new(transport.boxed(), details.current_time.clone());
        // Keep the remaining connection budget after TCP/proxy negotiation. The
        // adapter decreases it during the handshake; idle limits still apply to
        // each underlying read/write, not to the total transfer afterwards.
        let mut timeout = details.timeout;
        if let (
            time::Duration::Exact(limit),
            time::Instant::Exact(start),
            time::Instant::Exact(now),
        ) = (timeout.after, details.now, (details.current_time)())
        {
            timeout.after =
                time::Duration::Exact(limit.saturating_sub(now.saturating_duration_since(start)));
        }
        socket.set_timeout(timeout);
        connection.complete_io(&mut socket).map_err(|e| {
            // Rustls certificate errors arrive wrapped in io::Error.
            if e.get_ref().is_some_and(|e| e.is::<rustls::Error>()) {
                ureq::Error::Tls("TLS verification or handshake failed")
            } else {
                ureq::Error::Io(e)
            }
        })?;
        Ok(Some(Either::B(TlsTransport {
            buffers: LazyBuffers::new(
                details.config.input_buffer_size(),
                details.config.output_buffer_size(),
            ),
            stream: StreamOwned::new(connection, socket),
        })))
    }
}
struct TlsTransport {
    buffers: LazyBuffers,
    stream: StreamOwned<ClientConnection, TransportAdapter>,
}
impl fmt::Debug for TlsTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TlsTransport")
    }
}
impl Transport for TlsTransport {
    fn buffers(&mut self) -> &mut dyn Buffers {
        &mut self.buffers
    }
    fn transmit_output(&mut self, amount: usize, timeout: NextTimeout) -> Result<(), ureq::Error> {
        self.stream.get_mut().set_timeout(timeout);
        self.stream.write_all(&self.buffers.output()[..amount])?;
        Ok(())
    }
    fn await_input(&mut self, timeout: NextTimeout) -> Result<bool, ureq::Error> {
        self.stream.get_mut().set_timeout(timeout);
        let amount = self.stream.read(self.buffers.input_append_buf())?;
        self.buffers.input_appended(amount);
        Ok(amount > 0)
    }
    fn is_open(&mut self) -> bool {
        self.stream.get_mut().get_mut().is_open()
    }
    fn is_tls(&self) -> bool {
        true
    }
}
