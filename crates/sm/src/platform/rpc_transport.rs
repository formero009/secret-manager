use std::future::Future;
use std::io::{Read, Write};
use std::path::Path;
use std::pin::Pin;

use sm_core::platform::private_fs;
use tokio::io::{AsyncRead, AsyncWrite};

type AcceptFuture<'a, S> = Pin<Box<dyn Future<Output = std::io::Result<S>> + Send + 'a>>;
type ConnectFuture<'a, S> = Pin<Box<dyn Future<Output = std::io::Result<S>> + Send + 'a>>;

/// Local RPC transport seam.  The daemon and client only know about framed
/// byte streams; endpoint permissions and connection mechanics stay in an
/// adapter.
pub trait LocalRpcTransport: Clone + Copy + Send + Sync + 'static {
    type Stream: AsyncRead + AsyncWrite + Unpin + Send + 'static;
    type Listener: Send + 'static;
    type BlockingStream: Read + Write + Send + 'static;

    fn bind(&self, endpoint: &Path) -> std::io::Result<Self::Listener>;
    fn accept<'a>(&self, listener: &'a mut Self::Listener) -> AcceptFuture<'a, Self::Stream>;
    fn connect<'a>(&self, endpoint: &'a Path) -> ConnectFuture<'a, Self::Stream>;
    fn connect_blocking(&self, endpoint: &Path) -> std::io::Result<Self::BlockingStream>;
    fn probe(&self, endpoint: &Path) -> bool;
    fn remove(&self, endpoint: &Path) -> std::io::Result<()>;
}

#[cfg(unix)]
mod unix {
    use super::*;
    use std::fs;
    use std::os::unix::net::UnixStream as BlockingUnixStream;
    use tokio::net::{UnixListener, UnixStream};

    #[derive(Debug, Clone, Copy, Default)]
    pub(crate) struct UnixRpcTransport;

    impl LocalRpcTransport for UnixRpcTransport {
        type Stream = UnixStream;
        type Listener = UnixListener;
        type BlockingStream = BlockingUnixStream;

        fn bind(&self, endpoint: &Path) -> std::io::Result<Self::Listener> {
            let listener = UnixListener::bind(endpoint)?;
            if let Err(error) = private_fs().set_private_endpoint(endpoint) {
                let _ = fs::remove_file(endpoint);
                return Err(std::io::Error::other(error.to_string()));
            }
            Ok(listener)
        }

        fn accept<'a>(&self, listener: &'a mut Self::Listener) -> AcceptFuture<'a, Self::Stream> {
            Box::pin(async move { listener.accept().await.map(|(stream, _)| stream) })
        }

        fn connect<'a>(&self, endpoint: &'a Path) -> ConnectFuture<'a, Self::Stream> {
            Box::pin(UnixStream::connect(endpoint))
        }

        fn connect_blocking(&self, endpoint: &Path) -> std::io::Result<Self::BlockingStream> {
            BlockingUnixStream::connect(endpoint)
        }

        fn probe(&self, endpoint: &Path) -> bool {
            endpoint.exists() && BlockingUnixStream::connect(endpoint).is_ok()
        }

        fn remove(&self, endpoint: &Path) -> std::io::Result<()> {
            match fs::remove_file(endpoint) {
                Ok(()) => Ok(()),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(error) => Err(error),
            }
        }
    }
}

#[cfg(not(unix))]
mod unsupported {
    use super::*;

    #[derive(Debug, Clone, Copy, Default)]
    pub(crate) struct UnsupportedRpcTransport;

    fn unsupported() -> std::io::Error {
        std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "local RPC transport is not implemented on this platform",
        )
    }

    impl LocalRpcTransport for UnsupportedRpcTransport {
        type Stream = tokio::io::DuplexStream;
        type Listener = ();
        type BlockingStream = std::io::Cursor<Vec<u8>>;

        fn bind(&self, _: &Path) -> std::io::Result<Self::Listener> {
            Err(unsupported())
        }
        fn accept<'a>(&self, _: &'a mut Self::Listener) -> AcceptFuture<'a, Self::Stream> {
            Box::pin(async { Err(unsupported()) })
        }
        fn connect<'a>(&self, _: &'a Path) -> ConnectFuture<'a, Self::Stream> {
            Box::pin(async { Err(unsupported()) })
        }
        fn connect_blocking(&self, _: &Path) -> std::io::Result<Self::BlockingStream> {
            Err(unsupported())
        }
        fn probe(&self, _: &Path) -> bool {
            false
        }
        fn remove(&self, _: &Path) -> std::io::Result<()> {
            Err(unsupported())
        }
    }
}

#[cfg(unix)]
pub type PlatformRpcTransport = unix::UnixRpcTransport;
#[cfg(not(unix))]
pub type PlatformRpcTransport = unsupported::UnsupportedRpcTransport;

pub type RpcStream = <PlatformRpcTransport as LocalRpcTransport>::Stream;
pub type RpcListener = <PlatformRpcTransport as LocalRpcTransport>::Listener;
pub type BlockingRpcStream = <PlatformRpcTransport as LocalRpcTransport>::BlockingStream;

pub fn local_rpc_transport() -> PlatformRpcTransport {
    PlatformRpcTransport::default()
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    #[tokio::test]
    async fn transport_contract_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let endpoint = dir.path().join("smd.sock");
        let transport = local_rpc_transport();
        let mut listener = transport.bind(&endpoint).unwrap();
        let server_transport = transport;
        let server = tokio::spawn(async move {
            let stream = server_transport.accept(&mut listener).await.unwrap();
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            assert_eq!(line, "ping\n");
            reader.get_mut().write_all(b"pong\n").await.unwrap();
        });

        let mut client = transport.connect(&endpoint).await.unwrap();
        client.write_all(b"ping\n").await.unwrap();
        let mut response = String::new();
        BufReader::new(client)
            .read_line(&mut response)
            .await
            .unwrap();
        assert_eq!(response, "pong\n");
        server.await.unwrap();
        assert!(!transport.probe(&endpoint));
        transport.remove(&endpoint).unwrap();
    }
}
