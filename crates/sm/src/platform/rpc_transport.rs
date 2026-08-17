use std::future::Future;
use std::io::{Read, Write};
use std::path::Path;
use std::pin::Pin;

use sm_core::platform::private_fs;
use tokio::io::{AsyncRead, AsyncWrite};

use super::process::{process_control, ExecutableIdentity};

type AcceptFuture<'a, S> = Pin<Box<dyn Future<Output = std::io::Result<S>> + Send + 'a>>;
type ConnectFuture<'a, S> = Pin<Box<dyn Future<Output = std::io::Result<S>> + Send + 'a>>;

/// Identity observed from the local transport before any bearer token is sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerIdentity {
    pub pid: i32,
    pub uid: u32,
    pub executable: ExecutableIdentity,
}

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
    fn peer_identity(&self, stream: &Self::Stream) -> std::io::Result<ServerIdentity>;
    fn peer_identity_blocking(
        &self,
        stream: &Self::BlockingStream,
    ) -> std::io::Result<ServerIdentity>;
    fn probe(&self, endpoint: &Path) -> std::io::Result<ServerIdentity>;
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

        fn peer_identity(&self, stream: &Self::Stream) -> std::io::Result<ServerIdentity> {
            use std::os::unix::io::AsRawFd;

            peer_identity_from_fd(stream.as_raw_fd())
        }

        fn peer_identity_blocking(
            &self,
            stream: &Self::BlockingStream,
        ) -> std::io::Result<ServerIdentity> {
            use std::os::unix::io::AsRawFd;

            peer_identity_from_fd(stream.as_raw_fd())
        }

        fn probe(&self, endpoint: &Path) -> std::io::Result<ServerIdentity> {
            let stream = BlockingUnixStream::connect(endpoint)?;
            use std::os::unix::io::AsRawFd;

            peer_identity_from_fd(stream.as_raw_fd())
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
        fn peer_identity(&self, _: &Self::Stream) -> std::io::Result<ServerIdentity> {
            Err(unsupported())
        }
        fn peer_identity_blocking(
            &self,
            _: &Self::BlockingStream,
        ) -> std::io::Result<ServerIdentity> {
            Err(unsupported())
        }
        fn probe(&self, _: &Path) -> std::io::Result<ServerIdentity> {
            Err(unsupported())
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

/// Validate the peer identity before a client sends an authentication token.
pub fn validate_server_identity(
    identity: &ServerIdentity,
    expected: &ExecutableIdentity,
) -> std::io::Result<()> {
    if identity.pid <= 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "local RPC peer has an invalid PID",
        ));
    }
    #[cfg(unix)]
    let current_uid = unsafe { libc::geteuid() } as u32;
    #[cfg(not(unix))]
    let current_uid = u32::MAX;
    if identity.uid != current_uid {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "local RPC peer belongs to another user",
        ));
    }
    if &identity.executable != expected {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "local RPC peer executable identity mismatch",
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn peer_identity_from_fd(fd: std::os::unix::io::RawFd) -> std::io::Result<ServerIdentity> {
    let (pid, uid) = peer_credentials(fd)?;
    let executable = process_control()
        .executable_identity(pid)
        .map_err(|error| std::io::Error::other(error.to_string()))?
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "local RPC peer process no longer exists",
            )
        })?;
    Ok(ServerIdentity {
        pid,
        uid,
        executable,
    })
}

#[cfg(target_os = "linux")]
fn peer_credentials(fd: std::os::unix::io::RawFd) -> std::io::Result<(i32, u32)> {
    use std::mem::size_of;

    let mut credentials = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut length = size_of::<libc::ucred>() as libc::socklen_t;
    let result = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut credentials as *mut libc::ucred).cast(),
            &mut length,
        )
    };
    if result != 0 || length as usize != size_of::<libc::ucred>() {
        return Err(std::io::Error::last_os_error());
    }
    Ok((credentials.pid, credentials.uid))
}

#[cfg(target_os = "macos")]
fn peer_credentials(fd: std::os::unix::io::RawFd) -> std::io::Result<(i32, u32)> {
    use std::mem::{size_of, MaybeUninit};

    let mut pid = MaybeUninit::<libc::pid_t>::uninit();
    let mut pid_length = size_of::<libc::pid_t>() as libc::socklen_t;
    let result = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_LOCAL,
            libc::LOCAL_PEEREPID,
            pid.as_mut_ptr().cast(),
            &mut pid_length,
        )
    };
    if result != 0 || pid_length as usize != size_of::<libc::pid_t>() {
        return Err(std::io::Error::last_os_error());
    }
    let mut uid = MaybeUninit::<libc::uid_t>::uninit();
    let mut gid = MaybeUninit::<libc::gid_t>::uninit();
    if unsafe { libc::getpeereid(fd, uid.as_mut_ptr(), gid.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let _ = gid;
    Ok((unsafe { pid.assume_init() }, unsafe { uid.assume_init() }))
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
fn peer_credentials(_: std::os::unix::io::RawFd) -> std::io::Result<(i32, u32)> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "Unix local peer credentials are not implemented on this platform",
    ))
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
            let _second = server_transport.accept(&mut listener).await.unwrap();
        });

        let mut client = transport.connect(&endpoint).await.unwrap();
        client.write_all(b"ping\n").await.unwrap();
        let mut response = String::new();
        BufReader::new(client)
            .read_line(&mut response)
            .await
            .unwrap();
        assert_eq!(response, "pong\n");
        let identity = transport.probe(&endpoint).unwrap();
        let expected = process_control().current_executable_identity().unwrap();
        validate_server_identity(&identity, &expected).unwrap();
        server.await.unwrap();
        assert!(transport.probe(&endpoint).is_err());
        transport.remove(&endpoint).unwrap();
    }
}
