use std::future::Future;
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
    pub sid: Option<String>,
    pub executable: ExecutableIdentity,
}

/// Local RPC transport seam.  The daemon and client only know about framed
/// byte streams; endpoint permissions and connection mechanics stay in an
/// adapter.
pub trait LocalRpcTransport: Clone + Copy + Send + Sync + 'static {
    type Stream: AsyncRead + AsyncWrite + Unpin + Send + 'static;
    type Listener: Send + 'static;

    fn bind(&self, endpoint: &Path) -> std::io::Result<Self::Listener>;
    fn accept<'a>(&self, listener: &'a mut Self::Listener) -> AcceptFuture<'a, Self::Stream>;
    fn connect<'a>(&self, endpoint: &'a Path) -> ConnectFuture<'a, Self::Stream>;
    fn peer_identity(&self, stream: &Self::Stream) -> std::io::Result<ServerIdentity>;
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

        fn peer_identity(&self, stream: &Self::Stream) -> std::io::Result<ServerIdentity> {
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

#[cfg(windows)]
mod windows {
    use super::*;
    use std::ffi::{OsStr, OsString};
    use std::fs::File;
    use std::io::ErrorKind;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, RawHandle};
    use std::ptr::{null, null_mut};

    use serde::{Deserialize, Serialize};
    use tokio::io::ReadBuf;
    use tokio::net::windows::named_pipe::{
        ClientOptions, NamedPipeClient, NamedPipeServer, ServerOptions,
    };
    use windows_sys::Win32::Foundation::{
        FALSE, GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
        OPEN_EXISTING, SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT,
    };
    use windows_sys::Win32::System::Pipes::{GetNamedPipeServerProcessId, WaitNamedPipeW};

    const DESCRIPTOR_VERSION: u32 = 1;
    const PIPE_PREFIX: &str = r"\\.\pipe\sm-";

    #[derive(Debug, Clone, Serialize, Deserialize)]
    struct EndpointDescriptor {
        version: u32,
        transport: String,
        pipe: String,
        pid: i32,
        sid: String,
        executable: String,
        fingerprint: String,
    }

    #[derive(Debug)]
    pub(crate) struct WindowsRpcListener {
        server: NamedPipeServer,
        pipe: OsString,
    }

    #[derive(Debug)]
    pub(crate) enum WindowsPipeStream {
        Server(NamedPipeServer),
        Client(NamedPipeClient),
    }

    impl WindowsPipeStream {
        fn raw_handle(&self) -> RawHandle {
            match self {
                Self::Server(stream) => stream.as_raw_handle(),
                Self::Client(stream) => stream.as_raw_handle(),
            }
        }
    }

    impl AsyncRead for WindowsPipeStream {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            match self.get_mut() {
                Self::Server(stream) => Pin::new(stream).poll_read(cx, buf),
                Self::Client(stream) => Pin::new(stream).poll_read(cx, buf),
            }
        }
    }

    impl AsyncWrite for WindowsPipeStream {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            bytes: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            match self.get_mut() {
                Self::Server(stream) => Pin::new(stream).poll_write(cx, bytes),
                Self::Client(stream) => Pin::new(stream).poll_write(cx, bytes),
            }
        }

        fn poll_flush(
            self: Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            match self.get_mut() {
                Self::Server(stream) => Pin::new(stream).poll_flush(cx),
                Self::Client(stream) => Pin::new(stream).poll_flush(cx),
            }
        }

        fn poll_shutdown(
            self: Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            match self.get_mut() {
                Self::Server(stream) => Pin::new(stream).poll_shutdown(cx),
                Self::Client(stream) => Pin::new(stream).poll_shutdown(cx),
            }
        }
    }

    #[derive(Debug, Clone, Copy, Default)]
    pub(crate) struct WindowsRpcTransport;

    impl LocalRpcTransport for WindowsRpcTransport {
        type Stream = WindowsPipeStream;
        type Listener = WindowsRpcListener;

        fn bind(&self, endpoint: &Path) -> std::io::Result<Self::Listener> {
            match std::fs::symlink_metadata(endpoint) {
                Ok(_) => {
                    return Err(std::io::Error::new(
                        ErrorKind::AlreadyExists,
                        "Windows RPC endpoint descriptor already exists",
                    ));
                }
                Err(error) if error.kind() == ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
            let identity = process_control()
                .current_executable_identity()
                .map_err(io_from_anyhow)?;
            let sid = identity.sid.clone().ok_or_else(|| {
                std::io::Error::new(
                    ErrorKind::PermissionDenied,
                    "current Windows process has no user SID",
                )
            })?;
            let pipe = OsString::from(format!(
                "{PIPE_PREFIX}{}-{:032x}",
                sid_group(&sid),
                rand::random::<u128>()
            ));
            let server = create_server(&pipe, true)?;
            let descriptor = EndpointDescriptor {
                version: DESCRIPTOR_VERSION,
                transport: "named-pipe".into(),
                pipe: pipe.to_string_lossy().into_owned(),
                pid: identity_pid(),
                sid,
                executable: identity.path.to_string_lossy().into_owned(),
                fingerprint: identity.fingerprint,
            };
            let bytes = serde_json::to_vec(&descriptor).map_err(|error| {
                std::io::Error::new(
                    ErrorKind::InvalidData,
                    format!("encode RPC endpoint: {error}"),
                )
            })?;
            if let Err(error) = private_fs().atomic_write_private(endpoint, &bytes) {
                drop(server);
                return Err(std::io::Error::other(error.to_string()));
            }
            Ok(WindowsRpcListener { server, pipe })
        }

        fn accept<'a>(&self, listener: &'a mut Self::Listener) -> AcceptFuture<'a, Self::Stream> {
            Box::pin(async move {
                listener.server.connect().await?;
                let pipe = listener.pipe.clone();
                let connected =
                    std::mem::replace(&mut listener.server, create_server(&pipe, false)?);
                Ok(WindowsPipeStream::Server(connected))
            })
        }

        fn connect<'a>(&self, endpoint: &'a Path) -> ConnectFuture<'a, Self::Stream> {
            let endpoint = endpoint.to_path_buf();
            Box::pin(async move {
                let descriptor = read_descriptor(&endpoint)?;
                let pipe = OsString::from(&descriptor.pipe);
                wait_for_pipe(&pipe)?;
                let client = ClientOptions::new().open(pipe)?;
                let identity = identity_from_handle(client.as_raw_handle())?;
                verify_descriptor(&descriptor, &identity)?;
                Ok(WindowsPipeStream::Client(client))
            })
        }

        fn peer_identity(&self, stream: &Self::Stream) -> std::io::Result<ServerIdentity> {
            identity_from_handle(stream.raw_handle())
        }

        fn probe(&self, endpoint: &Path) -> std::io::Result<ServerIdentity> {
            let descriptor = read_descriptor(endpoint)?;
            let stream = connect_blocking(&descriptor)?;
            let identity = identity_from_handle(stream.as_raw_handle())?;
            verify_descriptor(&descriptor, &identity)?;
            Ok(identity)
        }

        fn remove(&self, endpoint: &Path) -> std::io::Result<()> {
            match std::fs::symlink_metadata(endpoint) {
                Ok(_) => private_fs()
                    .remove_private(endpoint)
                    .map_err(|error| std::io::Error::other(error.to_string())),
                Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
                Err(error) => Err(error),
            }
        }
    }

    fn identity_pid() -> i32 {
        std::process::id() as i32
    }

    fn io_from_anyhow(error: anyhow::Error) -> std::io::Error {
        std::io::Error::other(error.to_string())
    }

    fn wait_for_pipe(pipe: &OsStr) -> std::io::Result<()> {
        let wide = wide_os(pipe);
        let ready = unsafe { WaitNamedPipeW(wide.as_ptr(), 2_000) };
        if ready == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }

    fn connect_blocking(descriptor: &EndpointDescriptor) -> std::io::Result<File> {
        let pipe_name = OsString::from(&descriptor.pipe);
        wait_for_pipe(&pipe_name)?;
        let pipe = wide_os(&pipe_name);
        let handle = unsafe {
            CreateFileW(
                pipe.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                null(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL | SECURITY_IDENTIFICATION | SECURITY_SQOS_PRESENT,
                null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(std::io::Error::last_os_error());
        }
        Ok(unsafe { File::from_raw_handle(handle as RawHandle) })
    }

    fn create_server(pipe: &OsStr, first: bool) -> std::io::Result<NamedPipeServer> {
        let mut options = ServerOptions::new();
        options
            .first_pipe_instance(first)
            .reject_remote_clients(true)
            .max_instances(16);
        let security = private_fs()
            .private_security_attributes()
            .map_err(|error| std::io::Error::other(error.to_string()))?;
        let server =
            unsafe { options.create_with_security_attributes_raw(pipe, security.as_raw())? };
        if let Err(error) =
            private_fs().set_private_handle_security(server.as_raw_handle() as usize)
        {
            return Err(std::io::Error::other(error.to_string()));
        }
        Ok(server)
    }

    fn read_descriptor(endpoint: &Path) -> std::io::Result<EndpointDescriptor> {
        private_fs()
            .validate_private_regular_file(endpoint)
            .map_err(|error| std::io::Error::new(ErrorKind::PermissionDenied, error.to_string()))?;
        let bytes = std::fs::read(endpoint)?;
        let descriptor: EndpointDescriptor = serde_json::from_slice(&bytes).map_err(|error| {
            std::io::Error::new(
                ErrorKind::InvalidData,
                format!("invalid RPC endpoint descriptor: {error}"),
            )
        })?;
        validate_descriptor_shape(&descriptor)?;
        Ok(descriptor)
    }

    fn validate_descriptor_shape(descriptor: &EndpointDescriptor) -> std::io::Result<()> {
        if descriptor.version != DESCRIPTOR_VERSION
            || descriptor.transport != "named-pipe"
            || descriptor.pid <= 0
            || descriptor.sid.is_empty()
            || descriptor.executable.is_empty()
            || descriptor.fingerprint.is_empty()
            || !descriptor.pipe.starts_with(PIPE_PREFIX)
            || !valid_pipe_suffix(&descriptor.pipe[PIPE_PREFIX.len()..])
        {
            return Err(std::io::Error::new(
                ErrorKind::PermissionDenied,
                "unsafe Windows RPC endpoint descriptor",
            ));
        }
        Ok(())
    }

    fn valid_pipe_suffix(suffix: &str) -> bool {
        let Some((sid_hash, endpoint_id)) = suffix.split_once('-') else {
            return false;
        };
        sid_hash.len() == 16
            && endpoint_id.len() == 32
            && sid_hash.bytes().all(|byte| byte.is_ascii_hexdigit())
            && endpoint_id.bytes().all(|byte| byte.is_ascii_hexdigit())
    }

    fn sid_group(sid: &str) -> String {
        const FNV_OFFSET: u64 = 0xcbf29ce484222325;
        const FNV_PRIME: u64 = 0x100000001b3;
        let mut hash = FNV_OFFSET;
        for byte in sid.as_bytes() {
            hash ^= u64::from(*byte);
            hash = hash.wrapping_mul(FNV_PRIME);
        }
        format!("{hash:016x}")
    }

    fn verify_descriptor(
        descriptor: &EndpointDescriptor,
        identity: &ServerIdentity,
    ) -> std::io::Result<()> {
        if descriptor.pid != identity.pid
            || descriptor.sid != identity.sid.as_deref().unwrap_or_default()
            || descriptor.fingerprint != identity.executable.fingerprint
        {
            return Err(std::io::Error::new(
                ErrorKind::PermissionDenied,
                "Windows RPC endpoint server identity does not match its descriptor",
            ));
        }
        let descriptor_path = std::fs::canonicalize(&descriptor.executable)?;
        if descriptor_path != identity.executable.path {
            return Err(std::io::Error::new(
                ErrorKind::PermissionDenied,
                "Windows RPC endpoint executable path does not match its peer",
            ));
        }
        Ok(())
    }

    fn identity_from_handle(handle: RawHandle) -> std::io::Result<ServerIdentity> {
        let mut pid = 0u32;
        let ok = unsafe { GetNamedPipeServerProcessId(handle as _, &mut pid) };
        if ok == FALSE || pid == 0 || pid > i32::MAX as u32 {
            return Err(std::io::Error::new(
                ErrorKind::NotFound,
                "Windows named pipe has no valid server PID",
            ));
        }
        let executable = process_control()
            .executable_identity(pid as i32)
            .map_err(io_from_anyhow)?
            .ok_or_else(|| {
                std::io::Error::new(ErrorKind::NotFound, "pipe server process exited")
            })?;
        let sid = executable.sid.clone().ok_or_else(|| {
            std::io::Error::new(
                ErrorKind::PermissionDenied,
                "pipe server process has no user SID",
            )
        })?;
        Ok(ServerIdentity {
            pid: pid as i32,
            uid: 0,
            sid: Some(sid),
            executable,
        })
    }

    fn wide_os(value: &OsStr) -> Vec<u16> {
        value.encode_wide().chain(std::iter::once(0)).collect()
    }
}

#[cfg(not(any(unix, windows)))]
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

        fn bind(&self, _: &Path) -> std::io::Result<Self::Listener> {
            Err(unsupported())
        }
        fn accept<'a>(&self, _: &'a mut Self::Listener) -> AcceptFuture<'a, Self::Stream> {
            Box::pin(async { Err(unsupported()) })
        }
        fn connect<'a>(&self, _: &'a Path) -> ConnectFuture<'a, Self::Stream> {
            Box::pin(async { Err(unsupported()) })
        }
        fn peer_identity(&self, _: &Self::Stream) -> std::io::Result<ServerIdentity> {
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
#[cfg(windows)]
pub type PlatformRpcTransport = windows::WindowsRpcTransport;
#[cfg(not(any(unix, windows)))]
pub type PlatformRpcTransport = unsupported::UnsupportedRpcTransport;

pub type RpcStream = <PlatformRpcTransport as LocalRpcTransport>::Stream;
pub type RpcListener = <PlatformRpcTransport as LocalRpcTransport>::Listener;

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
    #[cfg(all(not(unix), not(windows)))]
    let current_uid = u32::MAX;
    #[cfg(not(windows))]
    if identity.uid != current_uid {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "local RPC peer belongs to another user",
        ));
    }
    #[cfg(windows)]
    if identity.sid.is_none() || identity.sid != expected.sid {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "local RPC peer belongs to another Windows user",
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
        sid: None,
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

#[cfg(all(test, any(unix, windows)))]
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

    #[cfg(windows)]
    #[test]
    fn windows_probe_rejects_remote_pipe_descriptor_before_connecting() {
        let dir = tempfile::tempdir().unwrap();
        let endpoint = dir.path().join("rpc-endpoint.json");
        let transport = local_rpc_transport();
        let listener = transport.bind(&endpoint).unwrap();
        let mut descriptor: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&endpoint).unwrap()).unwrap();
        descriptor["pipe"] = serde_json::Value::String(
            "\\\\evil.example\\pipe\\sm-00000000000000000000000000000000".into(),
        );
        let bytes = serde_json::to_vec(&descriptor).unwrap();
        sm_core::platform::private_fs()
            .atomic_write_private(&endpoint, &bytes)
            .unwrap();

        let error = transport.probe(&endpoint).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
        drop(listener);
        transport.remove(&endpoint).unwrap();
    }
}
