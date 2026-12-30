//! How a connection ends that must not go on: the device was blocked, its share is off, or the
//! vault is locked.
//!
//! Nothing more is read from the vault then. But macOS may still have some megabytes that it has
//! not sent yet, and the device has to hear that this is the end. Otherwise it waits for minutes.
//!
//! There are two ways to end a connection, and each is right for one kind of device:
//!
//! - A **reset** throws away what macOS has not sent. It is sent once and never again, and a Mac
//!   ignores it if the data before it, which it has not confirmed yet, fills its buffer. In tests
//!   that happened to almost half of the devices that loaded a file at full speed. iPhones have the
//!   same network code.
//! - A **normal end** comes behind everything that waits. macOS repeats it until the device has
//!   confirmed it.
//!
//! So a device that takes the rest in a moment gets a normal end. A device that has no room for
//! more has nothing on its way to it, so it hears the reset, and the rest is thrown away.

use socket2::SockRef;
use std::net::Shutdown;
use std::os::fd::{AsRawFd, OwnedFd};
use std::time::Duration;
use tokio::time::Instant;

/// The longest that macOS may go on sending what it already has.
const AT_MOST: Duration = Duration::from_millis(250);
/// How often it looks how far macOS is.
const LOOK: Duration = Duration::from_millis(1);
/// How many looks in a row have to say that the device has no room.
const LOOKS: u32 = 3;

/// Ends the connection. Nobody else may be writing to the socket any more.
pub async fn end(socket: OwnedFd) {
    let s = SockRef::from(&socket);
    // From now on closing it is a reset, also if this program ends before this function does.
    let _ = s.set_linger(Some(Duration::ZERO));
    let _ = s.shutdown(Shutdown::Write);
    let start = Instant::now();
    let (mut before, mut full) = (0, 0);
    while start.elapsed() < AT_MOST {
        let Some(now) = sending(&socket) else { return };
        if now.waiting == 0 {
            let _ = s.set_linger(None);
            return;
        }
        let no_room = now.room < now.piece && now.waiting == before;
        full = if no_room { full + 1 } else { 0 };
        if full == LOOKS {
            return;
        }
        before = now.waiting;
        tokio::time::sleep(LOOK).await;
    }
}

/// How far macOS is with sending, in bytes.
#[derive(Debug, PartialEq, Eq)]
struct Sending {
    /// Not sent yet, or not confirmed by the device.
    waiting: u32,
    /// What the device has room for.
    room: u32,
    /// The most that macOS puts into one packet.
    piece: u32,
}

/// Nothing if the device has ended the connection itself.
fn sending(socket: &OwnedFd) -> Option<Sending> {
    // SAFETY: it only consists of numbers, and zero is a value of each of them.
    let mut info: libc::tcp_connection_info = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of_val(&info) as libc::socklen_t;
    // SAFETY: the socket is open, and macOS writes at most `len` bytes to `info`.
    let done = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_CONNECTION_INFO,
            (&raw mut info).cast(),
            &mut len,
        )
    };
    // The state 0 is a connection that is gone. The other numbers stay as they were.
    (done == 0 && info.tcpi_state != 0).then_some(Sending {
        waiting: info.tcpi_snd_sbbytes,
        room: info.tcpi_snd_wnd,
        piece: info.tcpi_maxseg,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{ErrorKind, Read, Write};
    use std::net::{TcpListener, TcpStream};

    /// A connection on this Mac: the side of the server, and the device.
    fn pair() -> (TcpStream, TcpStream) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let device = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let server = l.accept().unwrap().0;
        server.set_nonblocking(true).unwrap();
        server.set_nodelay(true).unwrap();
        let long = Some(Duration::from_secs(5));
        device.set_read_timeout(long).unwrap();
        (server, device)
    }

    /// Writes as much as macOS takes, for this long. Returns how much that was.
    fn fill(server: &mut TcpStream, long: Duration) -> usize {
        let start = std::time::Instant::now();
        write_while(server, |_| start.elapsed() < long)
    }

    /// Writes until macOS has not taken anything for a while: the buffers of both sides are full.
    fn fill_up(server: &mut TcpStream) -> usize {
        write_while(server, |last| last.elapsed() < Duration::from_millis(200))
    }

    fn write_while(server: &mut TcpStream, go_on: impl Fn(std::time::Instant) -> bool) -> usize {
        let (mut last, mut all) = (std::time::Instant::now(), 0);
        while go_on(last) {
            match server.write(&[7; 64 * 1024]) {
                Ok(n) => (last, all) = (std::time::Instant::now(), all + n),
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(1))
                }
                Err(e) => panic!("{e}"),
            }
        }
        all
    }

    /// Everything that the device still gets, and how it ends. Without an end it waits 5 seconds.
    fn rest(mut device: TcpStream) -> (usize, Result<(), ErrorKind>) {
        let (mut all, mut buf) = (0, vec![0; 64 * 1024]);
        loop {
            match device.read(&mut buf) {
                Ok(0) => return (all, Ok(())),
                Ok(n) => all += n,
                Err(e) => return (all, Err(e.kind())),
            }
        }
    }

    #[tokio::test]
    async fn an_idle_device_gets_a_normal_end() {
        let (mut server, device) = pair();
        server.write_all(b"answer").unwrap();
        end(server.into()).await;
        assert_eq!(rest(device), (6, Ok(())));
    }

    /// The buffers of both sides are full. What the device has not got yet, it never gets.
    #[tokio::test]
    async fn a_device_that_takes_nothing_gets_nothing_more() {
        let mut heard = 0;
        for _ in 0..5 {
            let (mut server, device) = pair();
            let written = fill_up(&mut server);
            let socket: OwnedFd = server.into();
            let now = sending(&socket).unwrap();
            assert!(now.waiting > 0 && now.room < now.piece, "{now:?}");
            end(socket).await;
            let (got, how) = rest(device);
            assert_eq!(got, written - now.waiting as usize);
            heard += u32::from(how == Err(ErrorKind::ConnectionReset));
        }
        // A very busy Mac loses the reset now and then.
        assert!(heard >= 4, "{heard} of 5");
    }

    /// Reading goes on at full speed, so everything arrives in a moment, and then the end.
    #[tokio::test]
    async fn a_device_in_the_middle_of_it_hears_the_end() {
        for round in 0..40 {
            let (mut server, device) = pair();
            let device = std::thread::spawn(move || rest(device));
            let written = fill(&mut server, Duration::from_millis(10 + round));
            end(server.into()).await;
            let (got, how) = device.join().unwrap();
            let heard = matches!(how, Ok(()) | Err(ErrorKind::ConnectionReset));
            assert!(heard, "round {round}: {how:?} after {got} of {written}");
        }
    }

    #[tokio::test]
    async fn a_device_that_is_gone_is_no_problem() {
        let (mut server, device) = pair();
        fill_up(&mut server);
        let socket = SockRef::from(&device);
        socket.set_linger(Some(Duration::ZERO)).unwrap();
        drop(device);
        let socket: OwnedFd = server.into();
        let start = Instant::now();
        while sending(&socket).is_some() {
            assert!(start.elapsed() < Duration::from_secs(5), "it never ended");
            tokio::time::sleep(LOOK).await;
        }
        end(socket).await;
    }
}
