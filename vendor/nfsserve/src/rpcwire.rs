use std::io::{Cursor, Read, Write};

use anyhow::anyhow;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::sync::mpsc;
use tracing::{debug, error, trace, warn};

use crate::context::RPCContext;
use crate::rpc::*;
use crate::xdr::*;
use crate::{mount, mount_handlers, nfs, nfs_handlers, portmap, portmap_handlers};

// Information from RFC 5531
// https://datatracker.ietf.org/doc/html/rfc5531

const NFS_ACL_PROGRAM: u32 = 100227;
const NFS_ID_MAP_PROGRAM: u32 = 100270;
const NFS_METADATA_PROGRAM: u32 = 200024;

async fn handle_rpc(
    input: &mut impl Read,
    output: &mut impl Write,
    mut context: RPCContext,
) -> Result<bool, anyhow::Error> {
    let mut recv = rpc_msg::default();
    recv.deserialize(input)?;
    let xid = recv.xid;
    if let rpc_body::CALL(call) = recv.body {
        let is_unix = matches!(call.cred.flavor, auth_flavor::AUTH_UNIX);
        if is_unix {
            let mut auth = auth_unix::default();
            auth.deserialize(&mut Cursor::new(&call.cred.body))?;
            context.auth = auth;
        }
        // LockTight: refuse callers other than the mounting user and root (`mount_nfs` is
        // setuid root and sends MNT as uid 0). NULL pings are always answered. AUTH_UNIX
        // credentials are not authenticated, so this only keeps other users' honest clients
        // out; the real protection is the one-time export path and HMAC'd file handles.
        if let Some(uid) = context.allowed_uid {
            let caller = context.auth.uid();
            if call.proc != 0 && (!is_unix || (caller != uid && caller != 0)) {
                warn!(
                    "refusing RPC from uid {} (flavor unix: {is_unix})",
                    if is_unix {
                        context.auth.uid() as i64
                    } else {
                        -1
                    }
                );
                let stat = if is_unix {
                    auth_stat::AUTH_BADCRED
                } else {
                    auth_stat::AUTH_TOOWEAK
                };
                auth_error_reply_message(xid, stat).serialize(output)?;
                return Ok(true);
            }
        }
        if call.rpcvers != 2 {
            warn!("Invalid RPC version {} != 2", call.rpcvers);
            rpc_vers_mismatch(xid).serialize(output)?;
            return Ok(true);
        }

        if context
            .transaction_tracker
            .is_retransmission(xid, &context.client_addr)
        {
            // This is a retransmission
            // Drop the message and return
            debug!(
                "Retransmission detected, xid: {}, client_addr: {}, call: {:?}",
                xid, context.client_addr, call
            );
            return Ok(false);
        }

        let res = {
            if call.prog == nfs::PROGRAM {
                nfs_handlers::handle_nfs(xid, call, input, output, &context).await
            } else if call.prog == portmap::PROGRAM && context.allowed_uid.is_none() {
                // LockTight disables the portmapper when hardened (mounts name both ports).
                portmap_handlers::handle_portmap(xid, call, input, output, &context)
            } else if call.prog == mount::PROGRAM {
                mount_handlers::handle_mount(xid, call, input, output, &context).await
            } else if call.prog == NFS_ACL_PROGRAM
                || call.prog == NFS_ID_MAP_PROGRAM
                || call.prog == NFS_METADATA_PROGRAM
            {
                trace!("ignoring NFS_ACL packet");
                prog_unavail_reply_message(xid).serialize(output)?;
                Ok(())
            } else {
                warn!(
                    "Unknown RPC Program number {} != {}",
                    call.prog,
                    nfs::PROGRAM
                );
                prog_unavail_reply_message(xid).serialize(output)?;
                Ok(())
            }
        }
        .map(|_| true);
        context
            .transaction_tracker
            .mark_processed(xid, &context.client_addr);
        res
    } else {
        error!("Unexpectedly received a Reply instead of a Call");
        Err(anyhow!("Bad RPC Call format"))
    }
}

/// RFC 1057 Section 10
/// When RPC messages are passed on top of a byte stream transport
/// protocol (like TCP), it is necessary to delimit one message from
/// another in order to detect and possibly recover from protocol errors.
/// This is called record marking (RM).  Sun uses this RM/TCP/IP
/// transport for passing RPC messages on TCP streams.  One RPC message
/// fits into one RM record.
///
/// A record is composed of one or more record fragments.  A record
/// fragment is a four-byte header followed by 0 to (2**31) - 1 bytes of
/// fragment data.  The bytes encode an unsigned binary number; as with
/// XDR integers, the byte order is from highest to lowest.  The number
/// encodes two values -- a boolean which indicates whether the fragment
/// is the last fragment of the record (bit value 1 implies the fragment
/// is the last fragment) and a 31-bit unsigned binary value which is the
/// length in bytes of the fragment's data.  The boolean value is the
/// highest-order bit of the header; the length is the 31 low-order bits.
/// (Note that this record specification is NOT in XDR standard form!)
/// LockTight: the largest RPC record accepted. The biggest honest one is a 1 MiB WRITE plus its
/// headers. The length comes from whoever connected, before any check of who that is.
pub const MAX_RECORD: usize = 4 * 1024 * 1024;

async fn read_fragment(
    socket: &mut DuplexStream,
    append_to: &mut Vec<u8>,
) -> Result<bool, anyhow::Error> {
    let mut header_buf = [0_u8; 4];
    socket.read_exact(&mut header_buf).await?;
    let fragment_header = u32::from_be_bytes(header_buf);
    let is_last = (fragment_header & (1 << 31)) > 0;
    let length = (fragment_header & ((1 << 31) - 1)) as usize;
    trace!("Reading fragment length:{}, last:{}", length, is_last);
    let start_offset = append_to.len();
    if start_offset + length > MAX_RECORD {
        return Err(anyhow!("RPC record larger than {MAX_RECORD} bytes"));
    }
    append_to.resize(start_offset + length, 0);
    socket.read_exact(&mut append_to[start_offset..]).await?;
    trace!(
        "Finishing Reading fragment length:{}, last:{}",
        length,
        is_last
    );
    Ok(is_last)
}

pub async fn write_fragment(
    socket: &mut tokio::net::TcpStream,
    buf: &[u8],
) -> Result<(), anyhow::Error> {
    // TODO: split into many fragments
    assert!(buf.len() < (1 << 31));
    // set the last flag
    let fragment_header = buf.len() as u32 + (1 << 31);
    let header_buf = u32::to_be_bytes(fragment_header);
    socket.write_all(&header_buf).await?;
    trace!("Writing fragment length:{}", buf.len());
    socket.write_all(buf).await?;
    Ok(())
}

pub type SocketMessageType = Result<Vec<u8>, anyhow::Error>;

/// LockTight: which call a message is.
struct Head {
    xid: u32,
    program: u32,
    procedure: u32,
}

impl Head {
    /// A call begins with its number, a zero, the RPC version, the program, its version and the
    /// procedure.
    fn of(message: &[u8]) -> Head {
        let word = |i: usize| {
            let b = message.get(4 * i..4 * i + 4);
            b.map_or(0, |b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
        };
        Head {
            xid: word(0),
            program: word(3),
            procedure: word(5),
        }
    }

    /// The answer to a call that failed inside: an I/O error.
    fn failed(&self, context: &RPCContext) -> Result<Option<Vec<u8>>, anyhow::Error> {
        context
            .transaction_tracker
            .mark_processed(self.xid, &context.client_addr);
        if self.program != nfs::PROGRAM {
            return Err(anyhow!("a request failed inside"));
        }
        let stat = nfs::nfsstat3::NFS3ERR_IO;
        Ok(Some(nfs_handlers::failure(self.xid, self.procedure, stat)?))
    }
}

/// The Socket Message Handler reads from a TcpStream and spawns off
/// subtasks to handle each message. replies are queued into the
/// reply_send_channel.
#[derive(Debug)]
pub struct SocketMessageHandler {
    cur_fragment: Vec<u8>,
    socket_receive_channel: DuplexStream,
    reply_send_channel: mpsc::UnboundedSender<SocketMessageType>,
    context: RPCContext,
}

impl SocketMessageHandler {
    /// Creates a new SocketMessageHandler with the receiver for queued message replies
    pub fn new(
        context: &RPCContext,
    ) -> (
        Self,
        DuplexStream,
        mpsc::UnboundedReceiver<SocketMessageType>,
    ) {
        let (socksend, sockrecv) = tokio::io::duplex(256000);
        let (msgsend, msgrecv) = mpsc::unbounded_channel();
        (
            Self {
                cur_fragment: Vec::new(),
                socket_receive_channel: sockrecv,
                reply_send_channel: msgsend,
                context: context.clone(),
            },
            socksend,
            msgrecv,
        )
    }

    /// Reads a fragment from the socket. This should be looped.
    pub async fn read(&mut self) -> Result<(), anyhow::Error> {
        let is_last =
            read_fragment(&mut self.socket_receive_channel, &mut self.cur_fragment).await?;
        if is_last {
            let fragment = std::mem::take(&mut self.cur_fragment);
            let context = self.context.clone();
            let send = self.reply_send_channel.clone();
            // LockTight: in a task of its own, so that a request that fails inside still gets an
            // answer. Without one the client waits, and the program with it, for minutes.
            let head = Head::of(&fragment);
            let again = context.clone();
            let work = tokio::spawn(async move {
                let mut write_buf: Vec<u8> = Vec::new();
                let done = handle_rpc(&mut Cursor::new(fragment), &mut write_buf, context).await;
                done.map(|reply| reply.then_some(write_buf))
            });
            tokio::spawn(async move {
                let reply = match work.await {
                    Ok(reply) => reply,
                    Err(e) => {
                        error!("a request failed inside: {e}");
                        head.failed(&again)
                    }
                };
                match reply {
                    Err(e) => {
                        error!("RPC Error: {:?}", e);
                        let _ = send.send(Err(e));
                    }
                    Ok(Some(reply)) => {
                        let _ = send.send(Ok(reply));
                    }
                    Ok(None) => {
                        // do not reply
                    }
                }
            });
        }
        Ok(())
    }
}
