// SPDX-License-Identifier: MIT

use crate::{
    error::GenetlinkError,
    message::{map_from_rawgenlmsg, map_to_rawgenlmsg},
    resolver::Resolver,
    RawGenlMessage,
};
use futures_util::{lock::Mutex, Stream, StreamExt};
use netlink_packet_core::{
    Emitable, NetlinkMessage, NetlinkPayload, ParseableParametrized,
    NLM_F_REQUEST,
};
use netlink_packet_generic::{GenlFamily, GenlHeader, GenlMessage};
use netlink_proto::{sys::SocketAddr, ConnectionHandle};
use std::{fmt::Debug, sync::Arc};

/// The generic netlink connection handle
///
/// The handle is used to send messages to the connection. It also resolves
/// the family id automatically before sending messages.
///
/// # Family id resolving
/// There is a resolver with cache inside each connection. When you send generic
/// netlink message, the handle resolves and fills the family id into the
/// message.
///
/// Since the resolver is created in
/// [`new_connection()`](crate::new_connection), the cache state wouldn't share
/// between different connections.
///
/// P.s. The cloned handles use the same connection with the original handle.
/// So, they share the same cache state.
///
/// # Cache invalidation is the caller's responsibility
/// Cached family IDs stay valid for the lifetime of the connection. The kernel
/// may unregister a family at any time and later assign its ID to a different
/// family, for example when a module is reloaded or a network namespace is
/// torn down. This crate cannot notice that automatically, so every request
/// after such an event may be sent to the wrong family.
///
/// Callers that may outlive a family registration must invalidate the affected
/// entry with [`GenetlinkHandle::invalidate_family_cache()`] (for example after
/// observing `CTRL_CMD_DELFAMILY`/`CTRL_CMD_NEWFAMILY` notifications) or clear
/// the whole cache with [`GenetlinkHandle::clear_family_cache()`].
///
/// # Detailed process of sending generic messages
/// 1. Check if the message's family id is resolved. If yes, jump to step 6.
/// 2. Query the family id using the builtin resolver.
/// 3. If the id is in the cache, returning the id in the cache and skip step 4.
/// 4. The resolver sends `CTRL_CMD_GETFAMILY` request to get the id and records
///    it in the cache.
/// 5. fill the family id using [`GenlMessage::set_resolved_family_id()`].
/// 6. Serialize the payload to [`RawGenlMessage`].
/// 7. Send it through the connection.
///    - The resolved family id is used as the `message_type` field by
///      [`NetlinkMessagePayload::message_type()`][message_type] when the
///      message is emitted.
///
/// [message_type]: netlink_packet_core::NetlinkMessagePayload::message_type
/// 8. In the response stream, deserialize the payload back to
///    [`GenlMessage<F>`].
#[derive(Clone, Debug)]
pub struct GenetlinkHandle {
    handle: ConnectionHandle<RawGenlMessage>,
    resolver: Arc<Mutex<Resolver>>,
}

impl GenetlinkHandle {
    /// Build a handle from a generic netlink [`ConnectionHandle`].
    ///
    /// This is useful when the connection was created through
    /// `netlink_proto`, for example to configure the socket before spawning
    /// the connection future.
    pub fn new(handle: ConnectionHandle<RawGenlMessage>) -> Self {
        Self {
            handle,
            resolver: Arc::new(Mutex::new(Resolver::new())),
        }
    }

    async fn resolve_family<F>(&self) -> Result<u16, GenetlinkError>
    where
        F: GenlFamily,
    {
        self.resolver
            .lock()
            .await
            .query_family(self, F::family_name())
            .await
            .map(|family| family.id)
    }

    /// Clear the resolver's family id cache.
    ///
    /// The caller is responsible for calling this after the kernel may have
    /// unregistered families or reassigned their IDs.
    pub async fn clear_family_cache(&self) {
        self.resolver.lock().await.clear_cache();
    }

    /// Remove a single family from the resolver's cache.
    ///
    /// The caller is responsible for calling this after the kernel may have
    /// unregistered the family or reassigned its ID.
    ///
    /// Returns `true` if the family was cached.
    pub async fn invalidate_family_cache(&self, family_name: &str) -> bool {
        self.resolver.lock().await.invalidate_family(family_name)
    }

    /// Send the generic netlink message and get the response stream
    ///
    /// The function resolves the family id before sending the request. If the
    /// resolving process is failed, the function would return an error.
    ///
    /// # Errors
    ///
    /// Errors are reported at two levels:
    ///
    /// - The outer [`Result`] reports synchronous failures that happen before
    ///   the request is sent, such as family ID resolution or message encoding
    ///   errors.
    /// - Errors in the returned stream report asynchronous failures that can
    ///   only be observed while waiting for the socket, such as connection or
    ///   decode errors.
    pub async fn request<F>(
        &self,
        mut message: NetlinkMessage<GenlMessage<F>>,
    ) -> Result<
        impl Stream<Item = Result<NetlinkMessage<GenlMessage<F>>, GenetlinkError>>,
        GenetlinkError,
    >
    where
        F: GenlFamily
            + Emitable
            + ParseableParametrized<[u8], GenlHeader>
            + Debug,
    {
        self.resolve_message_family_id(&mut message).await?;
        self.send_request(message)
    }

    /// Send the request without resolving family id
    ///
    /// This function is identical to [`request()`](Self::request) but it
    /// doesn't resolve the family id for you. If the family id of the message
    /// is not resolved, [`GenetlinkError::EncodeError`] is returned and
    /// nothing is sent.
    pub fn send_request<F>(
        &self,
        mut message: NetlinkMessage<GenlMessage<F>>,
    ) -> Result<
        impl Stream<Item = Result<NetlinkMessage<GenlMessage<F>>, GenetlinkError>>,
        GenetlinkError,
    >
    where
        F: GenlFamily
            + Emitable
            + ParseableParametrized<[u8], GenlHeader>
            + Debug,
    {
        // The kernel only processes messages carrying `NLM_F_REQUEST`, and
        // `netlink-proto` only tracks a request when that flag (or
        // `NLM_F_ACK`/`NLM_F_ECHO`) is set. Set it here so callers cannot
        // accidentally send a message that is ignored and never answered.
        message.header.flags |= NLM_F_REQUEST;

        let raw_msg = map_to_rawgenlmsg(message)?;

        let stream = self.handle.request(raw_msg, SocketAddr::new(0, 0))?;
        Ok(stream.map(|result| map_from_rawgenlmsg(result?)))
    }

    /// Send the generic netlink message without returning the response stream
    pub async fn notify<F>(
        &self,
        mut message: NetlinkMessage<GenlMessage<F>>,
    ) -> Result<(), GenetlinkError>
    where
        F: GenlFamily
            + Emitable
            + ParseableParametrized<[u8], GenlHeader>
            + Debug,
    {
        self.resolve_message_family_id(&mut message).await?;
        self.send_notify(message)
    }

    /// Send the notify without resolving family id
    ///
    /// If the family id of the message is not resolved,
    /// [`GenetlinkError::EncodeError`] is returned and nothing is sent.
    pub fn send_notify<F>(
        &self,
        message: NetlinkMessage<GenlMessage<F>>,
    ) -> Result<(), GenetlinkError>
    where
        F: GenlFamily
            + Emitable
            + ParseableParametrized<[u8], GenlHeader>
            + Debug,
    {
        let raw_msg = map_to_rawgenlmsg(message)?;

        self.handle.notify(raw_msg, SocketAddr::new(0, 0))?;
        Ok(())
    }

    async fn resolve_message_family_id<F>(
        &self,
        message: &mut NetlinkMessage<GenlMessage<F>>,
    ) -> Result<(), GenetlinkError>
    where
        F: GenlFamily + Debug,
    {
        if let NetlinkPayload::InnerMessage(genlmsg) = &mut message.payload {
            if genlmsg.family_id() == 0 {
                // The family id is not resolved
                // Resolve it before send it
                let id = self.resolve_family::<F>().await?;
                genlmsg.set_resolved_family_id(id);
            }
        }

        Ok(())
    }
}

impl From<ConnectionHandle<RawGenlMessage>> for GenetlinkHandle {
    fn from(handle: ConnectionHandle<RawGenlMessage>) -> Self {
        Self::new(handle)
    }
}

#[cfg(all(test, feature = "tokio_socket"))]
mod tests {
    use super::*;
    use crate::new_connection;
    use netlink_packet_generic::{GenlCtrlAttr, GenlCtrlCmd, GenlCtrlMessage};
    use std::time::Duration;

    #[tokio::test]
    async fn send_request_sets_nlm_f_request() {
        let (conn, handle, _) = new_connection().unwrap();
        tokio::spawn(conn);

        let genlmsg: GenlMessage<GenlCtrlMessage> =
            GenlMessage::from_payload(GenlCtrlMessage::new(
                GenlCtrlCmd::GetFamily,
                vec![GenlCtrlAttr::FamilyName("nlctrl".to_string())],
            ));
        let message = NetlinkMessage::from(genlmsg);
        assert_eq!(message.header.flags & NLM_F_REQUEST, 0);

        let mut responses = handle.send_request(message).unwrap();
        let response =
            tokio::time::timeout(Duration::from_secs(5), responses.next())
                .await
                .expect("request without NLM_F_REQUEST was not answered")
                .expect("response stream ended without a message")
                .expect("failed to receive response");

        match response.payload {
            NetlinkPayload::InnerMessage(genlmsg) => {
                assert_eq!(genlmsg.payload.cmd, GenlCtrlCmd::NewFamily);
            }
            payload => panic!("unexpected payload: {:?}", payload),
        }
    }
}
