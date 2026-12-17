// SPDX-License-Identifier: MIT

use crate::{
    error::GenetlinkError,
    message::{map_from_rawgenlmsg, map_to_rawgenlmsg},
    GenetlinkHandle, GenlProtocolFamily, RawGenlMessage,
};
use futures_util::StreamExt;
use netlink_packet_core::{
    NetlinkMessage, NetlinkPayload, NLM_F_MULTIPART, NLM_F_REQUEST,
};
use netlink_packet_generic::{
    GenlCtrlAttr, GenlCtrlCmd, GenlCtrlMcastGroupAttr, GenlCtrlMessage,
    GenlCtrlOpSet, GenlMessage,
};
use netlink_proto::{
    sys::{Socket, SocketAddr},
    NetlinkCodec, NetlinkMessageCodec,
};
use std::collections::HashMap;

/// A [`Resolver`] can resolve information (ID, mutlicast groups) about Netlink
/// family
///
/// It caches the request for future reuse.
#[derive(Clone, Debug, Default)]
pub(crate) struct Resolver {
    cache: HashMap<String, Family>,
}

/// Metadata about a Generic Netlink family
///
/// A named kernel interface that maps to a numeric family ID and defines its
/// multicast groups.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub(crate) struct Family {
    /// The name of the family
    pub name: String,
    /// The corresponding ID of the family
    pub id: u16,
    /// The family protocol version
    pub version: u32,
    /// Length of the family specific header in bytes
    pub hdrsize: u32,
    /// Maximum number of attributes supported by the family
    pub maxattr: u32,
    /// Operations supported by the family
    pub ops: Vec<GenlCtrlOpSet>,
    /// The multicast groups associated with the family
    /// where key is the name of the group and the value is the ID of the group
    pub multicast_groups: HashMap<String, u32>,
}

/// An `nlctrl` request or reply.
type CtrlMessage = NetlinkMessage<GenlMessage<GenlCtrlMessage>>;

/// Build a `CTRL_CMD_GETFAMILY` request for `family_name`.
///
/// `GenlMessage::from_payload()` fills in the static `nlctrl` family ID
/// (`GenlCtrlMessage::FAMILY_ID`), so the request needs no resolution.
fn get_family_request(family_name: &str) -> CtrlMessage {
    let genlmsg = GenlMessage::from_payload(GenlCtrlMessage::new(
        GenlCtrlCmd::GetFamily,
        vec![GenlCtrlAttr::FamilyName(family_name.to_owned())],
    ));
    let mut nlmsg = NetlinkMessage::from(genlmsg);
    nlmsg.header.flags = NLM_F_REQUEST;
    nlmsg
}

/// A blocking `NETLINK_GENERIC` socket for querying `nlctrl` without an async
/// runtime.
#[derive(Debug)]
pub(crate) struct BlockingSocket {
    socket: Socket,
    sequence_number: u32,
}

impl BlockingSocket {
    pub(crate) fn new() -> Result<Self, GenetlinkError> {
        let socket = Socket::new(libc::NETLINK_GENERIC)?;
        // Connecting binds the socket and makes the kernel refuse unicast
        // messages from any peer other than the kernel itself.
        socket.connect(&SocketAddr::new(0, 0))?;
        Ok(Self {
            socket,
            sequence_number: 0,
        })
    }

    /// Send `message` and return the sequence number assigned to it.
    fn send(&mut self, message: CtrlMessage) -> Result<u32, GenetlinkError> {
        self.sequence_number = self.sequence_number.wrapping_add(1);
        let mut message = map_to_rawgenlmsg(message)?;
        message.header.sequence_number = self.sequence_number;
        let mut buf = Vec::new();
        NetlinkCodec::encode(&message, &mut buf)?;
        self.socket.send(&buf, 0)?;
        Ok(self.sequence_number)
    }

    /// Receive one datagram and return its messages answering the request
    /// with `sequence_number`.
    fn recv(
        &self,
        sequence_number: u32,
    ) -> Result<Vec<CtrlMessage>, GenetlinkError> {
        let (datagram, _) = self.socket.recv_from_full()?;
        let mut messages = Vec::new();
        let mut offset = 0;
        while let Some((message, consumed)) =
            NetlinkCodec::decode::<RawGenlMessage>(&datagram[offset..])?
        {
            offset += consumed;
            if message.header.sequence_number == sequence_number {
                messages.push(map_from_rawgenlmsg(message)?);
            }
        }
        Ok(messages)
    }
}

impl Resolver {
    /// Create a new empty resolver
    pub fn new() -> Self {
        Self {
            cache: HashMap::new(),
        }
    }

    /// Get the queried family from the cache if available
    pub fn cached_family(&self, family_name: &str) -> Option<Family> {
        self.cache.get(family_name).cloned()
    }

    /// Queries information about the `family_name`.
    /// Returns the internal ID and multicast groups
    /// for the family.
    ///
    /// Results are cached until [`Resolver::invalidate_family()`] or
    /// [`Resolver::clear_cache()`] is called. The kernel may reuse a family ID
    /// after unregistering the original family, so the caller is responsible
    /// for invalidating stale entries.
    pub async fn query_family(
        &mut self,
        handle: &GenetlinkHandle,
        family_name: &str,
    ) -> Result<Family, GenetlinkError> {
        if let Some(family) = self.cache.get(family_name) {
            return Ok(family.clone());
        }

        let mut res = handle.send_request(get_family_request(family_name))?;
        while let Some(result) = res.next().await {
            self.handle_family_response(family_name, result?.payload)?;
        }

        self.cached_family(family_name)
            .ok_or(GenetlinkError::NoMessageReceived)
    }

    /// Blocking variant of [`Resolver::query_family()`] that queries the
    /// kernel through `socket` instead of an async connection.
    pub fn query_family_blocking(
        &mut self,
        socket: &mut BlockingSocket,
        family_name: &str,
    ) -> Result<Family, GenetlinkError> {
        if let Some(family) = self.cache.get(family_name) {
            return Ok(family.clone());
        }

        let sequence_number = socket.send(get_family_request(family_name))?;
        loop {
            for message in socket.recv(sequence_number)? {
                // Without `NLM_F_ACK`, the request is complete after an error,
                // `NLMSG_DONE`, or a reply without `NLM_F_MULTIPART`, as in
                // netlink-proto.
                let done = match message.payload {
                    NetlinkPayload::InnerMessage(_) => {
                        message.header.flags & NLM_F_MULTIPART == 0
                    }
                    _ => true,
                };
                self.handle_family_response(family_name, message.payload)?;
                if done {
                    return self
                        .cached_family(family_name)
                        .ok_or(GenetlinkError::NoMessageReceived);
                }
            }
        }
    }

    /// Resolve the IDs of `groups`, in order, through `socket`.
    ///
    /// Each family is queried at most once; later groups of the same family
    /// are served from the cache.
    pub fn multicast_group_ids_blocking(
        &mut self,
        socket: &mut BlockingSocket,
        groups: &[GenlProtocolFamily],
    ) -> Result<Vec<u32>, GenetlinkError> {
        groups
            .iter()
            .map(|group| {
                let family =
                    self.query_family_blocking(socket, group.family_name());
                multicast_group_id(family, group)
            })
            .collect()
    }

    /// Apply one response to a `CTRL_CMD_GETFAMILY` request to the cache.
    fn handle_family_response(
        &mut self,
        family_name: &str,
        payload: NetlinkPayload<GenlMessage<GenlCtrlMessage>>,
    ) -> Result<(), GenetlinkError> {
        match payload {
            NetlinkPayload::InnerMessage(genlmsg) => {
                self.update_family(family_name, genlmsg.payload.attrs)
            }
            NetlinkPayload::Error(e) => Err(e.into()),
            _ => Ok(()),
        }
    }

    fn update_family(
        &mut self,
        family_name: &str,
        nlas: Vec<GenlCtrlAttr>,
    ) -> Result<(), GenetlinkError> {
        let mut family =
            self.cache.remove(family_name).unwrap_or_else(|| Family {
                name: family_name.to_owned(),
                ..Default::default()
            });

        for nla in nlas {
            match nla {
                GenlCtrlAttr::FamilyId(id) => family.id = id,
                GenlCtrlAttr::Version(version) => family.version = version,
                GenlCtrlAttr::HdrSize(hdrsize) => family.hdrsize = hdrsize,
                GenlCtrlAttr::MaxAttr(maxattr) => family.maxattr = maxattr,
                GenlCtrlAttr::Ops(ops) => family.ops = ops,
                GenlCtrlAttr::McastGroups(groups) => {
                    for group in groups {
                        let mut group_name = None;
                        let mut group_id = None;
                        for attr in group.attrs {
                            match attr {
                                GenlCtrlMcastGroupAttr::Name(name) => {
                                    group_name = Some(name);
                                }
                                GenlCtrlMcastGroupAttr::Id(id) => {
                                    group_id = Some(id);
                                }
                                _ => {}
                            }
                        }
                        if let (Some(group_name), Some(group_id)) =
                            (group_name, group_id)
                        {
                            family
                                .multicast_groups
                                .insert(group_name, group_id);
                        }
                    }
                }
                _ => {}
            }
        }

        if family.id == 0 {
            return Err(GenetlinkError::AttributeNotFound(
                "CTRL_ATTR_FAMILY_ID".to_owned(),
            ));
        }

        self.cache.insert(family_name.to_owned(), family);
        Ok(())
    }

    /// Remove a single family from the cache.
    ///
    /// The kernel can reuse family IDs after a family is unregistered, so a
    /// long-lived process should invalidate entries when it observes a
    /// `CTRL_CMD_DELFAMILY`/`CTRL_CMD_NEWFAMILY` notification or knows that a
    /// module was reloaded.
    ///
    /// Returns `true` if the family was cached.
    pub fn invalidate_family(&mut self, family_name: &str) -> bool {
        self.cache.remove(family_name).is_some()
    }

    pub fn clear_cache(&mut self) {
        self.cache.clear();
    }
}

/// Look up the ID of `group` in the result of querying its family.
///
/// The kernel replies `ENOENT` for a family that is not registered. Such a
/// family has no multicast groups, so a missing family and a missing group are
/// both reported as [`GenetlinkError::MulticastGroupNotFound`].
pub(crate) fn multicast_group_id(
    family: Result<Family, GenetlinkError>,
    group: &GenlProtocolFamily,
) -> Result<u32, GenetlinkError> {
    let not_found = || GenetlinkError::MulticastGroupNotFound {
        family: group.family_name().to_owned(),
        group: group.group_name().to_owned(),
    };
    match family {
        Ok(family) => family
            .multicast_groups
            .get(group.group_name())
            .copied()
            .ok_or_else(not_found),
        Err(GenetlinkError::NetlinkError(err)) if err.code == -libc::ENOENT => {
            Err(not_found())
        }
        Err(err) => Err(err),
    }
}

#[cfg(all(test, feature = "tokio_socket"))]
mod test {
    use super::*;
    use crate::new_connection;
    use std::io::ErrorKind;

    #[tokio::test]
    async fn test_resolver_nlctrl() {
        let (conn, handle, _) = new_connection().unwrap();
        tokio::spawn(conn);

        let mut resolver = Resolver::new();
        let family_name = String::from("nlctrl");
        let family =
            resolver.query_family(&handle, &family_name).await.unwrap();
        // nlctrl should always be 0x10
        assert_eq!(family.id, 0x10);
        assert_eq!(resolver.cached_family(&family_name), Some(family));
    }

    const TEST_FAMILIES: &[&str] = &[
        "devlink",
        "ethtool",
        "acpi_event",
        "tcp_metrics",
        "TASKSTATS",
        "nl80211",
    ];

    #[tokio::test]
    async fn test_resolver_cache() {
        let (conn, handle, _) = new_connection().unwrap();
        tokio::spawn(conn);

        let mut resolver = Resolver::new();

        // Test if family id cached
        for name in TEST_FAMILIES.iter().copied() {
            let family = match resolver.query_family(&handle, name).await {
                Ok(family) => family,
                Err(e) => {
                    if let GenetlinkError::NetlinkError(err) = &e {
                        if err.to_io().kind() == ErrorKind::NotFound {
                            continue;
                        }
                    }
                    panic!("{}", e)
                }
            };
            dbg!(&family);

            let cache = resolver.cached_family(name).unwrap();
            assert_eq!(family, cache);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use netlink_packet_generic::{
        GenlCtrlMcastGroupSet, GenlCtrlOpAttr, GenlCtrlOpFlags,
    };

    #[test]
    fn update_family_parses_metadata() {
        let mut resolver = Resolver::new();
        resolver
            .update_family(
                "test",
                vec![
                    GenlCtrlAttr::FamilyName("test".to_string()),
                    GenlCtrlAttr::FamilyId(42),
                    GenlCtrlAttr::Version(3),
                    GenlCtrlAttr::HdrSize(8),
                    GenlCtrlAttr::MaxAttr(10),
                    GenlCtrlAttr::Ops(vec![GenlCtrlOpSet::new(
                        1,
                        vec![
                            GenlCtrlOpAttr::Id(1),
                            GenlCtrlOpAttr::Flags(GenlCtrlOpFlags::CmdCapDo),
                        ],
                    )]),
                    GenlCtrlAttr::McastGroups(vec![
                        GenlCtrlMcastGroupSet::new(
                            1,
                            vec![
                                GenlCtrlMcastGroupAttr::Id(100),
                                GenlCtrlMcastGroupAttr::Name(
                                    "events".to_string(),
                                ),
                            ],
                        ),
                    ]),
                ],
            )
            .unwrap();

        let family = resolver.cached_family("test").unwrap();
        assert_eq!(family.name, "test");
        assert_eq!(family.id, 42);
        assert_eq!(family.version, 3);
        assert_eq!(family.hdrsize, 8);
        assert_eq!(family.maxattr, 10);
        assert_eq!(family.ops.len(), 1);
        assert_eq!(family.ops[0].index, 1);
        assert_eq!(family.multicast_groups.get("events"), Some(&100u32));
    }

    #[test]
    fn invalidate_family_removes_entry() {
        let mut resolver = Resolver::new();
        resolver
            .update_family("test", vec![GenlCtrlAttr::FamilyId(42)])
            .unwrap();
        assert!(resolver.cached_family("test").is_some());

        assert!(resolver.invalidate_family("test"));
        assert!(resolver.cached_family("test").is_none());
        assert!(!resolver.invalidate_family("test"));
    }

    #[test]
    fn blocking_resolution_keeps_order_and_queries_each_family_once() {
        let mut resolver = Resolver::new();
        // A cached fake family keeps the test independent of optional kernel
        // families while still mixing in a real kernel query for `nlctrl`.
        resolver
            .update_family(
                "test",
                vec![
                    GenlCtrlAttr::FamilyId(42),
                    GenlCtrlAttr::McastGroups(vec![
                        GenlCtrlMcastGroupSet::new(
                            1,
                            vec![
                                GenlCtrlMcastGroupAttr::Name("a".to_string()),
                                GenlCtrlMcastGroupAttr::Id(100),
                            ],
                        ),
                        GenlCtrlMcastGroupSet::new(
                            2,
                            vec![
                                GenlCtrlMcastGroupAttr::Name("b".to_string()),
                                GenlCtrlMcastGroupAttr::Id(200),
                            ],
                        ),
                    ]),
                ],
            )
            .unwrap();
        let mut socket = BlockingSocket::new().unwrap();

        let ids = resolver
            .multicast_group_ids_blocking(
                &mut socket,
                &[
                    GenlProtocolFamily::new("test", "b"),
                    GenlProtocolFamily::new("nlctrl", "notify"),
                    GenlProtocolFamily::new("test", "a"),
                    GenlProtocolFamily::new("nlctrl", "notify"),
                ],
            )
            .unwrap();

        let notify = u32::from(GenlCtrlMessage::FAMILY_ID);
        assert_eq!(ids, [200, notify, 100, notify]);
        // Only `nlctrl` needed a kernel query, and it was sent once.
        assert_eq!(socket.sequence_number, 1);
    }

    #[test]
    fn update_family_requires_family_id() {
        let mut resolver = Resolver::new();
        let err = resolver
            .update_family("test", vec![GenlCtrlAttr::Version(3)])
            .unwrap_err();
        assert!(matches!(err, GenetlinkError::AttributeNotFound(_)));
        assert!(resolver.cached_family("test").is_none());
    }
}
