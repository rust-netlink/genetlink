// SPDX-License-Identifier: MIT

mod connection;
mod error;
mod handle;
mod message;
mod resolver;

#[cfg(feature = "tokio_socket")]
pub use self::connection::{
    new_connection, new_connection_with_multicast_groups,
};
pub use self::connection::{
    new_connection_with_socket, new_connection_with_socket_and_group_ids,
    new_connection_with_socket_and_multicast_groups,
    resolve_multicast_group_ids, GenlMulticastGroup,
};
pub use self::error::GenetlinkError;
pub use self::handle::GenetlinkHandle;
pub use self::message::RawGenlMessage;
