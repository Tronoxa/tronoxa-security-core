// Wire field numbers from tronprotocol/protocol core/Tron.proto and core/contract/*.proto.
// Only wallet-supported fields are admitted. The review decoder rejects non-round-tripping input.
use prost::Message;

#[derive(Clone, PartialEq, Message)]
pub(super) struct RawTransaction {
    #[prost(bytes, tag = "1")]
    pub ref_bytes: Vec<u8>,
    #[prost(int64, tag = "3")]
    pub ref_num: i64,
    #[prost(bytes, tag = "4")]
    pub ref_hash: Vec<u8>,
    #[prost(int64, tag = "8")]
    pub expiration: i64,
    #[prost(bytes, tag = "10")]
    pub memo: Vec<u8>,
    #[prost(message, repeated, tag = "11")]
    pub contracts: Vec<Contract>,
    #[prost(int64, tag = "14")]
    pub timestamp: i64,
    #[prost(int64, tag = "18")]
    pub fee_limit: i64,
}

#[derive(Clone, PartialEq, Message)]
pub(super) struct Contract {
    #[prost(int32, tag = "1")]
    pub kind: i32,
    #[prost(message, optional, tag = "2")]
    pub parameter: Option<Parameter>,
    #[prost(int32, tag = "5")]
    pub permission: i32,
}

#[derive(Clone, PartialEq, Message)]
pub(super) struct Parameter {
    #[prost(string, tag = "1")]
    pub type_url: String,
    #[prost(bytes, tag = "2")]
    pub value: Vec<u8>,
}

#[derive(Clone, PartialEq, Message)]
pub(super) struct Transfer {
    #[prost(bytes, tag = "1")]
    pub owner: Vec<u8>,
    #[prost(bytes, tag = "2")]
    pub recipient: Vec<u8>,
    #[prost(int64, tag = "3")]
    pub amount: i64,
}

#[derive(Clone, PartialEq, Message)]
pub(super) struct Trigger {
    #[prost(bytes, tag = "1")]
    pub owner: Vec<u8>,
    #[prost(bytes, tag = "2")]
    pub target: Vec<u8>,
    #[prost(int64, tag = "3")]
    pub value: i64,
    #[prost(bytes, tag = "4")]
    pub data: Vec<u8>,
}

#[derive(Clone, PartialEq, Message)]
pub(super) struct Stake {
    #[prost(bytes, tag = "1")]
    pub owner: Vec<u8>,
    #[prost(int64, tag = "2")]
    pub amount: i64,
    #[prost(int32, tag = "3")]
    pub resource: i32,
}

#[derive(Clone, PartialEq, Message)]
pub(super) struct Delegation {
    #[prost(bytes, tag = "1")]
    pub owner: Vec<u8>,
    #[prost(int32, tag = "2")]
    pub resource: i32,
    #[prost(int64, tag = "3")]
    pub amount: i64,
    #[prost(bytes, tag = "4")]
    pub receiver: Vec<u8>,
    #[prost(bool, tag = "5")]
    pub locked: bool,
    #[prost(int64, tag = "6")]
    pub lock_period: i64,
}

#[derive(Clone, PartialEq, Message)]
pub(super) struct Owner {
    #[prost(bytes, tag = "1")]
    pub owner: Vec<u8>,
}

#[derive(Clone, PartialEq, Message)]
pub(super) struct Votes {
    #[prost(bytes, tag = "1")]
    pub owner: Vec<u8>,
    #[prost(message, repeated, tag = "2")]
    pub votes: Vec<Vote>,
    #[prost(bool, tag = "3")]
    pub support: bool,
}

#[derive(Clone, PartialEq, Message)]
pub(super) struct Vote {
    #[prost(bytes, tag = "1")]
    pub witness: Vec<u8>,
    #[prost(int64, tag = "2")]
    pub count: i64,
}

#[derive(Clone, PartialEq, Message)]
pub(super) struct PermissionUpdate {
    #[prost(bytes, tag = "1")]
    pub owner: Vec<u8>,
    #[prost(message, optional, tag = "2")]
    pub owner_permission: Option<Permission>,
    #[prost(message, optional, tag = "3")]
    pub witness: Option<Permission>,
    #[prost(message, repeated, tag = "4")]
    pub active: Vec<Permission>,
}

#[derive(Clone, PartialEq, Message)]
pub(super) struct Permission {
    #[prost(int32, tag = "1")]
    pub kind: i32,
    #[prost(int32, tag = "2")]
    pub id: i32,
    #[prost(string, tag = "3")]
    pub name: String,
    #[prost(int64, tag = "4")]
    pub threshold: i64,
    #[prost(int32, tag = "5")]
    pub parent: i32,
    #[prost(bytes, tag = "6")]
    pub operations: Vec<u8>,
    #[prost(message, repeated, tag = "7")]
    pub keys: Vec<WeightedKey>,
}

#[derive(Clone, PartialEq, Message)]
pub(super) struct WeightedKey {
    #[prost(bytes, tag = "1")]
    pub address: Vec<u8>,
    #[prost(int64, tag = "2")]
    pub weight: i64,
}
