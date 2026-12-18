use std::{borrow::Cow, collections::HashMap};

use proxy_core::users::UserSpec;
use serde::{
    Deserialize, Deserializer,
    de::{Error, SeqAccess, Visitor},
};
use uuid::Uuid;

use crate::UserList;

#[derive(Deserialize)]
pub(crate) struct UserResponse {
    pub users: UserList,
}

#[derive(Deserialize)]
struct RemoteUser<'a> {
    id: u64,
    #[serde(borrow)]
    uuid: Cow<'a, str>,
    speed_limit: Option<u32>,
    device_limit: Option<usize>,
}

// Decode directly into the published representation on the adapter's decode
// worker. Only noncanonical passwords need to outlive the response body.
impl<'de> Deserialize<'de> for UserList {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_seq(UsersVisitor)
    }
}

struct UsersVisitor;

impl<'de> Visitor<'de> for UsersVisitor {
    type Value = UserList;

    fn expecting(&self, fmt: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        fmt.write_str("a list of panel users")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut users: A) -> Result<UserList, A::Error> {
        let mut specs = Vec::with_capacity(users.size_hint().unwrap_or(0).min(16384));
        let mut password_overrides = HashMap::new();
        while let Some(user) = users.next_element::<RemoteUser<'de>>()? {
            let uuid: Uuid = user
                .uuid
                .parse()
                .map_err(|_| A::Error::custom("invalid panel user UUID"))?;
            let mut canonical = [0; 36];
            if user.uuid.as_ref() != uuid.hyphenated().encode_lower(&mut canonical) {
                // Classic Shadowsocks subscriptions use the original UUID string as a password.
                password_overrides.insert(uuid, user.uuid.into_owned());
            }
            specs.push(UserSpec {
                uid: user.id,
                uuid,
                flow: None,
                speed_limit: user.speed_limit.unwrap_or(0),
                device_limit: user.device_limit.unwrap_or(0),
            });
        }
        Ok(UserList {
            specs,
            password_overrides,
        })
    }
}
