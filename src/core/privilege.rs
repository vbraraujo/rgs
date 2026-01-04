use nix::unistd::{Uid, User};

#[derive(Debug, Clone)]
pub struct PrivilegeContext {
    pub uid: u32,
    pub username: Option<String>,
    pub is_root: bool,
}

impl PrivilegeContext {
    pub fn detect() -> Self {
        let uid = Uid::current();
        let username = User::from_uid(uid)
            .ok()
            .and_then(|user| user.map(|u| u.name));
        Self {
            uid: uid.as_raw(),
            username,
            is_root: uid.is_root(),
        }
    }
}
