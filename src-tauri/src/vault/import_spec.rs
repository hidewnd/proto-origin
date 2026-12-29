//! 桥接工具声明和桌面端共享的文件导入契约。
use serde::{Deserialize, Serialize};
pub(crate) const TOOL: &str = "import_local_files";
pub(crate) const MAX_FILES: usize = 16;
pub(crate) const MAX_FILE_KIB: u64 = 256;
pub(crate) const MAX_PATH_CHARS: usize = 1024;
pub(crate) const MAX_NAME_CHARS: usize = 100;
pub(crate) const MAX_PURPOSE_CHARS: usize = 1000;

#[derive(Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Kind {
    Rsa,
    SshPublicKey,
    Certificate,
    Token,
    Note,
    Recovery,
}

pub(crate) const KINDS: [Kind; 6] = [
    Kind::Rsa,
    Kind::SshPublicKey,
    Kind::Certificate,
    Kind::Token,
    Kind::Note,
    Kind::Recovery,
];

impl Kind {
    #[allow(dead_code)]
    pub(crate) fn destination(self) -> (&'static str, &'static str) {
        match self {
            Self::Rsa => ("rsa", "private_key"),
            Self::SshPublicKey => ("rsa", "public_key"),
            Self::Certificate => ("certificate", "certificate"),
            Self::Token => ("token", "token"),
            Self::Note => ("note", "body"),
            Self::Recovery => ("recovery", "codes"),
        }
    }
}
