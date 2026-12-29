//! 桥接工具声明和桌面校验共用的导入范围。只允许写入各模板指定的密文字段。
pub(crate) const TOOL: &str = "import_local_files";
pub(crate) const MAX_FILES: usize = 16;
pub(crate) const MAX_FILE_KIB: u64 = 256;
pub(crate) const MAX_PATH_CHARS: usize = 1024;
pub(crate) const MAX_NAME_CHARS: usize = 100;
pub(crate) const MAX_PURPOSE_CHARS: usize = 300;

pub(crate) const DESTINATIONS: [(&str, &str); 4] = [
    ("rsa", "private_key"),
    ("token", "token"),
    ("note", "body"),
    ("recovery", "codes"),
];
