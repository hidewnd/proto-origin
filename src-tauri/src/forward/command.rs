use anyhow::{Context, Result};
use policy::PathUse;
use serde::Serialize;
use std::collections::BTreeSet;
use tree_sitter::{Node, Parser};

// 场景只用于说明命令在哪里执行。安全原因独立累积，任何场景都不能抵消风险。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum CommandScope {
    Container,
    Middleware,
    Deployment,
    Home,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum SecurityReason {
    Administrator,
    SwitchUser,
    MissingAccount,
    Accounts,
    Permissions,
    SystemControl,
    SystemPath,
    Credentials,
    HostAccess,
    MiddlewareAccess,
    Remote,
    ShellSyntax,
    DynamicCommand,
    DynamicPath,
    InlineScript,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct SshReview {
    pub(crate) scopes: BTreeSet<CommandScope>,
    pub(crate) reasons: BTreeSet<SecurityReason>,
    pub(crate) sudo_args: Option<Vec<String>>,
}

impl SshReview {
    pub(crate) fn separate(&self) -> bool {
        !self.reasons.is_empty()
    }

    pub(crate) fn elevated(&self) -> bool {
        self.reasons.contains(&SecurityReason::Administrator)
            || self.reasons.contains(&SecurityReason::SwitchUser)
    }
}

mod policy;

/// 无需再次确认的基础查询仍限于原有的标准路径和参数范围。
fn basic_query(command: &str) -> bool {
    let mut words = command.split_ascii_whitespace();
    let basic = match words.next() {
        Some("pwd" | "whoami" | "date" | "hostname" | "uptime") => words.next().is_none(),
        Some("id" | "uname" | "df" | "free" | "ls" | "cat" | "wc" | "head" | "tail" | "du") => true,
        _ => false,
    };
    basic
        && command
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b" ._-/+:,@".contains(&b))
}

pub(crate) fn ssh_review(
    command: &str,
    username: Option<&str>,
    has_password: bool,
) -> Result<Option<SshReview>> {
    let mut review = SshReview::default();
    match username {
        None => {
            review.reasons.insert(SecurityReason::MissingAccount);
        }
        Some(name)
            if name.eq_ignore_ascii_case("root") || name.eq_ignore_ascii_case("administrator") =>
        {
            review.reasons.insert(SecurityReason::Administrator);
        }
        Some(_)
            if has_password
                && matches!(
                    command.split_ascii_whitespace().next(),
                    Some("sudo" | "/usr/bin/sudo")
                ) =>
        {
            // 只有原文是单条、参数明确的直接 sudo 才能建立认证通道，子命令永远不参与。
            review.sudo_args = sudo_arguments(command);
        }
        _ => {}
    }
    let mut parser = Parser::new();
    parser.set_language(&tree_sitter_bash::LANGUAGE.into())?;
    let mut scripts = vec![command.to_owned()];
    while let Some(source) = scripts.pop() {
        let tree = parser
            .parse(&source, None)
            .context("SSH_COMMAND_PARSE_FAILED")?;
        let root = tree.root_node();
        if root.has_error() {
            review.reasons.insert(SecurityReason::ShellSyntax);
        }
        // 遍历完整语法树，包括条件分支、子 shell、命令替换和管道。字符串数据不会被当作程序。
        let mut nodes = vec![root];
        let mut cursor = root.walk();
        while let Some(node) = nodes.pop() {
            nodes.extend(node.named_children(&mut cursor));
            match node.kind() {
                "command" => {
                    let Some(name) = node
                        .child_by_field_name("name")
                        .filter(|name| !name.byte_range().is_empty())
                    else {
                        review.reasons.insert(SecurityReason::ShellSyntax);
                        continue;
                    };
                    let words = std::iter::once(name)
                        .chain(node.children_by_field_name("argument", &mut cursor))
                        .map(|n| shell_word(n, &source))
                        .collect::<Vec<_>>();
                    let input = literal_stdin(node, &source);
                    review.inspect_call(&words, input.as_deref(), &mut scripts);
                }
                "file_redirect" => {
                    if let Some(destination) = node.child_by_field_name("destination") {
                        let path = shell_word(destination, &source);
                        let output =
                            source[node.start_byte()..destination.start_byte()].contains('>');
                        review.inspect_path(
                            &path,
                            if output {
                                PathUse::Modify
                            } else {
                                PathUse::Read
                            },
                        );
                    }
                }
                "variable_assignment" => {
                    if let Some(value) = node.child_by_field_name("value") {
                        review.inspect_path(&shell_word(value, &source), PathUse::Read);
                    }
                }
                _ => {}
            }
        }
    }
    // 即使是 cat、head 等基础命令，也必须先检查凭据和系统路径。
    if !review.separate() && basic_query(command) {
        Ok(None)
    } else {
        Ok(Some(review))
    }
}

/// 只有接收标准输入的程序才决定内容是否应按代码分析。cat 的文档内容仍是数据。
fn literal_stdin(mut command: Node<'_>, source: &str) -> Option<String> {
    if let Some(redirect) = command.child_by_field_name("redirect") {
        if redirect.kind() == "herestring_redirect" {
            return redirect.named_child(0).map(|node| shell_word(node, source));
        }
    }
    // Bash 语法树把列表最后一条命令的 here-doc 挂在整个列表外。
    let mut parent = command.parent()?;
    while parent.kind() == "list" && command.next_named_sibling().is_none() {
        command = parent;
        parent = command.parent()?;
    }
    if parent.kind() != "redirected_statement" {
        return None;
    }
    let mut cursor = parent.walk();
    for redirect in parent.children_by_field_name("redirect", &mut cursor) {
        if redirect.kind() == "heredoc_redirect" {
            let mut cursor = redirect.walk();
            return redirect
                .named_children(&mut cursor)
                .find(|child| child.kind() == "heredoc_body")
                .map(|body| source[body.byte_range()].to_owned());
        }
    }
    None
}

fn shell_word(node: Node<'_>, source: &str) -> String {
    let text = &source[node.byte_range()];
    // 语法树已经给出每个参数的边界。只还原单词内的引号与转义，不展开变量或执行替换。
    if text.contains(['\'', '"', '\\']) {
        if let Some(mut words) = shlex::split(text) {
            if words.len() == 1 {
                return words.remove(0);
            }
        }
    }
    text.to_owned()
}

/// 只处理能无歧义地拆成 argv 的直接 sudo 调用。由客户端控制认证选项和参数分隔符，
/// 不允许用户改写密码来源、提示、环境或 sudo 的运行模式。
fn sudo_arguments(command: &str) -> Option<Vec<String>> {
    if !command
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b" ._-/+:,@%=".contains(&b))
    {
        return None;
    }
    let mut words = command.split_ascii_whitespace().skip(1).peekable();
    let mut args = Vec::new();
    while let Some(&word) = words.peek() {
        match word {
            "-u" | "-g" => {
                words.next();
                let name = words.next()?;
                if name.starts_with('-')
                    || !name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
                {
                    return None;
                }
                args.extend([word.to_owned(), name.to_owned()]);
            }
            "-H" => args.push(words.next()?.to_owned()),
            "--" => {
                words.next();
                break;
            }
            _ => break,
        }
    }
    let program = words.next()?;
    if program.starts_with('-') || program.contains('=') {
        return None;
    }
    args.extend(["--".to_owned(), program.to_owned()]);
    args.extend(words.map(str::to_owned));
    Some(args)
}
