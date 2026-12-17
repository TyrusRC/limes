//! Shared pieces of the argument builders.

use std::ffi::OsString;
use std::fmt::Display;

use crate::error::TargetError;
use crate::header::InlineHeaders;
use crate::target::FilePath;

/// Header files handed to a tool as `@file` references, never inline. `Secret` also switches the tool to its
/// no-redirect mode so the values cannot follow a redirect to another host.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum Headers {
    #[default]
    None,
    Plain(Vec<FilePath>),
    Secret(Vec<FilePath>),
}

impl Headers {
    pub fn has_secrets(&self) -> bool {
        matches!(self, Self::Secret(_))
    }

    fn files(&self) -> &[FilePath] {
        match self {
            Self::None => &[],
            Self::Plain(files) | Self::Secret(files) => files,
        }
    }
}

/// A non-empty list of non-zero ports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortList(Vec<u16>);

impl PortList {
    pub fn new(ports: Vec<u16>) -> Result<Self, TargetError> {
        if ports.is_empty() || ports.contains(&0) {
            return Err(TargetError::Invalid("port list"));
        }
        Ok(Self(ports))
    }
}

impl Display for PortList {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let ports: Vec<String> = self.0.iter().map(u16::to_string).collect();
        formatter.write_str(&ports.join(","))
    }
}

#[derive(Debug, Default)]
pub(crate) struct Argv(Vec<OsString>);

impl Argv {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn flag(mut self, flag: &str) -> Self {
        self.0.push(flag.into());
        self
    }

    /// A validated value that is not preceded by a flag.
    pub fn positional(mut self, value: impl Display) -> Self {
        self.0.push(value.to_string().into());
        self
    }

    pub fn flags(mut self, flags: &[&str]) -> Self {
        self.0.extend(flags.iter().map(OsString::from));
        self
    }

    pub fn option(mut self, flag: &str, value: impl Display) -> Self {
        self.0.push(flag.into());
        self.0.push(value.to_string().into());
        self
    }

    pub fn option_if_some<T: Display>(self, flag: &str, value: Option<T>) -> Self {
        match value {
            Some(value) => self.option(flag, value),
            None => self,
        }
    }

    pub fn flag_if(self, condition: bool, flag: &str) -> Self {
        if condition { self.flag(flag) } else { self }
    }

    pub fn headers(mut self, headers: &Headers) -> Self {
        for file in headers.files() {
            self = self.option("-H", format!("@{file}"));
        }
        self
    }

    /// Inline `-H "Name: value"`; secret values become `[redacted]` when `redact` is set.
    pub fn inline_headers(mut self, headers: &InlineHeaders, redact: bool) -> Self {
        for (header, is_secret) in headers.redactable() {
            self = self.option("-H", header.line(redact && is_secret));
        }
        self
    }

    pub fn build(self) -> Vec<OsString> {
        self.0
    }
}

#[cfg(test)]
pub(crate) fn argv_strings(argv: &[OsString]) -> Vec<&str> {
    argv.iter()
        .map(|argument| argument.to_str().unwrap())
        .collect()
}
