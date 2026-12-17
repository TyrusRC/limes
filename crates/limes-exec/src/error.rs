use std::io;

/// Failures of the supervisor, the secret files and the redactor.
#[derive(Debug, thiserror::Error)]
pub enum ExecError {
    #[error("failed to spawn the tool: {0}")]
    Spawn(#[source] io::Error),
    #[error("i/o error while supervising the tool: {0}")]
    Io(#[from] io::Error),
    #[error(
        "secrets must be at least {min} bytes long, otherwise redaction would hide ordinary text"
    )]
    SecretTooShort { min: usize },
    #[error("secret file names may only contain ASCII letters, digits, '-' and '_'")]
    InvalidSecretName,
}
