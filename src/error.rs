use std::fmt;

/// Application errors. In Phase 1 every operational/configuration error maps
/// to exit code 2; compatibility violations (exit code 1) are introduced by the
/// analysis pipeline in later phases.
#[derive(Debug)]
pub enum AppError {
    Config(String),
    Input(String),
    Io(std::io::Error),
}

impl AppError {
    pub fn exit_code(&self) -> i32 {
        match self {
            AppError::Config(_) | AppError::Input(_) => 2,
            AppError::Io(_) => 2,
        }
    }
}

pub(crate) fn elf_input_error(context: &str, error: impl std::fmt::Display) -> AppError {
    AppError::Input(format!("malformed ELF ({context}): {error}"))
}

impl fmt::Display for AppError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AppError::Config(message) => write!(f, "configuration error: {message}"),
            AppError::Input(message) => write!(f, "input error: {message}"),
            AppError::Io(error) => write!(f, "io error: {error}"),
        }
    }
}

impl std::error::Error for AppError {}

impl From<std::io::Error> for AppError {
    fn from(error: std::io::Error) -> Self {
        AppError::Io(error)
    }
}

impl From<serde_json::Error> for AppError {
    fn from(error: serde_json::Error) -> Self {
        AppError::Config(format!("json error: {error}"))
    }
}

pub type Result<T> = std::result::Result<T, AppError>;
