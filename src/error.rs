use thiserror::Error;

#[derive(Error, Debug)]
pub enum BootstrapError {
    #[error("Certificate error: {0}")]
    Certificate(String),

    #[error("CSR error: {0}")]
    Csr(String),

    #[error("Token error: {0}")]
    Token(String),

    #[error("Token expired")]
    TokenExpired,

    #[error("Token already used")]
    TokenUsed,

    #[error("Invalid token")]
    InvalidToken,

    #[error("OpenSSL error: {0}")]
    OpenSsl(#[from] openssl::error::ErrorStack),

    #[error("JWT error: {0}")]
    Jwt(#[from] jsonwebtoken::errors::Error),

    #[error("Serialization error: {0}")]
    Serialization(#[from] serde_json::Error),

    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, BootstrapError>;
