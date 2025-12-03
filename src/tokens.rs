use crate::{BootstrapError, Result};
use chrono::{DateTime, Duration, Utc};
use jsonwebtoken::{decode, encode, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegistrationToken {
    pub organization_id: String,
    pub client_name: String,
    pub expires_at: DateTime<Utc>,
    pub jti: Uuid,
}

#[derive(Debug, Serialize, Deserialize)]
struct TokenClaims {
    sub: String,           // client_name
    org: String,           // organization_id
    exp: i64,              // expiration timestamp
    iat: i64,              // issued at timestamp
    jti: String,           // unique token ID
    purpose: String,       // "cert_registration"
}

/// Encode a registration token as JWT
pub fn encode_token(token: RegistrationToken, secret: &[u8]) -> Result<String> {
    let claims = TokenClaims {
        sub: token.client_name,
        org: token.organization_id,
        exp: token.expires_at.timestamp(),
        iat: Utc::now().timestamp(),
        jti: token.jti.to_string(),
        purpose: "cert_registration".to_string(),
    };
    
    let jwt = encode(
        &Header::default(),
        &claims,
        &EncodingKey::from_secret(secret),
    )?;
    
    Ok(jwt)
}

/// Decode and validate a registration token JWT
pub fn decode_token(jwt: &str, secret: &[u8]) -> Result<RegistrationToken> {
    let mut validation = Validation::default();
    validation.validate_exp = true;
    
    let token_data = decode::<TokenClaims>(
        jwt,
        &DecodingKey::from_secret(secret),
        &validation,
    )?;
    
    let claims = token_data.claims;
    
    // Verify purpose
    if claims.purpose != "cert_registration" {
        return Err(BootstrapError::InvalidToken);
    }
    
    // Check expiration
    let expires_at = DateTime::from_timestamp(claims.exp, 0)
        .ok_or_else(|| BootstrapError::Token("Invalid expiration timestamp".to_string()))?;
    
    if Utc::now() > expires_at {
        return Err(BootstrapError::TokenExpired);
    }
    
    let jti = Uuid::parse_str(&claims.jti)
        .map_err(|e| BootstrapError::Token(format!("Invalid JTI: {}", e)))?;
    
    Ok(RegistrationToken {
        organization_id: claims.org,
        client_name: claims.sub,
        expires_at,
        jti,
    })
}

/// Create a new registration token
pub fn create_registration_token(
    organization_id: String,
    client_name: String,
    ttl: Duration,
) -> RegistrationToken {
    RegistrationToken {
        organization_id,
        client_name,
        expires_at: Utc::now() + ttl,
        jti: Uuid::new_v4(),
    }
}

/// Hash a token for storage (to prevent token leakage from DB)
pub fn hash_token(jwt: &str) -> String {
    use openssl::hash::{hash, MessageDigest};
    let digest = hash(MessageDigest::sha256(), jwt.as_bytes()).unwrap();
    hex::encode(digest)
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_encode_decode_token() {
        let secret = b"test-secret-key";
        
        let token = create_registration_token(
            "org-123".to_string(),
            "client-01".to_string(),
            Duration::hours(1),
        );
        
        let jwt = encode_token(token.clone(), secret).unwrap();
        assert!(!jwt.is_empty());
        
        let decoded = decode_token(&jwt, secret).unwrap();
        assert_eq!(decoded.organization_id, token.organization_id);
        assert_eq!(decoded.client_name, token.client_name);
        assert_eq!(decoded.jti, token.jti);
    }
    
    #[test]
    fn test_expired_token() {
        let secret = b"test-secret-key";
        
        let token = RegistrationToken {
            organization_id: "org-123".to_string(),
            client_name: "client-01".to_string(),
            expires_at: Utc::now() - Duration::hours(1), // Already expired
            jti: Uuid::new_v4(),
        };
        
        let jwt = encode_token(token, secret).unwrap();
        let result = decode_token(&jwt, secret);
        
        // JWT library will catch expired token as Jwt error
        assert!(result.is_err());
    }
    
    #[test]
    fn test_invalid_secret() {
        let secret1 = b"secret1";
        let secret2 = b"secret2";
        
        let token = create_registration_token(
            "org-123".to_string(),
            "client-01".to_string(),
            Duration::hours(1),
        );
        
        let jwt = encode_token(token, secret1).unwrap();
        let result = decode_token(&jwt, secret2);
        
        assert!(result.is_err());
    }
}
