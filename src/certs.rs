use crate::{BootstrapError, Result};
use chrono::{DateTime, Utc};
use openssl::asn1::Asn1Time;
use openssl::bn::{BigNum, MsbOption};
use openssl::hash::MessageDigest;
use openssl::pkey::PKey;
use openssl::rsa::Rsa;
use openssl::x509::{X509, X509Name};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Certificate {
    pub pem: String,
    pub not_before: DateTime<Utc>,
    pub not_after: DateTime<Utc>,
    pub fingerprint: String,
}

impl Certificate {
    pub fn from_pem(pem: &str) -> Result<Self> {
        let x509 = X509::from_pem(pem.as_bytes())?;
        
        let not_before = parse_asn1_time(x509.not_before())?;
        let not_after = parse_asn1_time(x509.not_after())?;
        
        let fingerprint = x509
            .digest(MessageDigest::sha256())?
            .iter()
            .map(|b| format!("{:02x}", b))
            .collect::<Vec<_>>()
            .join(":");
        
        Ok(Self {
            pem: pem.to_string(),
            not_before,
            not_after,
            fingerprint,
        })
    }
    
    pub fn is_expired(&self) -> bool {
        Utc::now() > self.not_after
    }
    
    pub fn days_until_expiry(&self) -> i64 {
        (self.not_after - Utc::now()).num_days()
    }
    
    pub fn expires_soon(&self, days: i64) -> bool {
        self.days_until_expiry() < days
    }
}

/// Generate a new RSA private key
pub fn generate_private_key(bits: u32) -> Result<String> {
    let rsa = Rsa::generate(bits)?;
    let pkey = PKey::from_rsa(rsa)?;
    let pem = pkey.private_key_to_pem_pkcs8()?;
    Ok(String::from_utf8_lossy(&pem).to_string())
}

/// Verify a certificate against a CA certificate
pub fn verify_certificate(cert_pem: &str, ca_cert_pem: &str) -> Result<bool> {
    let cert = X509::from_pem(cert_pem.as_bytes())?;
    let ca_cert = X509::from_pem(ca_cert_pem.as_bytes())?;
    let ca_pubkey = ca_cert.public_key()?;
    
    Ok(cert.verify(&ca_pubkey)?)
}

/// Parse OpenSSL ASN1Time to chrono DateTime
fn parse_asn1_time(time: &openssl::asn1::Asn1TimeRef) -> Result<DateTime<Utc>> {
    let time_str = time.to_string();
    
    // ASN1Time format: "MMM DD HH:MM:SS YYYY GMT"
    let parsed = chrono::NaiveDateTime::parse_from_str(&time_str, "%b %d %H:%M:%S %Y GMT")
        .map_err(|e| BootstrapError::Certificate(format!("Failed to parse time: {}", e)))?;
    
    Ok(DateTime::from_naive_utc_and_offset(parsed, Utc))
}

/// Generate a CA certificate
pub fn generate_ca_certificate(
    subject_name: &str,
    validity_days: u32,
) -> Result<(String, String)> {
    let rsa = Rsa::generate(4096)?;
    let pkey = PKey::from_rsa(rsa)?;
    
    let mut name = X509Name::builder()?;
    name.append_entry_by_text("CN", subject_name)?;
    let name = name.build();
    
    let mut builder = X509::builder()?;
    builder.set_version(2)?;
    
    let serial = {
        let mut serial = BigNum::new()?;
        serial.rand(159, MsbOption::MAYBE_ZERO, false)?;
        serial.to_asn1_integer()?
    };
    builder.set_serial_number(&serial)?;
    
    builder.set_subject_name(&name)?;
    builder.set_issuer_name(&name)?;
    builder.set_pubkey(&pkey)?;
    
    let not_before = Asn1Time::days_from_now(0)?;
    let not_after = Asn1Time::days_from_now(validity_days)?;
    builder.set_not_before(&not_before)?;
    builder.set_not_after(&not_after)?;
    
    builder.sign(&pkey, MessageDigest::sha256())?;
    let cert = builder.build();
    
    let cert_pem = String::from_utf8_lossy(&cert.to_pem()?).to_string();
    let key_pem = String::from_utf8_lossy(&pkey.private_key_to_pem_pkcs8()?).to_string();
    
    Ok((cert_pem, key_pem))
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_generate_private_key() {
        let key = generate_private_key(2048).unwrap();
        assert!(key.contains("BEGIN PRIVATE KEY"));
        assert!(key.contains("END PRIVATE KEY"));
    }
    
    #[test]
    fn test_generate_ca_certificate() {
        let (cert, key) = generate_ca_certificate("Test CA", 365).unwrap();
        assert!(cert.contains("BEGIN CERTIFICATE"));
        assert!(key.contains("BEGIN PRIVATE KEY"));
        
        let parsed = Certificate::from_pem(&cert).unwrap();
        assert!(!parsed.is_expired());
        assert!(parsed.days_until_expiry() > 360);
    }
    
    #[test]
    fn test_certificate_from_pem() {
        let (cert_pem, _) = generate_ca_certificate("Test", 365).unwrap();
        let cert = Certificate::from_pem(&cert_pem).unwrap();
        
        assert!(!cert.fingerprint.is_empty());
        assert!(!cert.is_expired());
    }
}
