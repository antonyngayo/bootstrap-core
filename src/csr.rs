use crate::{BootstrapError, Result};
use openssl::hash::MessageDigest;
use openssl::pkey::PKey;
use openssl::x509::extension::{ExtendedKeyUsage, KeyUsage};
use openssl::x509::{X509Name, X509Req, X509};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CertificateRequest {
    pub common_name: String,
    pub organization: String,
    pub country: Option<String>,
    pub state: Option<String>,
    pub locality: Option<String>,
}

/// Create a Certificate Signing Request (CSR)
pub fn create_csr(private_key_pem: &str, req: CertificateRequest) -> Result<String> {
    let pkey = PKey::private_key_from_pem(private_key_pem.as_bytes())?;
    
    let mut name = X509Name::builder()?;
    name.append_entry_by_text("CN", &req.common_name)?;
    name.append_entry_by_text("O", &req.organization)?;
    
    if let Some(country) = &req.country {
        name.append_entry_by_text("C", country)?;
    }
    if let Some(state) = &req.state {
        name.append_entry_by_text("ST", state)?;
    }
    if let Some(locality) = &req.locality {
        name.append_entry_by_text("L", locality)?;
    }
    
    let name = name.build();
    
    let mut req_builder = X509Req::builder()?;
    req_builder.set_subject_name(&name)?;
    req_builder.set_pubkey(&pkey)?;
    req_builder.sign(&pkey, MessageDigest::sha256())?;
    
    let csr = req_builder.build();
    let pem = csr.to_pem()?;
    
    Ok(String::from_utf8_lossy(&pem).to_string())
}

/// Parse a CSR and extract information
pub fn parse_csr(csr_pem: &str) -> Result<CertificateRequest> {
    let csr = X509Req::from_pem(csr_pem.as_bytes())?;
    let subject = csr.subject_name();
    
    let common_name = subject
        .entries_by_nid(openssl::nid::Nid::COMMONNAME)
        .next()
        .and_then(|e| e.data().as_utf8().ok())
        .map(|s| s.to_string())
        .ok_or_else(|| BootstrapError::Csr("Missing CN in CSR".to_string()))?;
    
    let organization = subject
        .entries_by_nid(openssl::nid::Nid::ORGANIZATIONNAME)
        .next()
        .and_then(|e| e.data().as_utf8().ok())
        .map(|s| s.to_string())
        .ok_or_else(|| BootstrapError::Csr("Missing O in CSR".to_string()))?;
    
    let country = subject
        .entries_by_nid(openssl::nid::Nid::COUNTRYNAME)
        .next()
        .and_then(|e| e.data().as_utf8().ok())
        .map(|s| s.to_string());
    
    let state = subject
        .entries_by_nid(openssl::nid::Nid::STATEORPROVINCENAME)
        .next()
        .and_then(|e| e.data().as_utf8().ok())
        .map(|s| s.to_string());
    
    let locality = subject
        .entries_by_nid(openssl::nid::Nid::LOCALITYNAME)
        .next()
        .and_then(|e| e.data().as_utf8().ok())
        .map(|s| s.to_string());
    
    Ok(CertificateRequest {
        common_name,
        organization,
        country,
        state,
        locality,
    })
}

/// Sign a CSR with a CA certificate
pub fn sign_csr(
    csr_pem: &str,
    ca_cert_pem: &str,
    ca_key_pem: &str,
    validity_days: u32,
) -> Result<String> {
    let csr = X509Req::from_pem(csr_pem.as_bytes())?;
    let ca_cert = X509::from_pem(ca_cert_pem.as_bytes())?;
    let ca_key = PKey::private_key_from_pem(ca_key_pem.as_bytes())?;
    
    // Verify CSR signature
    let csr_pubkey = csr.public_key()?;
    if !csr.verify(&csr_pubkey)? {
        return Err(BootstrapError::Csr("Invalid CSR signature".to_string()));
    }
    
    let mut cert_builder = X509::builder()?;
    cert_builder.set_version(2)?;
    
    // Generate serial number
    let serial = {
        use openssl::bn::{BigNum, MsbOption};
        let mut serial = BigNum::new()?;
        serial.rand(159, MsbOption::MAYBE_ZERO, false)?;
        serial.to_asn1_integer()?
    };
    cert_builder.set_serial_number(&serial)?;
    
    // Set subject from CSR
    cert_builder.set_subject_name(csr.subject_name())?;
    
    // Set issuer from CA
    cert_builder.set_issuer_name(ca_cert.subject_name())?;
    
    // Set public key from CSR
    cert_builder.set_pubkey(&csr_pubkey)?;
    
    // Set validity
    let not_before = openssl::asn1::Asn1Time::days_from_now(0)?;
    let not_after = openssl::asn1::Asn1Time::days_from_now(validity_days)?;
    cert_builder.set_not_before(&not_before)?;
    cert_builder.set_not_after(&not_after)?;
    
    // Add extensions for client authentication
    let key_usage = KeyUsage::new()
        .digital_signature()
        .key_encipherment()
        .build()?;
    cert_builder.append_extension(key_usage)?;
    
    let ext_key_usage = ExtendedKeyUsage::new()
        .client_auth()
        .build()?;
    cert_builder.append_extension(ext_key_usage)?;
    
    // Sign with CA key
    cert_builder.sign(&ca_key, MessageDigest::sha256())?;
    
    let cert = cert_builder.build();
    let pem = cert.to_pem()?;
    
    Ok(String::from_utf8_lossy(&pem).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::certs::{generate_ca_certificate, generate_private_key};
    
    #[test]
    fn test_create_and_parse_csr() {
        let key = generate_private_key(2048).unwrap();
        
        let req = CertificateRequest {
            common_name: "test-client".to_string(),
            organization: "Angani".to_string(),
            country: Some("KE".to_string()),
            state: Some("Nairobi".to_string()),
            locality: Some("Nairobi".to_string()),
        };
        
        let csr = create_csr(&key, req.clone()).unwrap();
        assert!(csr.contains("BEGIN CERTIFICATE REQUEST"));
        
        let parsed = parse_csr(&csr).unwrap();
        assert_eq!(parsed.common_name, req.common_name);
        assert_eq!(parsed.organization, req.organization);
        assert_eq!(parsed.country, req.country);
    }
    
    #[test]
    fn test_sign_csr() {
        let (ca_cert, ca_key) = generate_ca_certificate("Test CA", 365).unwrap();
        let client_key = generate_private_key(2048).unwrap();
        
        let req = CertificateRequest {
            common_name: "test-client".to_string(),
            organization: "Angani".to_string(),
            country: None,
            state: None,
            locality: None,
        };
        
        let csr = create_csr(&client_key, req).unwrap();
        let cert = sign_csr(&csr, &ca_cert, &ca_key, 365).unwrap();
        
        assert!(cert.contains("BEGIN CERTIFICATE"));
        
        // Verify the signed certificate
        use crate::certs::verify_certificate;
        assert!(verify_certificate(&cert, &ca_cert).unwrap());
    }
}
