use std::{
    fs,
    io::{self, Write},
    path::Path,
    time::{Duration, SystemTime},
};

use anyhow::{Context, Result};
use panel_adapters::PemIdentity;
use rcgen::{CertificateParams, DnType, KeyPair, PKCS_ECDSA_P256_SHA256};
use sha2::{Digest, Sha256};
use tempfile::NamedTempFile;

pub(super) fn load_or_create(
    directory: &Path,
    label: &str,
    mut names: Vec<String>,
) -> Result<PemIdentity> {
    names.retain(|name| !name.is_empty());
    names.sort_unstable();
    names.dedup();
    let mut hash = blake3::Hasher::new();
    for name in &names {
        hash.update(&(name.len() as u64).to_le_bytes());
        hash.update(name.as_bytes());
    }
    let path = directory.join(format!("{}.pem", hash.finalize().to_hex()));
    match fs::read_to_string(&path) {
        Ok(pem) => return read_identity(&pem).with_context(|| format!("read {}", path.display())),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).with_context(|| format!("read {}", path.display())),
    }

    let common_name = names
        .first()
        .cloned()
        .unwrap_or_else(|| "Oxrift node".into());
    let mut params = CertificateParams::new(names).context("invalid managed TLS server names")?;
    params
        .distinguished_name
        .push(DnType::CommonName, common_name);
    params
        .extended_key_usages
        .push(rcgen::ExtendedKeyUsagePurpose::ServerAuth);
    let now = SystemTime::now();
    params.not_before = (now - Duration::from_secs(300)).into();
    params.not_after = (now + Duration::from_secs(3650 * 24 * 3600)).into();
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    let certificate = params.self_signed(&key)?;
    let identity = PemIdentity {
        certificate: certificate.pem(),
        private_key: key.serialize_pem(),
    };

    fs::create_dir_all(directory).with_context(|| format!("create {}", directory.display()))?;
    // Store the pair together so an interrupted or concurrent start cannot publish half an identity.
    let mut file = NamedTempFile::new_in(directory)?;
    file.write_all(identity.certificate.as_bytes())?;
    file.write_all(identity.private_key.as_bytes())?;
    file.as_file().sync_all()?;
    match file.persist_noclobber(&path) {
        Ok(_) => {
            let fingerprint: String = Sha256::digest(certificate.der().as_ref())
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect();
            log::info!(
                "{label}: generated node TLS certificate {} (SHA-256 {})",
                path.display(),
                fingerprint
            );
            Ok(identity)
        }
        Err(error) if error.error.kind() == io::ErrorKind::AlreadyExists => {
            let pem =
                fs::read_to_string(&path).with_context(|| format!("read {}", path.display()))?;
            read_identity(&pem).with_context(|| format!("read {}", path.display()))
        }
        Err(error) => Err(error.error).with_context(|| format!("save {}", path.display())),
    }
}

fn read_identity(pem: &str) -> Result<PemIdentity> {
    let key = pem
        .find("-----BEGIN PRIVATE KEY-----")
        .context("missing generated TLS private key")?;
    let (certificate, private_key) = pem.split_at(key);
    Ok(PemIdentity {
        certificate: certificate.to_owned(),
        private_key: private_key.to_owned(),
    })
}

pub(super) fn fingerprint(pem: &str) -> Result<String> {
    let certificate = rustls_pemfile::certs(&mut pem.as_bytes())
        .next()
        .transpose()?
        .context("missing managed leaf certificate")?;
    Ok(Sha256::digest(certificate.as_ref())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect())
}
