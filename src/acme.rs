use anyhow::{Context, Result};
use instant_acme::{
    Account, AccountCredentials, AuthorizationStatus, ChallengeType, Identifier, LetsEncrypt,
    NewAccount, NewOrder, OrderStatus,
};
use std::sync::Arc;
use tracing::{info, warn};

use crate::activity::ActivityLog;
use crate::cloudflare::CloudflareClient;

/// ACME manager for certificate acquisition and renewal.
pub struct AcmeManager {
    directory_url: String,
    email: String,
    cloudflare: Arc<CloudflareClient>,
}

/// Output of an ACME order, including any freshly created account credentials
/// that the caller should persist for subsequent renewals.
pub struct AcmeOrderResult {
    pub private_key_pem: Vec<u8>,
    pub cert_chain_pem: Vec<u8>,
    pub new_account_credentials_json: Option<String>,
}

fn resolve_directory_url(configured: &str) -> String {
    let trimmed = configured.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("production") {
        LetsEncrypt::Production.url().to_string()
    } else if trimmed.eq_ignore_ascii_case("staging") {
        LetsEncrypt::Staging.url().to_string()
    } else {
        trimmed.to_string()
    }
}

impl AcmeManager {
    /// Create a new ACME manager.
    pub fn new(directory_url: String, email: String, cloudflare: Arc<CloudflareClient>) -> Self {
        Self {
            directory_url,
            email,
            cloudflare,
        }
    }

    /// Order and obtain a certificate for the given domain, reusing saved ACME
    /// account credentials when available and cleaning up DNS-01 TXT records
    /// before returning so a subsequent process restart cannot drop cleanup.
    pub async fn order_certificate(
        &self,
        domain: &str,
        wildcard: bool,
        saved_credentials_json: Option<&str>,
        log: Option<&ActivityLog>,
        op_id: &str,
    ) -> Result<AcmeOrderResult> {
        info!("Starting ACME certificate order for: {}", domain);
        let op = "Request Certificate";
        emit(log, op_id, op, &format!("Starting order for: {}", domain));

        let url = resolve_directory_url(&self.directory_url);

        let (account, new_account_credentials_json) = if let Some(json) = saved_credentials_json {
            match serde_json::from_str::<AccountCredentials>(json) {
                Ok(creds) => {
                    emit(log, op_id, op, "Loading saved ACME account...");
                    let account = Account::builder()?
                        .from_credentials(creds)
                        .await
                        .context("failed to load saved ACME account")?;
                    (account, None)
                }
                Err(e) => {
                    warn!("Ignoring unreadable saved ACME credentials: {}", e);
                    create_account(&url, &self.email, log, op_id, op).await?
                }
            }
        } else {
            create_account(&url, &self.email, log, op_id, op).await?
        };

        let identifiers = if wildcard {
            vec![
                Identifier::Dns(format!("*.{}", domain)),
                Identifier::Dns(domain.to_string()),
            ]
        } else {
            vec![Identifier::Dns(domain.to_string())]
        };

        emit(log, op_id, op, "Placing certificate order...");
        let mut order = account
            .new_order(&NewOrder::new(&identifiers))
            .await
            .context("failed to create ACME order")?;

        let state = order.state();
        info!("Order state: {:?}", state.status);
        emit(
            log,
            op_id,
            op,
            &format!("Order created, status: {:?}", state.status),
        );

        if !matches!(state.status, OrderStatus::Pending) {
            anyhow::bail!("unexpected initial order status: {:?}", state.status);
        }

        emit(
            log,
            op_id,
            op,
            &format!("Received {} authorization(s)", identifiers.len()),
        );

        let mut created_records: Vec<(String, String, String)> = Vec::new();
        let mut authorizations = order.authorizations();
        while let Some(result) = authorizations.next().await {
            let mut authz = result?;
            if authz.status == AuthorizationStatus::Valid {
                info!("Authorization already valid for: {}", authz.identifier());
                continue;
            }

            if authz.status != AuthorizationStatus::Pending {
                cleanup_txt_records(&self.cloudflare, &created_records).await;
                anyhow::bail!(
                    "unexpected authorization status for {}: {:?}",
                    authz.identifier(),
                    authz.status
                );
            }

            let mut challenge = match authz
                .challenge(ChallengeType::Dns01)
                .context("no DNS-01 challenge found")
            {
                Ok(c) => c,
                Err(e) => {
                    cleanup_txt_records(&self.cloudflare, &created_records).await;
                    return Err(e);
                }
            };
            let Identifier::Dns(domain_name) = challenge.identifier().identifier else {
                cleanup_txt_records(&self.cloudflare, &created_records).await;
                anyhow::bail!("DNS-01 challenge returned non-DNS identifier");
            };
            info!(
                "Processing DNS-01 challenge for: {}",
                challenge.identifier()
            );
            emit(
                log,
                op_id,
                op,
                &format!(
                    "Setting up DNS-01 challenge for: {}",
                    challenge.identifier()
                ),
            );

            let dns_value = challenge.key_authorization().dns_value();
            let record_name = format!("_acme-challenge.{}", domain_name);

            let zone_id = match self.cloudflare.find_zone_id(domain_name).await {
                Ok(id) => id,
                Err(e) => {
                    cleanup_txt_records(&self.cloudflare, &created_records).await;
                    return Err(e);
                }
            };
            info!("Creating TXT record: {} = {}", record_name, dns_value);
            emit(
                log,
                op_id,
                op,
                &format!("Creating TXT record: {} via Cloudflare API", record_name),
            );

            let record_id = match self
                .cloudflare
                .create_txt_record(&zone_id, &record_name, &dns_value)
                .await
            {
                Ok(id) => id,
                Err(e) => {
                    cleanup_txt_records(&self.cloudflare, &created_records).await;
                    return Err(e);
                }
            };
            created_records.push((zone_id, record_id, record_name));

            emit(
                log,
                op_id,
                op,
                "TXT record created, waiting 10s for DNS propagation...",
            );

            info!("Waiting 10 seconds for DNS propagation");
            tokio::time::sleep(tokio::time::Duration::from_secs(10)).await;

            emit(
                log,
                op_id,
                op,
                "Notifying Let's Encrypt to validate challenge...",
            );
            if let Err(e) = challenge
                .set_ready()
                .await
                .context("failed to set challenge ready")
            {
                cleanup_txt_records(&self.cloudflare, &created_records).await;
                return Err(e);
            }

            info!("Challenge set ready, waiting for validation");
            emit(
                log,
                op_id,
                op,
                "Challenge ready; waiting for Let's Encrypt to verify DNS...",
            );
        }

        info!("Polling for order to become ready");
        emit(log, op_id, op, "Polling for order to become ready...");
        let mut attempts = 0;
        let poll_result = loop {
            tokio::time::sleep(tokio::time::Duration::from_secs(3)).await;
            let state = match order.refresh().await {
                Ok(state) => state,
                Err(e) => break Err(e.into()),
            };

            match state.status {
                OrderStatus::Ready => {
                    info!("Order is ready for finalization");
                    emit(log, op_id, op, "Order validated! Generating CSR...");
                    break Ok(());
                }
                OrderStatus::Invalid => {
                    emit(log, op_id, op, "Order became invalid!");
                    break Err(anyhow::anyhow!("order became invalid"));
                }
                OrderStatus::Pending | OrderStatus::Processing => {
                    attempts += 1;
                    if attempts > 30 {
                        emit(log, op_id, op, "Timeout waiting for order validation (90s)");
                        break Err(anyhow::anyhow!("timeout waiting for order to become ready"));
                    }
                }
                OrderStatus::Valid => {
                    break Err(anyhow::anyhow!("order became valid before finalization"));
                }
            }
        };
        // Clean up challenge TXT records synchronously so a restart immediately
        // after issuance never leaks stale records in Cloudflare.
        cleanup_txt_records(&self.cloudflare, &created_records).await;
        poll_result?;

        info!("Finalizing order");

        let mut params = rcgen::CertificateParams::new(vec![domain.to_string()])?;
        if wildcard {
            params.subject_alt_names.push(rcgen::SanType::DnsName(
                rcgen::string::Ia5String::try_from(format!("*.{}", domain))?,
            ));
        }

        let mut dn = rcgen::DistinguishedName::new();
        dn.push(rcgen::DnType::CommonName, domain);
        params.distinguished_name = dn;

        let key_pair = rcgen::KeyPair::generate()?;
        let csr = params.serialize_request(&key_pair)?;

        order.finalize_csr(csr.der()).await?;
        emit(log, op_id, op, "CSR submitted, waiting for certificate...");

        info!("Polling for certificate");
        let mut attempts = 0;
        let cert_chain = loop {
            tokio::time::sleep(tokio::time::Duration::from_secs(2)).await;

            match order.certificate().await? {
                Some(cert) => {
                    info!("Certificate retrieved");
                    break cert;
                }
                None => {
                    attempts += 1;
                    if attempts > 30 {
                        emit(log, op_id, op, "Timeout waiting for certificate");
                        anyhow::bail!("timeout waiting for certificate");
                    }
                }
            }
        };

        info!("Certificate issued successfully");
        emit_success(log, op_id, op, "Certificate issued successfully!");

        Ok(AcmeOrderResult {
            private_key_pem: key_pair.serialize_pem().into_bytes(),
            cert_chain_pem: cert_chain.into_bytes(),
            new_account_credentials_json,
        })
    }

    /// Renew an existing certificate (same as ordering a new one).
    pub async fn renew_certificate(
        &self,
        domain: &str,
        wildcard: bool,
        saved_credentials_json: Option<&str>,
        log: Option<&ActivityLog>,
        op_id: &str,
    ) -> Result<AcmeOrderResult> {
        info!("Renewing certificate for: {}", domain);
        emit(
            log,
            op_id,
            "Force Renewal",
            &format!("Renewing certificate for: {}", domain),
        );
        self.order_certificate(domain, wildcard, saved_credentials_json, log, op_id)
            .await
    }
}

async fn create_account(
    url: &str,
    email: &str,
    log: Option<&ActivityLog>,
    op_id: &str,
    op: &str,
) -> Result<(Account, Option<String>)> {
    emit(log, op_id, op, "Creating ACME account...");
    let (account, credentials) = Account::builder()?
        .create(
            &NewAccount {
                contact: &[&format!("mailto:{email}")],
                terms_of_service_agreed: true,
                only_return_existing: false,
            },
            url.to_owned(),
            None,
        )
        .await
        .context("failed to create ACME account")?;
    let creds_json = serde_json::to_string(&credentials)
        .map_err(|e| warn!("Failed to serialize ACME credentials: {}", e))
        .ok();
    info!("ACME account created");
    emit(log, op_id, op, "ACME account created");
    Ok((account, creds_json))
}

async fn cleanup_txt_records(
    cloudflare: &CloudflareClient,
    created_records: &[(String, String, String)],
) {
    for (zone_id, record_id, record_name) in created_records {
        if let Err(e) = cloudflare.delete_txt_record(zone_id, record_id).await {
            warn!("Failed to clean up TXT record {}: {}", record_name, e);
        } else {
            info!("Cleaned up TXT record: {}", record_name);
        }
    }
}

fn emit(log: Option<&ActivityLog>, op_id: &str, op: &str, message: &str) {
    if let Some(l) = log {
        l.info(op_id, op, message);
    }
}

fn emit_success(log: Option<&ActivityLog>, op_id: &str, op: &str, message: &str) {
    if let Some(l) = log {
        l.success(op_id, op, message);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_directory_url_preserves_custom_endpoints() {
        assert_eq!(resolve_directory_url(""), LetsEncrypt::Production.url());
        assert_eq!(resolve_directory_url("staging"), LetsEncrypt::Staging.url());
        assert_eq!(
            resolve_directory_url("https://acme.example.com/directory"),
            "https://acme.example.com/directory"
        );
    }
}
