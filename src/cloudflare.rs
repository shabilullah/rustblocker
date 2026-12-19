use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

/// Cloudflare API client for DNS record management.
pub struct CloudflareClient {
    api_token: String,
    client: reqwest::Client,
}

#[derive(Debug, Serialize, Deserialize)]
struct ZoneListResponse {
    result: Vec<Zone>,
    success: bool,
}

#[derive(Debug, Serialize, Deserialize)]
struct Zone {
    id: String,
    name: String,
}

#[derive(Debug, Serialize)]
struct CreateRecordRequest {
    r#type: String,
    name: String,
    content: String,
    ttl: u32,
}

#[derive(Debug, Serialize, Deserialize)]
struct RecordResponse {
    result: Record,
    success: bool,
}

#[derive(Debug, Serialize, Deserialize)]
struct Record {
    id: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct DeleteResponse {
    success: bool,
}

impl CloudflareClient {
    /// Create a new Cloudflare API client.
    pub fn new(api_token: String) -> Result<Self> {
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(30))
            .build()
            .context("failed to build HTTP client")?;

        Ok(Self { api_token, client })
    }

    /// Find the zone ID for a given domain by walking parent suffixes so
    /// multi-part public suffixes like `co.uk` or `com.au` resolve cleanly.
    pub async fn find_zone_id(&self, domain: &str) -> Result<String> {
        for candidate in zone_candidates(domain) {
            let url = format!(
                "https://api.cloudflare.com/client/v4/zones?name={}",
                encode_query_value(&candidate)
            );

            let response = self
                .client
                .get(&url)
                .header("Authorization", format!("Bearer {}", self.api_token))
                .send()
                .await
                .context("failed to query Cloudflare zones")?;

            let status = response.status();
            let body = response.text().await.unwrap_or_default();
            if !status.is_success() {
                anyhow::bail!("Cloudflare API error ({}): {}", status, body);
            }

            let zone_list: ZoneListResponse =
                serde_json::from_str(&body).context("failed to parse zone list response")?;

            if !zone_list.success {
                anyhow::bail!("Cloudflare zone lookup failed (success=false): {body}");
            }
            if let Some(zone) = zone_list.result.first() {
                return Ok(zone.id.clone());
            }
        }
        anyhow::bail!("zone not found for domain: {}", domain)
    }

    /// Create a TXT record for ACME DNS-01 challenge.
    /// Returns the record ID.
    pub async fn create_txt_record(
        &self,
        zone_id: &str,
        name: &str,
        value: &str,
    ) -> Result<String> {
        let url = format!(
            "https://api.cloudflare.com/client/v4/zones/{}/dns_records",
            zone_id
        );

        let request = CreateRecordRequest {
            r#type: "TXT".to_string(),
            name: name.to_string(),
            content: value.to_string(),
            ttl: 120, // 2 minutes for fast propagation
        };

        let response = self
            .client
            .post(&url)
            .header("Authorization", format!("Bearer {}", self.api_token))
            .json(&request)
            .send()
            .await
            .context("failed to create TXT record")?;

        let status = response.status();
        if !status.is_success() {
            let body = response.text().await.unwrap_or_default();
            anyhow::bail!("Cloudflare API error ({}): {}", status, body);
        }

        let record_response: RecordResponse = response
            .json()
            .await
            .context("failed to parse record creation response")?;

        if !record_response.success {
            anyhow::bail!("failed to create TXT record");
        }

        Ok(record_response.result.id)
    }

    /// Delete a DNS record by ID.
    pub async fn delete_txt_record(&self, zone_id: &str, record_id: &str) -> Result<()> {
        let url = format!(
            "https://api.cloudflare.com/client/v4/zones/{}/dns_records/{}",
            zone_id, record_id
        );

        let response = self
            .client
            .delete(&url)
            .header("Authorization", format!("Bearer {}", self.api_token))
            .send()
            .await
            .context("failed to delete TXT record")?;

        let status = response.status();
        if !status.is_success() {
            let body = response.text().await.unwrap_or_default();
            anyhow::bail!("Cloudflare API error ({}): {}", status, body);
        }

        let delete_response: DeleteResponse = response
            .json()
            .await
            .context("failed to parse delete response")?;

        if !delete_response.success {
            anyhow::bail!("failed to delete TXT record");
        }

        Ok(())
    }
}

fn zone_candidates(domain: &str) -> Vec<String> {
    let trimmed = domain.trim().trim_end_matches('.');
    let labels: Vec<&str> = trimmed.split('.').filter(|s| !s.is_empty()).collect();
    if labels.len() <= 2 {
        return if trimmed.is_empty() {
            vec![]
        } else {
            vec![trimmed.to_string()]
        };
    }
    (0..=labels.len() - 2)
        .map(|start| labels[start..].join("."))
        .collect()
}

fn encode_query_value(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push('%');
            out.push_str(&format!("{byte:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zone_candidates_walk_parent_suffixes_for_multipart_tlds() {
        assert_eq!(
            zone_candidates("dns.home.example.co.uk."),
            vec![
                "dns.home.example.co.uk",
                "home.example.co.uk",
                "example.co.uk",
                "co.uk"
            ]
        );
        assert_eq!(zone_candidates("example.com"), vec!["example.com"]);
    }

    #[test]
    fn encode_query_value_escapes_special_characters() {
        assert_eq!(encode_query_value("a.b&c=1"), "a.b%26c%3D1");
    }
}
