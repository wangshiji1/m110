use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScannerConfig {
    pub registry: Option<RegistryConfig>,
    pub scan_rules: ScanRules,
    pub output: OutputConfig,
    pub whitelist: Option<WhitelistConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegistryConfig {
    pub url: String,
    pub username: Option<String>,
    pub password: Option<String>,
    pub token: Option<String>,
    pub insecure: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanRules {
    pub sensitive_files: Vec<String>,
    pub sensitive_patterns: Vec<String>,
    pub high_risk_ports: Vec<u16>,
    pub forbidden_users: Vec<String>,
    pub malicious_patterns: Vec<String>,
    pub max_file_size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct WhitelistConfig {
    #[serde(default)]
    pub ignored_cve_ids: Vec<String>,
    #[serde(default)]
    pub ignored_packages: Vec<String>,
    #[serde(default)]
    pub ignored_files: Vec<String>,
    #[serde(default)]
    pub ignored_ports: Vec<u16>,
    #[serde(default)]
    pub ignored_severities: Vec<RiskLevel>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutputConfig {
    pub format: OutputFormat,
    pub file: Option<PathBuf>,
    pub fail_on_severity: Option<RiskLevel>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OutputFormat {
    Json,
    Yaml,
    Table,
    Sarif,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RiskLevel {
    Low,
    Medium,
    High,
    Critical,
}

impl Default for ScannerConfig {
    fn default() -> Self {
        Self {
            registry: None,
            scan_rules: ScanRules::default(),
            output: OutputConfig::default(),
            whitelist: None,
        }
    }
}

impl Default for ScanRules {
    fn default() -> Self {
        Self {
            sensitive_files: vec![
                ".ssh/id_rsa".to_string(),
                ".ssh/id_dsa".to_string(),
                ".aws/credentials".to_string(),
                ".kube/config".to_string(),
                "id_rsa".to_string(),
                "id_dsa".to_string(),
                ".env".to_string(),
                ".git-credentials".to_string(),
                "secret.key".to_string(),
                "private.key".to_string(),
                "config.json".to_string(),
                "token".to_string(),
            ],
            sensitive_patterns: vec![
                r"AWS_SECRET_ACCESS_KEY\s*=\s*\S+".to_string(),
                r"AWS_ACCESS_KEY_ID\s*=\s*\S+".to_string(),
                r"password\s*=\s*\S+".to_string(),
                r"api_key\s*=\s*\S+".to_string(),
                r"token\s*=\s*\S+".to_string(),
                r"secret\s*=\s*\S+".to_string(),
                r"-----BEGIN PRIVATE KEY-----".to_string(),
                r"-----BEGIN RSA PRIVATE KEY-----".to_string(),
            ],
            high_risk_ports: vec![21, 22, 23, 111, 6379, 9200, 9300, 27017, 27018, 2375, 2376],
            forbidden_users: vec!["root".to_string(), "admin".to_string()],
            malicious_patterns: vec![
                r"curl.*\|.*bash".to_string(),
                r"wget.*\|.*sh".to_string(),
                r"rm\s+-rf\s+/".to_string(),
                r":\(\)\s*{\s*:\|:\s*&\s*};:".to_string(),
                r"base64.*-d.*\|".to_string(),
                r"nc\s+.*-e".to_string(),
                r"mkfifo".to_string(),
            ],
            max_file_size: 10 * 1024 * 1024,
        }
    }
}

impl Default for OutputConfig {
    fn default() -> Self {
        Self {
            format: OutputFormat::Table,
            file: None,
            fail_on_severity: Some(RiskLevel::High),
        }
    }
}

impl RiskLevel {
    pub fn as_str(&self) -> &'static str {
        match self {
            RiskLevel::Low => "Low",
            RiskLevel::Medium => "Medium",
            RiskLevel::High => "High",
            RiskLevel::Critical => "Critical",
        }
    }

    pub fn color(&self) -> &'static str {
        match self {
            RiskLevel::Low => "32",
            RiskLevel::Medium => "33",
            RiskLevel::High => "31",
            RiskLevel::Critical => "35",
        }
    }
}

impl WhitelistConfig {
    pub fn load_from_file(path: &std::path::Path) -> anyhow::Result<Self> {
        let content = std::fs::read_to_string(path)?;
        let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
        match ext {
            "json" => Ok(serde_json::from_str(&content)?),
            _ => Ok(serde_yaml::from_str(&content)?),
        }
    }

    pub fn is_vulnerability_whitelisted(&self, vuln: &crate::scanner::Vulnerability) -> bool {
        if self.ignored_cve_ids.iter().any(|id| id == &vuln.id) {
            return true;
        }
        if self.ignored_packages.iter().any(|pkg| pkg == &vuln.package) {
            return true;
        }
        if self.ignored_severities.iter().any(|sev| *sev == vuln.severity) {
            return true;
        }
        false
    }

    pub fn is_port_whitelisted(&self, port: &crate::scanner::PortIssue) -> bool {
        self.ignored_ports.contains(&port.port)
            || self.ignored_severities.iter().any(|sev| *sev == port.severity)
    }

    pub fn is_file_whitelisted(&self, file: &crate::scanner::SensitiveFile) -> bool {
        self.ignored_files.iter().any(|f| file.file_path.contains(f))
            || self.ignored_severities.iter().any(|sev| *sev == file.severity)
    }

    pub fn is_account_whitelisted(&self, account: &crate::scanner::AccountIssue) -> bool {
        self.ignored_severities.iter().any(|sev| *sev == account.severity)
    }

    pub fn is_malware_whitelisted(&self, malware: &crate::scanner::MalwareIssue) -> bool {
        self.ignored_files.iter().any(|f| malware.file_path.contains(f))
            || self.ignored_severities.iter().any(|sev| *sev == malware.severity)
    }
}

impl ScanRules {
    pub fn load_from_file(path: &std::path::Path) -> anyhow::Result<Self> {
        let content = std::fs::read_to_string(path)?;
        let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
        match ext {
            "json" => Ok(serde_json::from_str(&content)?),
            _ => Ok(serde_yaml::from_str(&content)?),
        }
    }

    pub fn export_to_file(&self, path: &std::path::Path) -> anyhow::Result<()> {
        let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
        let content = match ext {
            "json" => serde_json::to_string_pretty(self)?,
            _ => serde_yaml::to_string(self)?,
        };
        std::fs::write(path, content)?;
        Ok(())
    }
}

impl ScannerConfig {
    pub fn load_from_file(path: &std::path::Path) -> anyhow::Result<Self> {
        let content = std::fs::read_to_string(path)?;
        let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
        match ext {
            "json" => Ok(serde_json::from_str(&content)?),
            _ => Ok(serde_yaml::from_str(&content)?),
        }
    }
}
