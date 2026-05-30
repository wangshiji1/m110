use crate::config::{RiskLevel, ScanRules, WhitelistConfig};
use crate::image::ExtractedImage;
use anyhow::Result;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;
use walkdir::WalkDir;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanResult {
    pub vulnerability_scan: Vec<Vulnerability>,
    pub port_scan: Vec<PortIssue>,
    pub file_scan: Vec<SensitiveFile>,
    pub account_scan: Vec<AccountIssue>,
    pub malware_scan: Vec<MalwareIssue>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Vulnerability {
    pub id: String,
    pub severity: RiskLevel,
    pub confidence: Confidence,
    pub title: String,
    pub description: String,
    pub package: String,
    pub version: String,
    pub fix_version: Option<String>,
    pub recommendation: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    High,
    Medium,
    Low,
}

impl Confidence {
    pub fn as_str(&self) -> &'static str {
        match self {
            Confidence::High => "High",
            Confidence::Medium => "Medium",
            Confidence::Low => "Low",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortIssue {
    pub port: u16,
    pub severity: RiskLevel,
    pub description: String,
    pub recommendation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SensitiveFile {
    pub file_path: String,
    pub severity: RiskLevel,
    pub description: String,
    pub match_type: String,
    pub recommendation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountIssue {
    pub username: String,
    pub severity: RiskLevel,
    pub description: String,
    pub recommendation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MalwareIssue {
    pub file_path: String,
    pub severity: RiskLevel,
    pub description: String,
    pub recommendation: String,
}

struct CveEntry {
    id: &'static str,
    package: &'static str,
    severity: RiskLevel,
    title: &'static str,
    description: &'static str,
    affected_min: &'static str,
    affected_max: &'static str,
    affected_max_inclusive: bool,
    fix_version: &'static str,
    recommendation: &'static str,
}

const CVE_DATABASE: &[CveEntry] = &[
    CveEntry {
        id: "CVE-2023-0286",
        package: "openssl",
        severity: RiskLevel::Critical,
        title: "OpenSSL X.509 Name Variable Type Confusion",
        description: "There is a type confusion vulnerability involving X.509 Name checks",
        affected_min: "1.0.0",
        affected_max: "1.1.1",
        affected_max_inclusive: false,
        fix_version: "1.1.1t",
        recommendation: "Upgrade OpenSSL to 1.1.1t or later, or 3.0.8+",
    },
    CveEntry {
        id: "CVE-2023-0464",
        package: "openssl",
        severity: RiskLevel::Medium,
        title: "OpenSSL X.509 Verifier Resource Exhaustion",
        description: "A malicious certificate can cause an infinite loop in the verifier",
        affected_min: "1.0.0",
        affected_max: "1.1.1",
        affected_max_inclusive: false,
        fix_version: "1.1.1u",
        recommendation: "Upgrade OpenSSL to 1.1.1u or later",
    },
    CveEntry {
        id: "CVE-2024-0727",
        package: "openssl",
        severity: RiskLevel::Medium,
        title: "OpenSSL PKCS#12 Buffer Overread",
        description: "Buffer overread in PKCS#12 handling",
        affected_min: "1.0.0",
        affected_max: "1.1.1",
        affected_max_inclusive: false,
        fix_version: "1.1.1w",
        recommendation: "Upgrade OpenSSL to 1.1.1w or later",
    },
    CveEntry {
        id: "CVE-2014-6271",
        package: "bash",
        severity: RiskLevel::Critical,
        title: "Shellshock Remote Code Execution",
        description: "Bash allows arbitrary command execution via crafted environment variables",
        affected_min: "1.0.0",
        affected_max: "4.3",
        affected_max_inclusive: true,
        fix_version: "4.3p27",
        recommendation: "Apply Shellshock patches or upgrade bash to a patched version",
    },
    CveEntry {
        id: "CVE-2019-18276",
        package: "bash",
        severity: RiskLevel::Low,
        title: "Bash Heap-based Buffer Overflow",
        description: "Heap-based buffer overflow in bash when wide characters are used",
        affected_min: "1.0.0",
        affected_max: "5.0",
        affected_max_inclusive: true,
        fix_version: "5.0 patch level 11",
        recommendation: "Upgrade bash to 5.0 patch level 11 or later",
    },
    CveEntry {
        id: "CVE-2023-38545",
        package: "curl",
        severity: RiskLevel::Critical,
        title: "curl SOCKS5 Heap Buffer Overflow",
        description: "Heap buffer overflow in curl SOCKS5 proxy handshake",
        affected_min: "7.0.0",
        affected_max: "8.3.0",
        affected_max_inclusive: true,
        fix_version: "8.4.0",
        recommendation: "Upgrade curl to 8.4.0 or later",
    },
    CveEntry {
        id: "CVE-2023-38546",
        package: "curl",
        severity: RiskLevel::Medium,
        title: "curl Cookie Injection",
        description: "Cookie injection via control characters in the target URL",
        affected_min: "7.0.0",
        affected_max: "8.3.0",
        affected_max_inclusive: true,
        fix_version: "8.4.0",
        recommendation: "Upgrade curl to 8.4.0 or later",
    },
    CveEntry {
        id: "CVE-2023-44487",
        package: "nginx",
        severity: RiskLevel::High,
        title: "nginx HTTP/2 Rapid Reset Attack",
        description: "HTTP/2 rapid reset attack causing denial of service",
        affected_min: "1.0.0",
        affected_max: "1.25.2",
        affected_max_inclusive: true,
        fix_version: "1.25.3",
        recommendation: "Upgrade nginx to 1.25.3 or later",
    },
    CveEntry {
        id: "CVE-2021-44228",
        package: "log4j",
        severity: RiskLevel::Critical,
        title: "Log4Shell Remote Code Execution",
        description: "Remote code execution via JNDI lookup in Log4j",
        affected_min: "2.0.0",
        affected_max: "2.14.1",
        affected_max_inclusive: true,
        fix_version: "2.17.0",
        recommendation: "Upgrade log4j to 2.17.0 or later immediately",
    },
];

pub struct Scanner<'a> {
    rules: &'a ScanRules,
    regex_cache: Vec<Regex>,
    malware_regex_cache: Vec<Regex>,
    min_confidence: Confidence,
    whitelist: Option<&'a WhitelistConfig>,
}

impl<'a> Scanner<'a> {
    pub fn new(rules: &'a ScanRules) -> Result<Self> {
        let regex_cache = rules
            .sensitive_patterns
            .iter()
            .map(|p| Regex::new(p))
            .collect::<Result<Vec<_>, _>>()?;

        let malware_regex_cache = rules
            .malicious_patterns
            .iter()
            .map(|p| Regex::new(p))
            .collect::<Result<Vec<_>, _>>()?;

        Ok(Self {
            rules,
            regex_cache,
            malware_regex_cache,
            min_confidence: Confidence::Low,
            whitelist: None,
        })
    }

    pub fn with_min_confidence(mut self, confidence: Confidence) -> Self {
        self.min_confidence = confidence;
        self
    }

    pub fn with_whitelist(mut self, whitelist: &'a WhitelistConfig) -> Self {
        self.whitelist = Some(whitelist);
        self
    }

    pub fn scan(&self, image: &ExtractedImage) -> Result<ScanResult> {
        println!("Scanning image...");
        
        let vulnerabilities = self.scan_vulnerabilities(image)?;
        let port_issues = self.scan_ports(image)?;
        let (sensitive_files, malware_issues) = self.scan_files_unified(image)?;
        let account_issues = self.scan_accounts(image)?;

        let vulnerabilities = self.filter_by_confidence(vulnerabilities);
        let sensitive_files = self.deduplicate_sensitive(sensitive_files);
        let malware_issues = self.deduplicate_malware(malware_issues);

        let result = ScanResult {
            vulnerability_scan: vulnerabilities,
            port_scan: port_issues,
            file_scan: sensitive_files,
            account_scan: account_issues,
            malware_scan: malware_issues,
        };
        Ok(self.apply_whitelist(result))
    }

    fn apply_whitelist(&self, result: ScanResult) -> ScanResult {
        if let Some(wl) = &self.whitelist {
            ScanResult {
                vulnerability_scan: result.vulnerability_scan.into_iter()
                    .filter(|v| !wl.is_vulnerability_whitelisted(v)).collect(),
                port_scan: result.port_scan.into_iter()
                    .filter(|p| !wl.is_port_whitelisted(p)).collect(),
                file_scan: result.file_scan.into_iter()
                    .filter(|f| !wl.is_file_whitelisted(f)).collect(),
                account_scan: result.account_scan.into_iter()
                    .filter(|a| !wl.is_account_whitelisted(a)).collect(),
                malware_scan: result.malware_scan.into_iter()
                    .filter(|m| !wl.is_malware_whitelisted(m)).collect(),
            }
        } else {
            result
        }
    }

    fn filter_by_confidence(&self, vulns: Vec<Vulnerability>) -> Vec<Vulnerability> {
        vulns.into_iter().filter(|v| {
            match self.min_confidence {
                Confidence::High => v.confidence == Confidence::High,
                Confidence::Medium => v.confidence != Confidence::Low,
                Confidence::Low => true,
            }
        }).collect()
    }

    fn deduplicate_sensitive(&self, issues: Vec<SensitiveFile>) -> Vec<SensitiveFile> {
        let mut seen: HashSet<String> = HashSet::new();
        issues.into_iter().filter(|i| seen.insert(format!("{}:{}", i.file_path, i.match_type))).collect()
    }

    fn deduplicate_malware(&self, issues: Vec<MalwareIssue>) -> Vec<MalwareIssue> {
        let mut seen: HashSet<String> = HashSet::new();
        issues.into_iter().filter(|i| seen.insert(i.file_path.clone())).collect()
    }

    fn scan_vulnerabilities(&self, image: &ExtractedImage) -> Result<Vec<Vulnerability>> {
        println!("  - Scanning for system vulnerabilities...");
        let mut vulnerabilities = Vec::new();

        vulnerabilities.extend(self.scan_os_packages(image)?);

        Ok(vulnerabilities)
    }

    fn scan_os_packages(&self, image: &ExtractedImage) -> Result<Vec<Vulnerability>> {
        let mut vulns = Vec::new();
        let rootfs = &image.rootfs;

        let os_info = self.read_os_release(rootfs)?;
        let distro = os_info.get("ID").map(|s| s.as_str()).unwrap_or("unknown");
        let distro_version = os_info.get("VERSION_ID").map(|s| s.as_str()).unwrap_or("");

        let installed_packages = match distro {
            "ubuntu" | "debian" => self.parse_debian_packages(rootfs)?,
            "centos" | "rhel" | "fedora" => self.parse_rpm_packages(rootfs)?,
            "alpine" => self.parse_apk_packages(rootfs)?,
            _ => HashMap::new(),
        };

        for cve in CVE_DATABASE {
            if let Some(installed_ver) = installed_packages.get(cve.package) {
                let upstream_ver = Self::extract_upstream_version(installed_ver);
                
                if Self::version_in_range(&upstream_ver, cve.affected_min, cve.affected_max, cve.affected_max_inclusive) {
                    let is_distro_patched = Self::check_distro_patch(installed_ver, distro, distro_version);
                    
                    let (confidence, severity) = if is_distro_patched {
                        (Confidence::Low, Self::downgrade_severity(cve.severity))
                    } else {
                        (Confidence::High, cve.severity)
                    };

                    let description = if is_distro_patched {
                        format!("{} (Distro patch may apply: {} - verify patch status)", cve.description, installed_ver)
                    } else {
                        cve.description.to_string()
                    };

                    vulns.push(Vulnerability {
                        id: cve.id.to_string(),
                        severity,
                        confidence,
                        title: cve.title.to_string(),
                        description,
                        package: cve.package.to_string(),
                        version: installed_ver.clone(),
                        fix_version: Some(cve.fix_version.to_string()),
                        recommendation: if is_distro_patched {
                            format!("{} (Installed version {} may include distro security patch)", cve.recommendation, installed_ver)
                        } else {
                            cve.recommendation.to_string()
                        },
                    });
                }
            }
        }

        vulns.extend(self.scan_openssl_binary(rootfs)?);
        vulns.extend(self.scan_ssh_server(rootfs)?);

        Ok(vulns)
    }

    fn read_os_release(&self, rootfs: &Path) -> Result<std::collections::HashMap<String, String>> {
        let mut result = std::collections::HashMap::new();
        let path = rootfs.join("etc/os-release");
        if !path.exists() {
            return Ok(result);
        }

        let content = fs::read_to_string(&path).unwrap_or_default();
        for line in content.lines() {
            if let Some((key, value)) = line.split_once('=') {
                result.insert(
                    key.trim().to_string(),
                    value.trim_matches('"').trim().to_string(),
                );
            }
        }
        Ok(result)
    }

    fn parse_debian_packages(&self, rootfs: &Path) -> Result<HashMap<String, String>> {
        let mut packages = HashMap::new();
        let dpkg_path = rootfs.join("var/lib/dpkg/status");

        if !dpkg_path.exists() {
            return Ok(packages);
        }

        let content = fs::read_to_string(&dpkg_path).unwrap_or_default();
        let mut package_name = String::new();
        let mut package_version;

        for line in content.lines() {
            if line.starts_with("Package: ") {
                package_name = line.trim_start_matches("Package: ").to_string();
            } else if line.starts_with("Version: ") {
                package_version = line.trim_start_matches("Version: ").to_string();
                if !package_name.is_empty() {
                    packages.insert(package_name.clone(), package_version);
                }
                package_name.clear();
            }
        }

        Ok(packages)
    }

    fn parse_rpm_packages(&self, rootfs: &Path) -> Result<HashMap<String, String>> {
        let mut packages = HashMap::new();
        let rpm_path = rootfs.join("var/lib/rpm/Packages");

        if rpm_path.exists() {
            if let Ok(output) = std::process::Command::new("rpm")
                .args(["--dbpath", rootfs.join("var/lib/rpm").to_str().unwrap_or(""), "-qa", "--queryformat", "%{NAME} %{VERSION}-%{RELEASE}\n"])
                .output()
            {
                for line in String::from_utf8_lossy(&output.stdout).lines() {
                    if let Some((name, ver)) = line.split_once(' ') {
                        packages.insert(name.to_string(), ver.to_string());
                    }
                }
            }
        }

        Ok(packages)
    }

    fn parse_apk_packages(&self, rootfs: &Path) -> Result<HashMap<String, String>> {
        let mut packages = HashMap::new();
        let apk_path = rootfs.join("lib/apk/db/installed");

        if !apk_path.exists() {
            return Ok(packages);
        }

        let content = fs::read_to_string(&apk_path).unwrap_or_default();
        let mut current_name = String::new();
        let mut current_ver;

        for line in content.lines() {
            if let Some(name) = line.strip_prefix('P') {
                current_name = name.trim().to_string();
            } else if let Some(ver) = line.strip_prefix('V') {
                current_ver = ver.trim().to_string();
                if !current_name.is_empty() {
                    packages.insert(current_name.clone(), current_ver);
                }
                current_name.clear();
            }
        }

        Ok(packages)
    }

    fn extract_upstream_version(version: &str) -> String {
        let version = version.trim_start_matches(|c: char| c.is_ascii_digit());
        
        if let Some(idx) = version.find("-") {
            let upstream = &version[..idx];
            if let Some(plus_idx) = upstream.rfind("+") {
                return upstream[..plus_idx].to_string();
            }
            return upstream.to_string();
        }
        
        if let Some(idx) = version.find("+") {
            return version[..idx].to_string();
        }
        
        version.to_string()
    }

    fn check_distro_patch(version: &str, distro: &str, _distro_version: &str) -> bool {
        match distro {
            "ubuntu" | "debian" => {
                if version.contains("ubuntu") || version.contains("deb") {
                    let parts: Vec<&str> = version.split('-').collect();
                    if parts.len() > 1 {
                        let debian_revision = parts.last().unwrap();
                        let rev_parts: Vec<&str> = debian_revision.split('.').collect();
                        if let Some(patch_num) = rev_parts.last() {
                            if let Ok(num) = patch_num.parse::<u32>() {
                                return num > 1;
                            }
                        }
                    }
                }
                version.contains("ubuntu") && version.contains("+")
            }
            "alpine" => {
                version.contains('r') && {
                    if let Some(idx) = version.rfind('r') {
                        version[idx+1..].parse::<u32>().unwrap_or(0) > 1
                    } else {
                        false
                    }
                }
            }
            _ => false,
        }
    }

    fn downgrade_severity(severity: RiskLevel) -> RiskLevel {
        match severity {
            RiskLevel::Critical => RiskLevel::High,
            RiskLevel::High => RiskLevel::Medium,
            RiskLevel::Medium => RiskLevel::Low,
            RiskLevel::Low => RiskLevel::Low,
        }
    }

    fn version_in_range(version: &str, min: &str, max: &str, max_inclusive: bool) -> bool {
        let ver = Self::parse_version_parts(version);
        let min_parts = Self::parse_version_parts(min);
        let max_parts = Self::parse_version_parts(max);

        let above_min = Self::compare_version_parts(&ver, &min_parts) >= 0;
        let cmp_max = Self::compare_version_parts(&ver, &max_parts);
        let below_max = if max_inclusive { cmp_max <= 0 } else { cmp_max < 0 };

        above_min && below_max
    }

    fn parse_version_parts(v: &str) -> Vec<u64> {
        v.split(|c: char| !c.is_ascii_digit())
            .filter(|s| !s.is_empty())
            .filter_map(|s| s.parse::<u64>().ok())
            .collect()
    }

    fn compare_version_parts(a: &[u64], b: &[u64]) -> i32 {
        let max_len = a.len().max(b.len());
        for i in 0..max_len {
            let va = a.get(i).unwrap_or(&0);
            let vb = b.get(i).unwrap_or(&0);
            if va != vb {
                return if va > vb { 1 } else { -1 };
            }
        }
        0
    }

    fn scan_openssl_binary(&self, rootfs: &Path) -> Result<Vec<Vulnerability>> {
        let mut vulns = Vec::new();
        let lib_paths = [
            "usr/bin/openssl",
            "usr/lib/x86_64-linux-gnu/libssl.so.1.0.0",
            "usr/lib64/libssl.so.1.0.0",
        ];

        for lib_path in &lib_paths {
            if rootfs.join(lib_path).exists() {
                if let Some(version) = Self::detect_openssl_version(&rootfs.join(lib_path)) {
                    if Self::version_in_range(&version, "1.0.0", "1.1.0", false) {
                        vulns.push(Vulnerability {
                            id: "EOL-OPENSSL-1.0".to_string(),
                            severity: RiskLevel::Critical,
                            confidence: Confidence::High,
                            title: "End-of-Life OpenSSL 1.0.x Detected".to_string(),
                            description: format!("OpenSSL {} is end-of-life and no longer receives security updates", version),
                            package: "openssl".to_string(),
                            version: version.clone(),
                            fix_version: Some("1.1.1 or 3.x".to_string()),
                            recommendation: "Upgrade to a supported OpenSSL version immediately".to_string(),
                        });
                    }
                }
                break;
            }
        }

        Ok(vulns)
    }

    fn detect_openssl_version(path: &Path) -> Option<String> {
        let content = fs::read(path).ok()?;
        let content_str = String::from_utf8_lossy(&content);
        
        for line in content_str.split('\0') {
            if line.starts_with("OpenSSL ") {
                let version: String = line.trim_start_matches("OpenSSL ")
                    .split_whitespace()
                    .next()
                    .unwrap_or("")
                    .to_string();
                if !version.is_empty() {
                    return Some(version);
                }
            }
        }
        None
    }

    fn scan_ssh_server(&self, rootfs: &Path) -> Result<Vec<Vulnerability>> {
        let mut vulns = Vec::new();
        let sshd_path = rootfs.join("usr/sbin/sshd");

        if sshd_path.exists() {
            vulns.push(Vulnerability {
                id: "SSH-SRV-001".to_string(),
                severity: RiskLevel::Medium,
                confidence: Confidence::High,
                title: "SSH Server Detected".to_string(),
                description: "SSH server is installed in container image. This violates the single-process container principle.".to_string(),
                package: "openssh-server".to_string(),
                version: "unknown".to_string(),
                fix_version: None,
                recommendation: "Remove SSH server from container images; use docker exec or kubectl exec instead".to_string(),
            });
        }

        Ok(vulns)
    }

    fn scan_ports(&self, image: &ExtractedImage) -> Result<Vec<PortIssue>> {
        println!("  - Scanning for high-risk ports...");
        let mut issues = Vec::new();
        let exposed_ports = image.get_exposed_ports();

        for port in exposed_ports {
            if self.rules.high_risk_ports.contains(&port) {
                let (severity, description, recommendation) = match port {
                    22 => (
                        RiskLevel::High,
                        "SSH port exposed",
                        "Do not expose SSH in containers"),
                    23 => (
                        RiskLevel::Critical,
                        "Telnet port exposed - unencrypted communication",
                        "Telnet is insecure, use SSH instead"),
                    6379 => (
                        RiskLevel::High,
                        "Redis port exposed without authentication",
                        "Configure Redis authentication or do not expose externally"),
                    9200 | 9300 => (
                        RiskLevel::High,
                        "Elasticsearch port exposed",
                        "Secure Elasticsearch with authentication and TLS"),
                    27017 | 27018 => (
                        RiskLevel::High,
                        "MongoDB port exposed without authentication",
                        "Configure MongoDB authentication"),
                    2375 | 2376 => (
                        RiskLevel::Critical,
                        "Docker API port exposed",
                        "Never expose Docker API publicly"),
                    _ => (
                        RiskLevel::Medium,
                        "Sensitive port exposed",
                        "Review if this port needs to be exposed"),
                };

                issues.push(PortIssue {
                    port,
                    severity,
                    description: format!("Port {}: {}", port, description),
                    recommendation: recommendation.to_string(),
                });
            }
        }

        Ok(issues)
    }

    fn scan_files_unified(&self, image: &ExtractedImage) -> Result<(Vec<SensitiveFile>, Vec<MalwareIssue>)> {
        println!("  - Scanning files (unified pass)...");
        let mut sensitive_issues = Vec::new();
        let mut malware_issues = Vec::new();
        let rootfs = &image.rootfs;

        let script_extensions = [".sh", ".bash", ".py", ".pl", ".php", ".rb"];

        for entry in WalkDir::new(rootfs)
            .follow_links(false)
            .into_iter()
            .filter_map(|e| e.ok())
        {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }

            let rel_path = path.strip_prefix(rootfs).unwrap_or(path);
            let rel_path_str = rel_path.to_string_lossy();

            for sensitive in &self.rules.sensitive_files {
                if rel_path_str.ends_with(sensitive) {
                    sensitive_issues.push(SensitiveFile {
                        file_path: rel_path_str.to_string(),
                        severity: RiskLevel::Critical,
                        description: format!("Sensitive file found: {}", sensitive),
                        match_type: "file_name".to_string(),
                        recommendation: "Remove the sensitive file from the image".to_string(),
                    });
                }
            }

            let should_read_content = match entry.metadata() {
                Ok(metadata) if metadata.len() < self.rules.max_file_size => true,
                _ => false,
            };

            if !should_read_content {
                continue;
            }

            let content = match fs::read_to_string(path) {
                Ok(c) => c,
                Err(_) => continue,
            };

            for regex in &self.regex_cache {
                if regex.is_match(&content) {
                    sensitive_issues.push(SensitiveFile {
                        file_path: rel_path_str.to_string(),
                        severity: RiskLevel::High,
                        description: "Sensitive content pattern matched in file".to_string(),
                        match_type: "content_pattern".to_string(),
                        recommendation: "Remove sensitive data from image".to_string(),
                    });
                    break;
                }
            }

            let is_script = script_extensions.iter().any(|ext| rel_path_str.ends_with(ext));
            if is_script || rel_path_str.contains("bin/") {
                for regex in &self.malware_regex_cache {
                    if regex.is_match(&content) {
                        malware_issues.push(MalwareIssue {
                            file_path: rel_path_str.to_string(),
                            severity: RiskLevel::Critical,
                            description: "Potentially malicious pattern detected".to_string(),
                            recommendation: "Review and remove suspicious scripts".to_string(),
                        });
                        break;
                    }
                }
            }
        }

        Ok((sensitive_issues, malware_issues))
    }

    fn scan_accounts(&self, image: &ExtractedImage) -> Result<Vec<AccountIssue>> {
        println!("  - Scanning for account issues...");
        let mut issues = Vec::new();
        let rootfs = &image.rootfs;

        if let Some(user) = image.get_user() {
            if user.is_empty() || user == "root" || self.rules.forbidden_users.contains(&user) {
                issues.push(AccountIssue {
                    username: user.clone(),
                    severity: RiskLevel::High,
                    description: format!("Container runs as user: {}", if user.is_empty() { "root (default)" } else { &user }),
                    recommendation: "Create and use a non-root user for the container".to_string(),
                });
            }
        } else {
            issues.push(AccountIssue {
                username: "root".to_string(),
                severity: RiskLevel::High,
                description: "Container runs as root user (default)".to_string(),
                recommendation: "Create and use a non-root user for the container".to_string(),
            });
        }

        let passwd_path = rootfs.join("etc/passwd");
        if passwd_path.exists() {
            let content = fs::read_to_string(&passwd_path).unwrap_or_default();
            let mut uid0_count = 0;

            for line in content.lines() {
                let parts: Vec<&str> = line.split(':').collect();
                if parts.len() >= 3 {
                    if parts[2] == "0" {
                        uid0_count += 1;
                    }

                    if uid0_count > 1 {
                        issues.push(AccountIssue {
                            username: parts[0].to_string(),
                            severity: RiskLevel::High,
                            description: format!("Multiple UID 0 accounts found: {}", parts[0]),
                            recommendation: "Remove unnecessary root-equivalent accounts".to_string(),
                        });
                    }
                }
            }
        }

        let shadow_path = rootfs.join("etc/shadow");
        if shadow_path.exists() {
            let content = fs::read_to_string(&shadow_path).unwrap_or_default();
            for line in content.lines() {
                let parts: Vec<&str> = line.split(':').collect();
                if parts.len() >= 2 {
                    let hash = parts[1];
                    if !hash.starts_with('!') && !hash.starts_with('*') && hash.len() > 1 {
                        issues.push(AccountIssue {
                            username: parts[0].to_string(),
                            severity: RiskLevel::High,
                            description: format!("User account with password hash found: {}", parts[0]),
                            recommendation: "Remove password hashes from container image".to_string(),
                        });
                    }
                }
            }
        }

        Ok(issues)
    }
}
