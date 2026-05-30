use crate::config::RiskLevel;
use crate::report::ScanReport;
use anyhow::Result;
use std::env;

#[derive(Debug, Clone)]
pub struct CiConfig {
    pub is_ci: bool,
    pub ci_provider: Option<String>,
    pub commit_sha: Option<String>,
    pub branch: Option<String>,
    pub pull_request: Option<String>,
    pub fail_on_severity: RiskLevel,
    pub output_format: Option<String>,
}

impl CiConfig {
    pub fn from_env() -> Self {
        let is_ci = env::var("CI").is_ok()
            || env::var("GITHUB_ACTIONS").is_ok()
            || env::var("GITLAB_CI").is_ok()
            || env::var("JENKINS_URL").is_ok()
            || env::var("TRAVIS").is_ok()
            || env::var("CIRCLECI").is_ok();

        let ci_provider = if env::var("GITHUB_ACTIONS").is_ok() {
            Some("github".to_string())
        } else if env::var("GITLAB_CI").is_ok() {
            Some("gitlab".to_string())
        } else if env::var("JENKINS_URL").is_ok() {
            Some("jenkins".to_string())
        } else if env::var("TRAVIS").is_ok() {
            Some("travis".to_string())
        } else if env::var("CIRCLECI").is_ok() {
            Some("circleci".to_string())
        } else {
            None
        };

        let commit_sha = env::var("GITHUB_SHA")
            .or_else(|_| env::var("CI_COMMIT_SHA"))
            .or_else(|_| env::var("GIT_COMMIT"))
            .ok();

        let branch = env::var("GITHUB_REF_NAME")
            .or_else(|_| env::var("CI_COMMIT_BRANCH"))
            .or_else(|_| env::var("BRANCH_NAME"))
            .ok();

        let pull_request = env::var("GITHUB_PR_NUMBER")
            .or_else(|_| env::var("CI_MERGE_REQUEST_IID"))
            .or_else(|_| env::var("PULL_REQUEST_NUMBER"))
            .ok();

        let fail_on_severity = env::var("ISS_FAIL_ON")
            .ok()
            .and_then(|s| match s.to_lowercase().as_str() {
                "critical" => Some(RiskLevel::Critical),
                "high" => Some(RiskLevel::High),
                "medium" => Some(RiskLevel::Medium),
                "low" => Some(RiskLevel::Low),
                _ => None,
            })
            .unwrap_or(RiskLevel::High);

        let output_format = env::var("ISS_FORMAT").ok();

        Self {
            is_ci,
            ci_provider,
            commit_sha,
            branch,
            pull_request,
            fail_on_severity,
            output_format,
        }
    }

    pub fn should_fail_build(&self, report: &ScanReport) -> bool {
        report.should_fail(self.fail_on_severity)
    }

    pub fn print_ci_summary(&self, report: &ScanReport) -> Result<()> {
        match self.ci_provider.as_deref() {
            Some("github") => self.print_github_summary(report)?,
            Some("gitlab") => self.print_gitlab_notes(report)?,
            _ => self.print_generic_summary(report),
        }
        Ok(())
    }

    fn print_github_summary(&self, report: &ScanReport) -> Result<()> {
        let summary_path = env::var("GITHUB_STEP_SUMMARY")
            .unwrap_or_default();

        if summary_path.is_empty() {
            return Ok(());
        }

        let content = self.generate_markdown_summary(report);
        std::fs::write(summary_path, content)?;

        if report.should_fail(self.fail_on_severity) {
            println!("::error::镜像安全扫描发现 {} 个高危问题", report.summary.total_issues);
        }

        Ok(())
    }

    fn print_gitlab_notes(&self, _report: &ScanReport) -> Result<()> {
        Ok(())
    }

    fn print_generic_summary(&self, report: &ScanReport) {
        println!("CI 环境检测: {:?}", self.ci_provider);
        if let Some(sha) = &self.commit_sha {
            println!("提交 SHA: {}", sha);
        }
        if let Some(branch) = &self.branch {
            println!("分支: {}", branch);
        }

        println!("\n扫描结果:");
        println!("  整体风险等级: {}", report.overall_risk.as_str());
        println!("  问题总数: {}", report.summary.total_issues);
        println!("  Critical: {}", report.summary.critical_count);
        println!("  High: {}", report.summary.high_count);
        println!("  Medium: {}", report.summary.medium_count);
        println!("  Low: {}", report.summary.low_count);
    }

    fn generate_markdown_summary(&self, report: &ScanReport) -> String {
        let mut md = String::new();

        md.push_str("# 容器镜像安全扫描报告\n\n");
        md.push_str(&format!("## 镜像: {}\n\n", report.image_name));
        md.push_str(&format!("**扫描时间**: {}\n\n", report.scan_time));

        md.push_str("### 风险等级\n\n");
        md.push_str(&format!(
            "![Critical](https://img.shields.io/badge/Critical-{}-red?style=flat-square)\n",
            report.summary.critical_count
        ));
        md.push_str(&format!(
            "![High](https://img.shields.io/badge/High-{}-orange?style=flat-square)\n",
            report.summary.high_count
        ));
        md.push_str(&format!(
            "![Medium](https://img.shields.io/badge/Medium-{}-yellow?style=flat-square)\n",
            report.summary.medium_count
        ));
        md.push_str(&format!(
            "![Low](https://img.shields.io/badge/Low-{}-green?style=flat-square)\n\n",
            report.summary.low_count
        ));

        md.push_str(&format!("**整体风险**: {} **", report.overall_risk.as_str()));

        if !report.details.vulnerability_scan.is_empty() {
            md.push_str("\n\n### 系统漏洞\n\n");
            md.push_str("| 漏洞ID | 标题 | 严重性 | 包 | 版本 |\n");
            md.push_str("|--------|------|--------|----|------|\n");
            for vuln in &report.details.vulnerability_scan {
                md.push_str(&format!(
                    "| {} | {} | {} | {} | {} |\n",
                    vuln.id,
                    vuln.title,
                    vuln.severity.as_str(),
                    vuln.package,
                    vuln.version
                ));
            }
        }

        if !report.details.port_scan.is_empty() {
            md.push_str("\n\n### 高危端口\n\n");
            md.push_str("| 端口 | 严重性 | 描述 |\n");
            md.push_str("|------|--------|------|\n");
            for port in &report.details.port_scan {
                md.push_str(&format!(
                    "| {} | {} | {} |\n",
                    port.port,
                    port.severity.as_str(),
                    port.description
                ));
            }
        }

        if !report.details.file_scan.is_empty() {
            md.push_str("\n\n### 敏感文件\n\n");
            md.push_str("| 文件 | 严重性 | 匹配类型 |\n");
            md.push_str("|------|--------|----------|\n");
            for file in &report.details.file_scan {
                md.push_str(&format!(
                    "| {} | {} | {} |\n",
                    file.file_path,
                    file.severity.as_str(),
                    file.match_type
                ));
            }
        }

        if !report.details.account_scan.is_empty() {
            md.push_str("\n\n### 违规账号\n\n");
            md.push_str("| 账号 | 严重性 | 描述 |\n");
            md.push_str("|------|--------|------|\n");
            for account in &report.details.account_scan {
                md.push_str(&format!(
                    "| {} | {} | {} |\n",
                    account.username,
                    account.severity.as_str(),
                    account.description
                ));
            }
        }

        if !report.details.malware_scan.is_empty() {
            md.push_str("\n\n### 恶意脚本\n\n");
            md.push_str("| 文件 | 严重性 | 描述 |\n");
            md.push_str("|------|--------|------|\n");
            for malware in &report.details.malware_scan {
                md.push_str(&format!(
                    "| {} | {} | {} |\n",
                    malware.file_path,
                    malware.severity.as_str(),
                    malware.description
                ));
            }
        }

        md
    }
}

pub fn run_ci_scan(_image_name: &str, report: &ScanReport) -> Result<bool> {
    let ci_config = CiConfig::from_env();

    if ci_config.is_ci {
        println!("检测到 CI 环境: {:?}", ci_config.ci_provider);
        ci_config.print_ci_summary(report)?;
    }

    Ok(ci_config.should_fail_build(report))
}
