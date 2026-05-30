use crate::config::{OutputFormat, RiskLevel};
use crate::scanner::ScanResult;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::Write;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub image_name: String,
    pub scan_time: String,
    pub overall_risk: RiskLevel,
    pub summary: Summary,
    pub details: ScanResult,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Summary {
    pub critical_count: usize,
    pub high_count: usize,
    pub medium_count: usize,
    pub low_count: usize,
    pub total_issues: usize,
}

impl ScanReport {
    pub fn new(image_name: String, result: ScanResult) -> Self {
        let summary = Self::calculate_summary(&result);
        let overall_risk = Self::determine_overall_risk(&summary);
        let scan_time = chrono::Utc::now().to_rfc3339();

        Self {
            image_name,
            scan_time,
            overall_risk,
            summary,
            details: result,
        }
    }

    fn calculate_summary(result: &ScanResult) -> Summary {
        let mut critical = 0;
        let mut high = 0;
        let mut medium = 0;
        let mut low = 0;

        for vuln in &result.vulnerability_scan {
            match vuln.severity {
                RiskLevel::Critical => critical += 1,
                RiskLevel::High => high += 1,
                RiskLevel::Medium => medium += 1,
                RiskLevel::Low => low += 1,
            }
        }

        for port in &result.port_scan {
            match port.severity {
                RiskLevel::Critical => critical += 1,
                RiskLevel::High => high += 1,
                RiskLevel::Medium => medium += 1,
                RiskLevel::Low => low += 1,
            }
        }

        for file in &result.file_scan {
            match file.severity {
                RiskLevel::Critical => critical += 1,
                RiskLevel::High => high += 1,
                RiskLevel::Medium => medium += 1,
                RiskLevel::Low => low += 1,
            }
        }

        for account in &result.account_scan {
            match account.severity {
                RiskLevel::Critical => critical += 1,
                RiskLevel::High => high += 1,
                RiskLevel::Medium => medium += 1,
                RiskLevel::Low => low += 1,
            }
        }

        for malware in &result.malware_scan {
            match malware.severity {
                RiskLevel::Critical => critical += 1,
                RiskLevel::High => high += 1,
                RiskLevel::Medium => medium += 1,
                RiskLevel::Low => low += 1,
            }
        }

        Summary {
            critical_count: critical,
            high_count: high,
            medium_count: medium,
            low_count: low,
            total_issues: critical + high + medium + low,
        }
    }

    fn determine_overall_risk(summary: &Summary) -> RiskLevel {
        if summary.critical_count > 0 {
            RiskLevel::Critical
        } else if summary.high_count > 0 {
            RiskLevel::High
        } else if summary.medium_count > 0 {
            RiskLevel::Medium
        } else {
            RiskLevel::Low
        }
    }

    pub fn should_fail(&self, fail_on: RiskLevel) -> bool {
        self.overall_risk >= fail_on
    }

    pub fn write_to_file(&self, path: &Path, format: OutputFormat) -> Result<()> {
        let content = match format {
            OutputFormat::Json => serde_json::to_string_pretty(self)?,
            OutputFormat::Yaml => serde_yaml::to_string(self)?,
            OutputFormat::Table | OutputFormat::Sarif => {
                return Err(anyhow::anyhow!("Table and SARIF format not supported for file output"))
            }
        };

        let mut file = File::create(path).context("Failed to create report file")?;
        file.write_all(content.as_bytes())?;
        Ok(())
    }

    pub fn print(&self, format: OutputFormat) {
        match format {
            OutputFormat::Table => self.print_table(),
            OutputFormat::Json => println!("{}", serde_json::to_string_pretty(self).unwrap_or_default()),
            OutputFormat::Yaml => println!("{}", serde_yaml::to_string(self).unwrap_or_default()),
            OutputFormat::Sarif => self.print_sarif(),
        }
    }

    fn print_table(&self) {
        println!("\n{}", "=".repeat(80));
        println!("  容器镜像安全扫描报告");
        println!("{}", "=".repeat(80));
        println!("镜像名称: {}", self.image_name);
        println!("扫描时间: {}", self.scan_time);
        println!("整体风险等级: \x1b[{}m{}\x1b[0m", self.overall_risk.color(), self.overall_risk.as_str());
        println!();
        println!("问题汇总:");
        println!("  Critical: \x1b[35m{}\x1b[0m", self.summary.critical_count);
        println!("  High:     \x1b[31m{}\x1b[0m", self.summary.high_count);
        println!("  Medium:   \x1b[33m{}\x1b[0m", self.summary.medium_count);
        println!("  Low:      \x1b[32m{}\x1b[0m", self.summary.low_count);
        println!("  总计:     {}", self.summary.total_issues);
        println!();

        if !self.details.vulnerability_scan.is_empty() {
            println!("{}", "-".repeat(80));
            println!("系统漏洞检测");
            println!("{}", "-".repeat(80));
            for vuln in &self.details.vulnerability_scan {
                println!("\n  [{}] {} - {} ({})", vuln.id, vuln.title, vuln.package, vuln.version);
                println!("  风险等级: \x1b[{}m{}\x1b[0m  置信度: {}", vuln.severity.color(), vuln.severity.as_str(), vuln.confidence.as_str());
                println!("  描述: {}", vuln.description);
                println!("  修复建议: {}", vuln.recommendation);
            }
        }

        if !self.details.port_scan.is_empty() {
            println!("\n{}", "-".repeat(80));
            println!("高危端口检测");
            println!("{}", "-".repeat(80));
            for port in &self.details.port_scan {
                println!("\n  端口: {}", port.port);
                println!("  风险等级: \x1b[{}m{}\x1b[0m", port.severity.color(), port.severity.as_str());
                println!("  描述: {}", port.description);
                println!("  修复建议: {}", port.recommendation);
            }
        }

        if !self.details.file_scan.is_empty() {
            println!("\n{}", "-".repeat(80));
            println!("敏感文件检测");
            println!("{}", "-".repeat(80));
            for file in &self.details.file_scan {
                println!("\n  文件: {}", file.file_path);
                println!("  风险等级: \x1b[{}m{}\x1b[0m", file.severity.color(), file.severity.as_str());
                println!("  匹配类型: {}", file.match_type);
                println!("  描述: {}", file.description);
                println!("  修复建议: {}", file.recommendation);
            }
        }

        if !self.details.account_scan.is_empty() {
            println!("\n{}", "-".repeat(80));
            println!("违规账号检测");
            println!("{}", "-".repeat(80));
            for account in &self.details.account_scan {
                println!("\n  账号: {}", account.username);
                println!("  风险等级: \x1b[{}m{}\x1b[0m", account.severity.color(), account.severity.as_str());
                println!("  描述: {}", account.description);
                println!("  修复建议: {}", account.recommendation);
            }
        }

        if !self.details.malware_scan.is_empty() {
            println!("\n{}", "-".repeat(80));
            println!("恶意脚本检测");
            println!("{}", "-".repeat(80));
            for malware in &self.details.malware_scan {
                println!("\n  文件: {}", malware.file_path);
                println!("  风险等级: \x1b[{}m{}\x1b[0m", malware.severity.color(), malware.severity.as_str());
                println!("  描述: {}", malware.description);
                println!("  修复建议: {}", malware.recommendation);
            }
        }

        println!("\n{}", "=".repeat(80));
    }

    fn print_sarif(&self) {
        let sarif = self.to_sarif();
        println!("{}", serde_json::to_string_pretty(&sarif).unwrap_or_default());
    }

    fn to_sarif(&self) -> serde_json::Value {
        let mut results: Vec<serde_json::Value> = Vec::new();
        serde_json::json!({
            "version": "2.1.0",
            "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Documents/schema/schema.json",
            "runs": [{
                "tool": {
                    "driver": {
                        "name": "Image Security Scanner",
                        "version": "0.1.0",
                        "informationUri": "https://github.com/example/iss",
                    }
                },
                "results": results,
                "invocations": [{
                    "executionSuccessful": true,
                    "endTimeUtc": self.scan_time,
                }]
            }]
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchScanReport {
    pub repository: String,
    pub scan_time: String,
    pub total_images: usize,
    pub scanned_images: usize,
    pub failed_images: usize,
    pub overall_summary: Summary,
    pub image_reports: Vec<ImageScanSummary>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImageScanSummary {
    pub image_name: String,
    pub tag: String,
    pub overall_risk: RiskLevel,
    pub summary: Summary,
    pub error: Option<String>,
}

impl BatchScanReport {
    pub fn new(repository: String, image_reports: Vec<ImageScanSummary>) -> Self {
        let total_images = image_reports.len();
        let scanned_images = image_reports.iter().filter(|r| r.error.is_none()).count();
        let failed_images = image_reports.iter().filter(|r| r.error.is_some()).count();

        let mut critical = 0;
        let mut high = 0;
        let mut medium = 0;
        let mut low = 0;

        for report in &image_reports {
            if report.error.is_none() {
                critical += report.summary.critical_count;
                high += report.summary.high_count;
                medium += report.summary.medium_count;
                low += report.summary.low_count;
            }
        }

        let overall_summary = Summary {
            critical_count: critical,
            high_count: high,
            medium_count: medium,
            low_count: low,
            total_issues: critical + high + medium + low,
        };

        Self {
            repository,
            scan_time: chrono::Utc::now().to_rfc3339(),
            total_images,
            scanned_images,
            failed_images,
            overall_summary,
            image_reports,
        }
    }

    pub fn print(&self, format: OutputFormat) {
        match format {
            OutputFormat::Json => println!("{}", serde_json::to_string_pretty(self).unwrap_or_default()),
            OutputFormat::Yaml => println!("{}", serde_yaml::to_string(self).unwrap_or_default()),
            _ => self.print_table(),
        }
    }

    fn print_table(&self) {
        println!("\n{}", "=".repeat(80));
        println!("  批量镜像安全扫描报告");
        println!("{}", "=".repeat(80));
        println!("仓库: {}", self.repository);
        println!("扫描时间: {}", self.scan_time);
        println!("镜像总数: {}  扫描成功: {}  扫描失败: {}", self.total_images, self.scanned_images, self.failed_images);
        println!();
        println!("风险汇总:");
        println!("  Critical: \x1b[35m{}\x1b[0m", self.overall_summary.critical_count);
        println!("  High:     \x1b[31m{}\x1b[0m", self.overall_summary.high_count);
        println!("  Medium:   \x1b[33m{}\x1b[0m", self.overall_summary.medium_count);
        println!("  Low:      \x1b[32m{}\x1b[0m", self.overall_summary.low_count);
        println!("  总计:     {}", self.overall_summary.total_issues);
        println!();
        println!("{}", "-".repeat(80));
        println!("各镜像扫描结果:");
        println!("{}", "-".repeat(80));
        for report in &self.image_reports {
            if let Some(err) = &report.error {
                println!("\n  \x1b[31m✗ {}:{}\x1b[0m - 扫描失败: {}", report.image_name, report.tag, err);
            } else {
                let risk_color = report.overall_risk.color();
                println!("\n  \x1b[32m✓\x1b[0m {}:{}  风险: \x1b[{}m{}\x1b[0m  问题: C:{} H:{} M:{} L:{}",
                    report.image_name, report.tag, risk_color, report.overall_risk.as_str(),
                    report.summary.critical_count, report.summary.high_count,
                    report.summary.medium_count, report.summary.low_count);
            }
        }
        println!("\n{}", "=".repeat(80));
    }

    pub fn write_to_file(&self, path: &Path, format: OutputFormat) -> Result<()> {
        let content = match format {
            OutputFormat::Json => serde_json::to_string_pretty(self)?,
            OutputFormat::Yaml => serde_yaml::to_string(self)?,
            _ => return Err(anyhow::anyhow!("Table format not supported for file output")),
        };
        let mut file = File::create(path).context("Failed to create batch report file")?;
        file.write_all(content.as_bytes())?;
        Ok(())
    }
}
