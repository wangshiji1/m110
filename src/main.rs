use clap::{Parser, Subcommand};
use image_security_scanner::*;
use anyhow::{Context, Result};

#[derive(Parser)]
#[command(name = "iss")]
#[command(about = "容器镜像安全扫描工具", long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Commands,

    #[arg(short, long, global = true)]
    config: Option<std::path::PathBuf>,

    #[arg(short, long, global = true, value_parser = ["json", "yaml", "table", "sarif"])]
    format: Option<String>,

    #[arg(short, long, global = true)]
    output: Option<std::path::PathBuf>,

    #[arg(long, global = true, value_parser = ["low", "medium", "high", "critical"])]
    fail_on: Option<String>,

    #[arg(long, global = true, value_parser = ["low", "medium", "high"])]
    confidence: Option<String>,
}

#[derive(Subcommand)]
enum Commands {
    Scan {
        #[arg(required = true)]
        image: String,

        #[arg(long)]
        registry_url: Option<String>,

        #[arg(long)]
        username: Option<String>,

        #[arg(long)]
        password: Option<String>,

        #[arg(long)]
        token: Option<String>,

        #[arg(long)]
        insecure: bool,

        #[arg(long)]
        whitelist: Option<std::path::PathBuf>,

        #[arg(long)]
        rules_file: Option<std::path::PathBuf>,
    },

    Batch {
        #[arg(required = true)]
        repository: String,

        #[arg(long, default_value_t = 4)]
        concurrency: usize,

        #[arg(long)]
        registry_url: Option<String>,

        #[arg(long)]
        username: Option<String>,

        #[arg(long)]
        password: Option<String>,

        #[arg(long)]
        token: Option<String>,

        #[arg(long)]
        insecure: bool,

        #[arg(long)]
        whitelist: Option<std::path::PathBuf>,

        #[arg(long)]
        rules_file: Option<std::path::PathBuf>,
    },

    Rules {
        #[command(subcommand)]
        action: RulesAction,
    },

    Config {
        #[arg(long)]
        init: bool,

        #[arg(long)]
        show: bool,
    },

    Version {},
}

#[derive(Subcommand)]
enum RulesAction {
    Export {
        #[arg(long, default_value = "iss-rules.yaml")]
        output: std::path::PathBuf,
    },
    Import {
        #[arg(required = true)]
        file: std::path::PathBuf,
    },
    Show {},
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Scan {
            image, registry_url, username, password, token, insecure, whitelist, rules_file,
        } => {
            run_scan(
                &image, registry_url, username, password, token, insecure,
                cli.format, cli.output, cli.fail_on, cli.confidence, whitelist, rules_file,
            ).await
        }
        Commands::Batch {
            repository, concurrency, registry_url, username, password, token, insecure, whitelist, rules_file,
        } => {
            run_batch_scan(
                &repository, concurrency, registry_url, username, password, token, insecure,
                cli.format, cli.output, cli.fail_on, cli.confidence, whitelist, rules_file,
            ).await
        }
        Commands::Rules { action } => {
            run_rules(action)
        }
        Commands::Config { init, show } => {
            run_config(init, show, cli.config)
        }
        Commands::Version {} => {
            println!("Image Security Scanner v0.1.0");
            Ok(())
        }
    }
}

async fn run_scan(
    image: &str,
    registry_url: Option<String>,
    username: Option<String>,
    password: Option<String>,
    token: Option<String>,
    insecure: bool,
    format: Option<String>,
    output: Option<std::path::PathBuf>,
    fail_on: Option<String>,
    confidence: Option<String>,
    whitelist_path: Option<std::path::PathBuf>,
    rules_file: Option<std::path::PathBuf>,
) -> Result<()> {
    println!("开始扫描镜像: {}", image);

    let mut config = if let Some(ref config_path) = rules_file {
        let mut cfg = config::ScannerConfig::default();
        cfg.scan_rules = config::ScanRules::load_from_file(config_path)?;
        cfg
    } else if let Some(ref _config_path) = None::<std::path::PathBuf> {
        config::ScannerConfig::default()
    } else {
        config::ScannerConfig::default()
    };

    let whitelist = whitelist_path
        .as_ref()
        .map(|p| config::WhitelistConfig::load_from_file(p))
        .transpose()?;

    let registry_config = registry_url.map(|url| config::RegistryConfig {
        url,
        username,
        password,
        token,
        insecure: Some(insecure),
    });

    let puller = image::ImagePuller::new()
        .context("Failed to create image puller")?;

    let extracted_image = puller.pull_image(image, registry_config.as_ref())
        .await
        .context("Failed to pull and extract image")?;

    println!("镜像提取完成: {}:{}", extracted_image.info.name, extracted_image.info.tag);

    let mut scanner = scanner::Scanner::new(&config.scan_rules)
        .context("Failed to create scanner")?;

    let min_confidence = match confidence.as_deref() {
        Some("high") => scanner::Confidence::High,
        Some("medium") => scanner::Confidence::Medium,
        _ => scanner::Confidence::Low,
    };
    scanner = scanner.with_min_confidence(min_confidence);

    if let Some(ref wl) = whitelist {
        scanner = scanner.with_whitelist(wl);
    }

    let scan_result = scanner.scan(&extracted_image)
        .context("Scan failed")?;

    let report = report::ScanReport::new(image.to_string(), scan_result);

    let output_format = match format.as_deref() {
        Some("json") => config::OutputFormat::Json,
        Some("yaml") => config::OutputFormat::Yaml,
        Some("sarif") => config::OutputFormat::Sarif,
        _ => config::OutputFormat::Table,
    };

    report.print(output_format);

    if let Some(output_path) = output {
        report.write_to_file(&output_path, output_format)
            .context("Failed to write report to file")?;
        println!("\n报告已保存到: {}", output_path.display());
    }

    let fail_level = match fail_on.as_deref() {
        Some("critical") => config::RiskLevel::Critical,
        Some("high") => config::RiskLevel::High,
        Some("medium") => config::RiskLevel::Medium,
        Some("low") => config::RiskLevel::Low,
        _ => config::RiskLevel::High,
    };

    let ci_config = ci::CiConfig::from_env();
    if ci_config.is_ci {
        ci_config.print_ci_summary(&report)?;
    }

    if report.should_fail(fail_level) {
        println!("\n\x1b[31m扫描失败: 发现高危问题\x1b[0m");
        std::process::exit(1);
    } else {
        println!("\n\x1b[32m扫描通过\x1b[0m");
    }

    let _ = config;
    Ok(())
}

async fn run_batch_scan(
    repository: &str,
    concurrency: usize,
    registry_url: Option<String>,
    username: Option<String>,
    password: Option<String>,
    token: Option<String>,
    insecure: bool,
    format: Option<String>,
    output: Option<std::path::PathBuf>,
    fail_on: Option<String>,
    confidence: Option<String>,
    whitelist_path: Option<std::path::PathBuf>,
    rules_file: Option<std::path::PathBuf>,
) -> Result<()> {
    println!("开始批量扫描仓库: {}", repository);

    let scan_rules = if let Some(ref path) = rules_file {
        config::ScanRules::load_from_file(path)?
    } else {
        config::ScanRules::default()
    };

    let whitelist = whitelist_path
        .as_ref()
        .map(|p| config::WhitelistConfig::load_from_file(p))
        .transpose()?;

    let registry_config = registry_url.map(|url| config::RegistryConfig {
        url,
        username,
        password,
        token,
        insecure: Some(insecure),
    });

    let puller = image::ImagePuller::new()
        .context("Failed to create image puller")?;

    let tags = puller.list_repository_tags(repository, registry_config.as_ref())
        .await
        .context("Failed to list repository tags")?;

    if tags.is_empty() {
        println!("仓库 {} 中没有找到镜像标签", repository);
        return Ok(());
    }

    println!("发现 {} 个标签，开始扫描（并发数: {}）...", tags.len(), concurrency);

    let semaphore = std::sync::Arc::new(tokio::sync::Semaphore::new(concurrency));
    let mut handles = Vec::new();

    for tag in &tags {
        let image_name = format!("{}:{}", repository, tag);
        let sem = semaphore.clone();
        let rules = scan_rules.clone();
        let wl = whitelist.clone();
        let reg_cfg = registry_config.clone();
        let conf = confidence.clone();

        let handle = tokio::spawn(async move {
            let _permit = sem.acquire().await.unwrap();
            println!("\n扫描镜像: {}", image_name);

            let result = async {
                let puller = image::ImagePuller::new()?;
                let extracted = puller.pull_image(&image_name, reg_cfg.as_ref()).await?;

                let mut scanner = scanner::Scanner::new(&rules)?;
                let min_conf = match conf.as_deref() {
                    Some("high") => scanner::Confidence::High,
                    Some("medium") => scanner::Confidence::Medium,
                    _ => scanner::Confidence::Low,
                };
                scanner = scanner.with_min_confidence(min_conf);

                if let Some(ref wl) = wl {
                    scanner = scanner.with_whitelist(wl);
                }

                let scan_result = scanner.scan(&extracted)?;
                let report = report::ScanReport::new(image_name.clone(), scan_result);

                Ok::<report::ScanReport, anyhow::Error>(report)
            }.await;

            match result {
                Ok(report) => report::ImageScanSummary {
                    image_name: repository.to_string(),
                    tag: tag.clone(),
                    overall_risk: report.overall_risk,
                    summary: report.summary.clone(),
                    error: None,
                },
                Err(e) => report::ImageScanSummary {
                    image_name: repository.to_string(),
                    tag: tag.clone(),
                    overall_risk: config::RiskLevel::Low,
                    summary: report::Summary {
                        critical_count: 0, high_count: 0, medium_count: 0, low_count: 0, total_issues: 0,
                    },
                    error: Some(e.to_string()),
                },
            }
        });
        handles.push(handle);
    }

    let mut image_reports = Vec::new();
    for handle in handles {
        match handle.await {
            Ok(summary) => image_reports.push(summary),
            Err(e) => eprintln!("Task panicked: {}", e),
        }
    }

    let batch_report = report::BatchScanReport::new(repository.to_string(), image_reports);

    let output_format = match format.as_deref() {
        Some("json") => config::OutputFormat::Json,
        Some("yaml") => config::OutputFormat::Yaml,
        _ => config::OutputFormat::Table,
    };

    batch_report.print(output_format);

    if let Some(output_path) = output {
        batch_report.write_to_file(&output_path, output_format)
            .context("Failed to write batch report")?;
        println!("\n批量扫描报告已保存到: {}", output_path.display());
    }

    let fail_level = match fail_on.as_deref() {
        Some("critical") => config::RiskLevel::Critical,
        Some("high") => config::RiskLevel::High,
        Some("medium") => config::RiskLevel::Medium,
        Some("low") => config::RiskLevel::Low,
        _ => config::RiskLevel::High,
    };

    if batch_report.overall_summary.critical_count > 0 && fail_level <= config::RiskLevel::Critical {
        println!("\n\x1b[31m批量扫描失败: 发现 Critical 级别问题\x1b[0m");
        std::process::exit(1);
    } else if batch_report.overall_summary.high_count > 0 && fail_level <= config::RiskLevel::High {
        println!("\n\x1b[31m批量扫描失败: 发现 High 级别问题\x1b[0m");
        std::process::exit(1);
    } else {
        println!("\n\x1b[32m批量扫描通过\x1b[0m");
    }

    Ok(())
}

fn run_rules(action: RulesAction) -> Result<()> {
    match action {
        RulesAction::Export { output } => {
            let rules = config::ScanRules::default();
            rules.export_to_file(&output)?;
            println!("扫描规则已导出到: {}", output.display());
            Ok(())
        }
        RulesAction::Import { file } => {
            let rules = config::ScanRules::load_from_file(&file)?;
            println!("扫描规则已从 {} 导入", file.display());
            println!("敏感文件规则: {} 条", rules.sensitive_files.len());
            println!("敏感内容模式: {} 条", rules.sensitive_patterns.len());
            println!("高危端口: {} 个", rules.high_risk_ports.len());
            println!("禁止用户: {} 个", rules.forbidden_users.len());
            println!("恶意脚本模式: {} 条", rules.malicious_patterns.len());
            Ok(())
        }
        RulesAction::Show {} => {
            let rules = config::ScanRules::default();
            let yaml = serde_yaml::to_string(&rules)?;
            println!("{}", yaml);
            Ok(())
        }
    }
}

fn run_config(init: bool, show: bool, config_path: Option<std::path::PathBuf>) -> Result<()> {
    let default_config = config::ScannerConfig::default();

    if init {
        let path = config_path.unwrap_or_else(|| std::path::PathBuf::from(".iss.yaml"));
        let yaml = serde_yaml::to_string(&default_config)?;
        std::fs::write(&path, yaml)?;
        println!("配置文件已创建: {}", path.display());
        return Ok(());
    }

    if show {
        let yaml = serde_yaml::to_string(&default_config)?;
        println!("{}", yaml);
        return Ok(());
    }

    println!("使用 'iss config --init' 生成默认配置文件");
    println!("使用 'iss config --show' 显示默认配置");
    println!("使用 'iss rules export' 导出扫描规则");
    println!("使用 'iss rules import --file <path>' 导入扫描规则");

    Ok(())
}
