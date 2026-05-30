# 容器镜像安全扫描工具 (Image Security Scanner)

一个基于Rust开发的容器镜像安全扫描工具，支持本地镜像和私有镜像仓库的安全检测。

## 功能特性

- 🔍 **系统漏洞检测**: 检测操作系统包（Debian/RPM/APK）的已知漏洞
- 🚪 **高危端口检测**: 检测暴露的高危端口（SSH、Redis、MongoDB等）
- 🔑 **敏感文件检测**: 检测私钥、凭证、配置文件等敏感信息
- 👤 **违规账号检测**: 检测root用户运行、多UID 0账号、密码哈希泄露
- 🦠 **恶意脚本检测**: 检测反向Shell、挖矿脚本、恶意命令等
- 📊 **风险等级评估**: Critical/High/Medium/Low 四级风险评估
- 📋 **多格式输出**: 支持Table、JSON、YAML、SARIF格式
- 🔄 **CI/CD集成**: 支持GitHub Actions、GitLab CI、Jenkins等流水线

## 安装

### 前置要求

- Rust 1.70+
- Docker (可选，用于本地镜像拉取)

### 编译安装

```bash
# 克隆项目
git clone <repository-url>
cd image-security-scanner

# 编译
cargo build --release

# 安装到系统
cargo install --path .
```

## 使用方法

### 基本命令

```bash
# 扫描本地镜像
iss scan ubuntu:latest

# 扫描私有仓库镜像
iss scan registry.example.com/my-app:v1.0 \
  --registry-url https://registry.example.com \
  --username admin \
  --password secret

# 输出JSON格式报告
iss scan nginx:alpine --format json

# 保存报告到文件
iss scan mysql:8.0 --output report.json

# 设置失败阈值
iss scan my-app:latest --fail-on critical
```

### 命令选项

```bash
USAGE:
    iss [OPTIONS] <SUBCOMMAND>

OPTIONS:
    -c, --config <FILE>    配置文件路径
    -f, --format <FORMAT>  输出格式: json, yaml, table, sarif
    -o, --output <FILE>    输出文件路径
        --fail-on <LEVEL>  失败阈值: low, medium, high, critical
    -h, --help            显示帮助信息

SUBCOMMANDS:
    scan       扫描容器镜像
    config     配置管理
    version    显示版本信息
```

### 配置文件

生成默认配置文件：

```bash
iss config --init
```

配置文件示例 (`.iss.yaml`)：

```yaml
registry:
  url: "https://registry.example.com"
  username: "admin"
  password: "secret"
  insecure: false

scan_rules:
  sensitive_files:
    - ".ssh/id_rsa"
    - ".aws/credentials"
    - ".env"
  sensitive_patterns:
    - "AWS_SECRET_ACCESS_KEY\\s*=\\s*\\S+"
    - "password\\s*=\\s*\\S+"
  high_risk_ports:
    - 22
    - 23
    - 6379
  forbidden_users:
    - "root"
    - "admin"
  malicious_patterns:
    - "curl.*\\|.*bash"
    - "nc\\s+.*-e"
  max_file_size: 10485760

output:
  format: table
  file: null
  fail_on_severity: high
```

## CI/CD 集成

### GitHub Actions

在 `.github/workflows/security-scan.yml` 中添加：

```yaml
name: Security Scan
on: [push, pull_request]

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions-rs/toolchain@v1
        with:
          toolchain: stable
      - run: cargo install --path .
      - run: iss scan my-app:latest --fail-on high
```

### GitLab CI

在 `.gitlab-ci.yml` 中添加：

```yaml
security_scan:
  image: rust:latest
  script:
    - cargo install --path .
    - iss scan $CI_REGISTRY_IMAGE:$CI_COMMIT_SHORT_SHA
  artifacts:
    reports:
      sast: scan-report.json
```

### Jenkins

在 `Jenkinsfile` 中添加：

```groovy
stage('Security Scan') {
    steps {
        sh 'iss scan my-app:latest --fail-on high'
    }
    post {
        failure {
            error('安全扫描失败，请修复漏洞后重试')
        }
    }
}
```

## 检测规则说明

### 系统漏洞检测

- **OpenSSL版本检测**: 检测过时的OpenSSL版本
- **Bash漏洞检测**: 检测存在Shellshock风险的版本
- **SSH服务器检测**: 不建议在容器中运行SSH服务器

### 高危端口列表

| 端口 | 服务 | 风险等级 |
|------|------|----------|
| 22 | SSH | High |
| 23 | Telnet | Critical |
| 6379 | Redis | High |
| 9200/9300 | Elasticsearch | High |
| 27017/27018 | MongoDB | High |
| 2375/2376 | Docker API | Critical |

### 敏感文件检测

- SSH私钥: `id_rsa`, `id_dsa`
- AWS凭证: `.aws/credentials`
- Kubernetes配置: `.kube/config`
- 环境变量: `.env`
- 私钥文件: `*.key`, `*.pem`

### 敏感内容模式

- AWS密钥: `AWS_SECRET_ACCESS_KEY`, `AWS_ACCESS_KEY_ID`
- 密码: `password=`, `api_key=`
- 私钥头: `-----BEGIN PRIVATE KEY-----`

### 恶意脚本检测

- 管道命令执行: `curl | bash`, `wget | sh`
- Fork炸弹: `:(){ :|:& };:`
- 反向Shell: `nc -e`, `mkfifo`
- Base64编码执行: `base64 -d | bash`

## 项目结构

```
image-security-scanner/
├── src/
│   ├── main.rs          # CLI入口
│   ├── lib.rs           # 库导出
│   ├── config.rs        # 配置管理
│   ├── image.rs         # 镜像拉取与提取
│   ├── scanner.rs       # 安全扫描引擎
│   ├── report.rs        # 报告生成
│   └── ci.rs            # CI/CD集成
├── examples/
│   ├── test.Dockerfile
│   └── Jenkinsfile
├── .github/
│   └── workflows/
│       └── security-scan.yml
├── .gitlab-ci.yml
├── Cargo.toml
└── README.md
```

## 风险等级说明

| 等级 | 颜色 | 说明 | 处理建议 |
|------|------|------|----------|
| Critical | 品红 | 严重安全漏洞 | 必须立即修复 |
| High | 红色 | 高危安全问题 | 本次迭代修复 |
| Medium | 黄色 | 中等安全风险 | 计划修复 |
| Low | 绿色 | 低风险建议 | 按需修复 |

## 开发

### 运行测试

```bash
cargo test
```

### 代码检查

```bash
cargo clippy
```

### 格式化代码

```bash
cargo fmt
```

## 许可证

MIT License

## 贡献

欢迎提交Issue和Pull Request！
