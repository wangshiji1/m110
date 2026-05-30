use anyhow::{Context, Result};
use bollard::Docker;
use flate2::read::GzDecoder;
use serde_json::Value;
use std::fs::{self, File};
use std::io::{BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tar::Archive;
use tempfile::TempDir;
use reqwest::Client;
use tokio::sync::Semaphore;

const SKIP_PATH_PREFIXES: &[&str] = &[
    "proc/",
    "sys/",
    "dev/",
    "run/",
    "tmp/",
];

const MAX_CONCURRENT_LAYER_DOWNLOADS: usize = 4;

pub struct ImagePuller {
    docker: Option<Docker>,
    client: Client,
    work_dir: TempDir,
}

#[derive(Debug, Clone)]
pub struct ImageInfo {
    pub name: String,
    pub tag: String,
    pub digest: Option<String>,
    pub layers: Vec<String>,
    pub config: Option<Value>,
}

#[derive(Debug, Clone)]
pub struct ExtractedImage {
    pub info: ImageInfo,
    pub rootfs: PathBuf,
    pub config: Value,
}

#[derive(Debug, Clone)]
pub struct AuthInfo {
    pub realm: String,
    pub service: String,
    pub scope: String,
}

impl ImagePuller {
    pub fn new() -> Result<Self> {
        let docker = Docker::connect_with_local_defaults().ok();
        let work_dir = TempDir::new().context("Failed to create temporary directory")?;

        let client = Client::builder()
            .timeout(std::time::Duration::from_secs(300))
            .build()
            .context("Failed to create HTTP client")?;

        Ok(Self {
            docker,
            client,
            work_dir,
        })
    }

    pub async fn pull_image(&self, image_name: &str, registry_config: Option<&crate::config::RegistryConfig>) -> Result<ExtractedImage> {
        if let Some(docker) = &self.docker {
            match self.pull_with_docker(docker, image_name, registry_config).await {
                Ok(img) => return Ok(img),
                Err(e) => {
                    eprintln!("Docker pull failed, trying direct registry: {}", e);
                }
            }
        }

        self.pull_from_registry(image_name, registry_config).await
    }

    pub async fn list_repository_tags(&self, image_name: &str, registry_config: Option<&crate::config::RegistryConfig>) -> Result<Vec<String>> {
        let (registry, repo, _tag) = self.parse_registry_image(image_name);
        let registry_url = registry_config
            .map(|c| c.url.clone())
            .unwrap_or_else(|| format!("https://{}", registry));

        let insecure = registry_config.and_then(|c| c.insecure).unwrap_or(false);
        let registry_url = if insecure && registry_url.starts_with("https://") {
            registry_url.replace("https://", "http://")
        } else {
            registry_url
        };

        let token = self.authenticate_registry(&registry_url, &repo, registry_config).await?;

        let url = format!("{}/v2/{}/tags/list", registry_url, repo);
        let mut request = self.client.get(&url);

        if let Some(t) = token {
            request = request.header("Authorization", format!("Bearer {}", t));
        }

        let response = request.send().await.context("Failed to list repository tags")?;

        if response.status().as_u16() == 401 {
            return Err(anyhow::anyhow!("Authentication failed for tag list request"));
        }

        let json: serde_json::Value = response.json().await?;
        let tags = json.pointer("/tags")
            .and_then(|t| t.as_array())
            .map(|arr| arr.iter().filter_map(|v| v.as_str().map(|s| s.to_string())).collect())
            .unwrap_or_default();

        Ok(tags)
    }

    async fn pull_with_docker(&self, docker: &Docker, image_name: &str, _registry_config: Option<&crate::config::RegistryConfig>) -> Result<ExtractedImage> {
        use bollard::image::CreateImageOptions;
        use futures_util::stream::TryStreamExt;

        let (name, tag) = self.parse_image_name(image_name);
        let full_name = format!("{}:{}", name, tag);

        println!("Pulling image {} via Docker...", full_name);

        let options = CreateImageOptions {
            from_image: name.as_str(),
            tag: tag.as_str(),
            ..Default::default()
        };

        let mut stream = docker.create_image(Some(options), None, None);
        while let Some(status) = stream.try_next().await? {
            if let Some(progress) = status.progress {
                print!("\r{}: {}", status.status.unwrap_or_default(), progress);
            }
        }
        println!();

        let inspect = docker.inspect_image(&full_name).await?;
        let config = inspect.config.clone().unwrap_or_default();
        let config_json = serde_json::to_value(&config)?;

        let export_path = self.work_dir.path().join(format!("{}.tar", full_name.replace([':', '/'], "_")));
        let mut file = File::create(&export_path)?;

        let mut export_stream = docker.export_image(&full_name);
        while let Some(chunk) = export_stream.try_next().await? {
            file.write_all(&chunk)?;
        }

        let rootfs = self.work_dir.path().join(format!("rootfs-{}", full_name.replace([':', '/'], "_")));
        fs::create_dir_all(&rootfs)?;

        let tar_file = File::open(&export_path)?;
        let mut archive = Archive::new(tar_file);
        archive.unpack(&rootfs)?;

        let image_info = ImageInfo {
            name,
            tag,
            digest: inspect.repo_digests.as_ref().and_then(|d| d.first().cloned()),
            layers: inspect.root_fs.as_ref().and_then(|r| r.layers.clone()).unwrap_or_default(),
            config: Some(config_json.clone()),
        };

        Ok(ExtractedImage {
            info: image_info,
            rootfs,
            config: config_json,
        })
    }

    async fn pull_from_registry(&self, image_name: &str, registry_config: Option<&crate::config::RegistryConfig>) -> Result<ExtractedImage> {
        let (registry, repo, tag) = self.parse_registry_image(image_name);
        let registry_url = registry_config
            .map(|c| c.url.clone())
            .unwrap_or_else(|| format!("https://{}", registry));

        let insecure = registry_config.and_then(|c| c.insecure).unwrap_or(false);
        let registry_url = if insecure && registry_url.starts_with("https://") {
            registry_url.replace("https://", "http://")
        } else {
            registry_url
        };

        println!("Pulling image from registry: {}/{}:{}", registry, repo, tag);

        let token = self.authenticate_registry(&registry_url, &repo, registry_config).await?;
        let manifest = self.get_manifest(&registry_url, &repo, &tag, &token).await?;
        let config = self.get_config(&registry_url, &repo, &manifest, &token).await?;

        let rootfs = self.work_dir.path().join(format!("rootfs-{}-{}", repo.replace('/', "-"), tag));
        fs::create_dir_all(&rootfs)?;

        let layers = manifest
            .pointer("/layers")
            .and_then(|l| l.as_array())
            .cloned()
            .unwrap_or_default();

        let total_layers = layers.len();
        if total_layers > 20 {
            println!("Large image detected ({} layers), using concurrent download...", total_layers);
        }

        let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_LAYER_DOWNLOADS));
        let mut handles = Vec::new();

        for (i, layer) in layers.iter().enumerate() {
            let digest = layer.pointer("/digest").and_then(|d| d.as_str()).unwrap_or("").to_string();
            let registry_url_clone = registry_url.clone();
            let repo_clone = repo.clone();
            let token_clone = token.clone();
            let rootfs_clone = rootfs.clone();
            let semaphore_clone = semaphore.clone();
            let client = self.client.clone();

            let handle = tokio::spawn(async move {
                let _permit = semaphore_clone.acquire().await?;
                println!("  Downloading layer {}/{}: {}...", i + 1, total_layers, &digest[..16.min(digest.len())]);
                Self::download_and_extract_layer_static(
                    &client,
                    &registry_url_clone,
                    &repo_clone,
                    &digest,
                    &token_clone,
                    &rootfs_clone,
                ).await
            });
            handles.push(handle);
        }

        for (i, handle) in handles.into_iter().enumerate() {
            match handle.await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    eprintln!("Warning: Layer {} download failed: {}", i + 1, e);
                }
                Err(e) => {
                    eprintln!("Warning: Layer {} task panicked: {}", i + 1, e);
                }
            }
        }

        let image_info = ImageInfo {
            name: format!("{}/{}", registry, repo),
            tag: tag.to_string(),
            digest: manifest.pointer("/config/digest").and_then(|d| d.as_str().map(|s| s.to_string())),
            layers: layers.iter()
                .filter_map(|l| l.pointer("/digest").and_then(|d| d.as_str().map(|s| s.to_string())))
                .collect(),
            config: Some(config.clone()),
        };

        Ok(ExtractedImage {
            info: image_info,
            rootfs,
            config,
        })
    }

    async fn authenticate_registry(&self, registry_url: &str, repo: &str, registry_config: Option<&crate::config::RegistryConfig>) -> Result<Option<String>> {
        if let Some(cfg) = registry_config {
            if let Some(token) = &cfg.token {
                println!("Using provided Bearer token for authentication");
                return Ok(Some(token.clone()));
            }
        }

        let url = format!("{}/v2/{}/manifests/latest", registry_url, repo);
        let mut request = self.client.get(&url)
            .header("Accept", "application/vnd.docker.distribution.manifest.v2+json");

        if let Some(cfg) = registry_config {
            if let (Some(user), Some(pass)) = (&cfg.username, &cfg.password) {
                request = request.basic_auth(user, Some(pass));
            }
        }

        let response = request.send().await;

        match response {
            Ok(resp) if resp.status().is_success() => {
                return Ok(None);
            }
            Ok(resp) if resp.status().as_u16() == 401 => {
                let www_auth = resp.headers()
                    .get("www-authenticate")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();

                if www_auth.is_empty() {
                    if let Some(cfg) = registry_config {
                        if let (Some(user), Some(pass)) = (&cfg.username, &cfg.password) {
                            return self.get_token_basic_auth(registry_url, repo, user, pass).await;
                        }
                    }
                    return Ok(None);
                }

                let auth_info = Self::parse_www_authenticate(&www_auth)?;
                return self.get_token_from_auth(&auth_info, registry_config).await;
            }
            Ok(resp) => {
                let status = resp.status();
                let body = resp.text().await.unwrap_or_default();
                return Err(anyhow::anyhow!("Registry returned {}: {}", status, body));
            }
            Err(e) => {
                return Err(anyhow::anyhow!("Failed to connect to registry: {}", e));
            }
        }
    }

    fn parse_www_authenticate(header: &str) -> Result<AuthInfo> {
        let header = header.trim();

        let realm = Self::extract_auth_param(header, "realm")
            .context("Missing realm in WWW-Authenticate header")?;
        let service = Self::extract_auth_param(header, "service")
            .unwrap_or_default();
        let scope = Self::extract_auth_param(header, "scope")
            .unwrap_or_else(|| "repository:pull".to_string());

        Ok(AuthInfo {
            realm,
            service,
            scope,
        })
    }

    fn extract_auth_param(header: &str, key: &str) -> Option<String> {
        let pattern = format!("{}=", key);
        for part in header.split(',') {
            let part = part.trim();
            if let Some(rest) = part.strip_prefix(&pattern) {
                let rest = rest.trim();
                if rest.starts_with('"') && rest.ends_with('"') {
                    return Some(rest[1..rest.len()-1].to_string());
                }
                return Some(rest.to_string());
            }
        }
        None
    }

    async fn get_token_from_auth(&self, auth_info: &AuthInfo, registry_config: Option<&crate::config::RegistryConfig>) -> Result<Option<String>> {
        let url = format!("{}?service={}&scope={}", auth_info.realm, auth_info.service, auth_info.scope);

        let mut request = self.client.get(&url);
        if let Some(cfg) = registry_config {
            if let (Some(user), Some(pass)) = (&cfg.username, &cfg.password) {
                request = request.basic_auth(user, Some(pass));
            }
        }

        let response = request.send().await.context("Failed to request auth token")?;

        if response.status().is_success() {
            let json: Value = response.json().await?;
            let token = json.pointer("/token")
                .or_else(|| json.pointer("/access_token"))
                .and_then(|t| t.as_str())
                .map(|s| s.to_string());
            Ok(token)
        } else {
            let status = response.status();
            let body = response.text().await.unwrap_or_default();
            Err(anyhow::anyhow!("Token request failed ({}): {}", status, body))
        }
    }

    async fn get_token_basic_auth(&self, registry_url: &str, repo: &str, username: &str, password: &str) -> Result<Option<String>> {
        let auth_url = format!("{}/token?service=registry.docker.io&scope=repository:{}:pull", registry_url, repo);
        let response = self.client.get(&auth_url)
            .basic_auth(username, Some(password))
            .send()
            .await;

        match response {
            Ok(resp) if resp.status().is_success() => {
                let json: Value = resp.json().await?;
                Ok(json.pointer("/token").and_then(|t| t.as_str().map(|s| s.to_string())))
            }
            _ => Ok(None),
        }
    }

    async fn get_manifest(&self, registry_url: &str, repo: &str, tag: &str, token: &Option<String>) -> Result<Value> {
        let url = format!("{}/v2/{}/manifests/{}", registry_url, repo, tag);
        let mut request = self.client.get(&url)
            .header("Accept", "application/vnd.docker.distribution.manifest.v2+json,application/vnd.docker.distribution.manifest.list.v2+json");

        if let Some(t) = token {
            request = request.header("Authorization", format!("Bearer {}", t));
        }

        let response = request.send().await.context("Failed to get manifest")?;

        if response.status().as_u16() == 401 {
            return Err(anyhow::anyhow!("Authentication failed for manifest request. Check credentials."));
        }

        let manifest: Value = response.json().await?;
        Ok(manifest)
    }

    async fn get_config(&self, registry_url: &str, repo: &str, manifest: &Value, token: &Option<String>) -> Result<Value> {
        let digest = manifest
            .pointer("/config/digest")
            .and_then(|d| d.as_str())
            .context("No config digest found")?;

        let url = format!("{}/v2/{}/blobs/{}", registry_url, repo, digest);
        let mut request = self.client.get(&url);

        if let Some(t) = token {
            request = request.header("Authorization", format!("Bearer {}", t));
        }

        let response = request.send().await.context("Failed to get config blob")?;

        if response.status().as_u16() == 401 {
            return Err(anyhow::anyhow!("Authentication failed for config blob request. Check credentials."));
        }

        let config: Value = response.json().await?;
        Ok(config)
    }

    async fn download_and_extract_layer_static(
        client: &Client,
        registry_url: &str,
        repo: &str,
        digest: &str,
        token: &Option<String>,
        output_dir: &Path,
    ) -> Result<()> {
        let url = format!("{}/v2/{}/blobs/{}", registry_url, repo, digest);
        let mut request = client.get(&url);

        if let Some(t) = token {
            request = request.header("Authorization", format!("Bearer {}", t));
        }

        let response = request.send().await.context("Failed to download layer")?;

        if response.status().as_u16() == 401 {
            return Err(anyhow::anyhow!("Authentication failed for layer download. Check credentials."));
        }

        let tmp_path = output_dir.join(format!(".layer-{}.tar.gz", digest.replace(':', "_")));
        {
            let mut tmp_file = File::create(&tmp_path)
                .context("Failed to create temp file for layer")?;
            let mut stream = response.bytes_stream();
            use futures_util::stream::TryStreamExt;
            while let Some(chunk) = stream.try_next().await? {
                tmp_file.write_all(&chunk)?;
            }
        }

        let file = File::open(&tmp_path)
            .context("Failed to open downloaded layer file")?;
        let reader = BufReader::new(file);
        let decoder = GzDecoder::new(reader);
        let mut archive = Archive::new(decoder);

        let mut entries_to_extract = Vec::new();
        for entry in archive.entries()? {
            match entry {
                Ok(entry) => {
                    let path = entry.path()?.to_string_lossy().to_string();
                    if Self::should_skip_path(&path) {
                        continue;
                    }
                    entries_to_extract.push(entry);
                }
                Err(_) => continue,
            }
        }

        for mut entry in entries_to_extract {
            if let Err(e) = entry.unpack_in(output_dir) {
                let path = entry.path().unwrap_or_default();
                let path_str = path.to_string_lossy();
                if !path_str.contains("proc") && !path_str.contains("sys") && !path_str.contains("dev") {
                    eprintln!("Warning: Failed to extract {}: {}", path_str, e);
                }
            }
        }

        let _ = fs::remove_file(&tmp_path);

        Ok(())
    }

    fn should_skip_path(path: &str) -> bool {
        for prefix in SKIP_PATH_PREFIXES {
            if path.starts_with(prefix) || path.starts_with(&format!("./{}", prefix)) {
                return true;
            }
        }
        false
    }

    fn parse_image_name(&self, image_name: &str) -> (String, String) {
        let parts: Vec<&str> = image_name.splitn(2, ':').collect();
        if parts.len() == 2 {
            (parts[0].to_string(), parts[1].to_string())
        } else {
            (image_name.to_string(), "latest".to_string())
        }
    }

    fn parse_registry_image(&self, image_name: &str) -> (String, String, String) {
        let (name, tag) = self.parse_image_name(image_name);
        let parts: Vec<&str> = name.splitn(2, '/').collect();

        if parts.len() == 2 && (parts[0].contains('.') || parts[0].contains(':')) {
            (parts[0].to_string(), parts[1].to_string(), tag)
        } else {
            ("registry-1.docker.io".to_string(), format!("library/{}", name), tag)
        }
    }
}

impl ExtractedImage {
    pub fn get_exposed_ports(&self) -> Vec<u16> {
        self.config
            .pointer("/config/ExposedPorts")
            .and_then(|p| p.as_object())
            .map(|ports| {
                ports.keys()
                    .filter_map(|k| {
                        k.split('/').next()
                            .and_then(|port| port.parse::<u16>().ok())
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn get_user(&self) -> Option<String> {
        self.config
            .pointer("/config/User")
            .and_then(|u| u.as_str())
            .map(|s| s.to_string())
    }
}
