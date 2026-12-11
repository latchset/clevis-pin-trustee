// SPDX-FileCopyrightText: Alice Frosi <afrosi@redhat.com>
//
// SPDX-License-Identifier: MIT

use anyhow::{Context, Result, anyhow};
use base64::{Engine as _, engine::general_purpose};
use clap::{Parser, Subcommand};
use clevis_pin_trustee_lib::*;
use josekit::jwe::alg::direct::DirectJweAlgorithm::Dir;
use josekit::jwk::Jwk;
use rand::RngExt;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::process::Command as StdCommand;
use std::time::Duration;
use std::{fs, thread};

const DEFAULT_TRIES: u32 = 10;
const DELAY: Duration = Duration::from_secs(5);

/// Environment variable that gates offline mode. See
/// [`offline_mode_allowed`] for why the opt-in cannot come from the
/// clevis config itself.
const OFFLINE_ENV_VAR: &str = "CLEVIS_PIN_TRUSTEE_OFFLINE";

// TPM constants
const TPM_DIR: &str = "/var/tpm";
const AK_PATH: &str = "/var/tpm/ak.pub";
const AK_CTX_PATH: &str = "/var/tpm/ak.ctx";
const AK_REGISTERD: &str = "/var/tpm/ak.registerd";
const AK_HANDLE: &str = "0x81010002";
const EK_HANDLE: &str = "0x81010001";

/// Trait for executing commands to fetch LUKS keys
trait CommandExecutor {
    fn try_fetch_luks_key(
        &self,
        url: &str,
        path: &str,
        cert: &str,
        initdata: Option<String>,
    ) -> Result<String>;
}

/// Trait for generating attestation keys
trait AttestationKeyGeneratorTrait {
    fn generate_attestation_key(&self) -> Result<String>;
}

/// Response wrapper to make HTTP responses mockable
struct HttpResponse {
    status_code: u16,
}

impl HttpResponse {
    fn is_success(&self) -> bool {
        self.status_code >= 200 && self.status_code < 300
    }

    fn status_code(&self) -> u16 {
        self.status_code
    }
}

/// Trait for HTTP client operations
trait HttpClient {
    fn put_json(&self, url: &str, payload: &RegistrationPayload) -> Result<HttpResponse>;
}

/// Trait for filesystem operations
trait FileSystem {
    fn write_marker(&self, path: &str) -> Result<()>;
}

/// Real implementation that calls the trustee-attester binary
struct RealCommandExecutor;

impl CommandExecutor for RealCommandExecutor {
    fn try_fetch_luks_key(
        &self,
        url: &str,
        path: &str,
        cert: &str,
        initdata: Option<String>,
    ) -> Result<String> {
        let mut command = StdCommand::new("trustee-attester");
        if !cert.is_empty() {
            // Create a unique filename based on the URL
            let url_sanitized = url.replace("://", "_").replace("/", "_").replace(":", "_");
            let cert_path = format!("/run/trustee/cert_{}.pem", url_sanitized);
            let cert_path_obj = Path::new(&cert_path);
            if let Some(parent) = cert_path_obj.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(&cert_path, cert)?;
            command.arg("--cert-file").arg(&cert_path);
        }
        command
            .arg("--url")
            .arg(url)
            .arg("get-resource")
            .arg("--path")
            .arg(path);
        if let Some(initdata_str) = initdata {
            command.arg("--initdata").arg(initdata_str);
        }
        let output = command
            .output()
            .map_err(|e| anyhow!("Failed to execute trustee-attester: {}", e))?;

        if !output.status.success() {
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(anyhow!(
                "trustee-attester failed: stdout: {stdout}, stderr: {stderr}"
            ));
        }

        let stdout = String::from_utf8(output.stdout)
            .map_err(|e| anyhow!("Invalid UTF-8 for the LUKS key: {}", e))?;

        let key = stdout.lines().last().unwrap_or("").trim().to_string();

        if key.is_empty() {
            return Err(anyhow!("Received empty LUKS key"));
        }

        Ok(key)
    }
}

/// Real implementation that generates attestation keys using TPM
struct AttestationKeyGenerator;

impl AttestationKeyGeneratorTrait for AttestationKeyGenerator {
    fn generate_attestation_key(&self) -> Result<String> {
        generate_attestation_key()
    }
}

/// Real HTTP client wrapper
struct RealHttpClient {
    client: reqwest::blocking::Client,
}

impl HttpClient for RealHttpClient {
    fn put_json(&self, url: &str, payload: &RegistrationPayload) -> Result<HttpResponse> {
        let response = self
            .client
            .put(url)
            .json(payload)
            .send()
            .map_err(|e| anyhow!("Failed to send PUT request: {}", e))?;

        Ok(HttpResponse {
            status_code: response.status().as_u16(),
        })
    }
}

/// Real filesystem implementation
struct RealFileSystem;

impl FileSystem for RealFileSystem {
    fn write_marker(&self, path: &str) -> Result<()> {
        fs::write(path, "").context("Failed to write marker file")
    }
}

#[cfg(test)]
pub struct MockCommandExecutor {
    pub response: Result<String>,
}

#[cfg(test)]
impl CommandExecutor for MockCommandExecutor {
    fn try_fetch_luks_key(
        &self,
        _url: &str,
        _path: &str,
        _cert: &str,
        _initdata: Option<String>,
    ) -> Result<String> {
        match &self.response {
            Ok(key) => Ok(key.clone()),
            Err(e) => Err(anyhow!("{}", e)),
        }
    }
}

#[cfg(test)]
pub struct MockAttestationKeyGenerator {
    pub response: Result<String>,
}

#[cfg(test)]
impl AttestationKeyGeneratorTrait for MockAttestationKeyGenerator {
    fn generate_attestation_key(&self) -> Result<String> {
        match &self.response {
            Ok(key) => Ok(key.clone()),
            Err(e) => Err(anyhow!("{}", e)),
        }
    }
}

#[cfg(test)]
pub struct MockHttpClient {
    pub responses: Vec<Result<u16>>,
    pub call_count: std::cell::RefCell<usize>,
}

#[cfg(test)]
impl HttpClient for MockHttpClient {
    fn put_json(&self, _url: &str, _payload: &RegistrationPayload) -> Result<HttpResponse> {
        let mut count = self.call_count.borrow_mut();
        let index = *count;
        *count += 1;

        if index >= self.responses.len() {
            return Err(anyhow!("No more mock responses available"));
        }

        match &self.responses[index] {
            Ok(status_code) => Ok(HttpResponse {
                status_code: *status_code,
            }),
            Err(e) => Err(anyhow!("{}", e)),
        }
    }
}

#[cfg(test)]
pub struct MockFileSystem {
    pub write_result: Result<()>,
    pub written: std::cell::RefCell<Vec<String>>,
}

#[cfg(test)]
impl FileSystem for MockFileSystem {
    fn write_marker(&self, path: &str) -> Result<()> {
        self.written.borrow_mut().push(path.to_string());
        match &self.write_result {
            Ok(()) => Ok(()),
            Err(e) => Err(anyhow!("{}", e)),
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct ClevisHeader {
    pin: String,
    trustee: ClevisConfig,
}

#[derive(Debug, Serialize, Deserialize)]
struct ClevisConfig {
    servers: Vec<Server>,
    path: String,
    initdata: Option<String>,
    #[serde(default)]
    num_retries: Option<NumRetries>,
}

fn fetch_and_prepare_jwk<E: CommandExecutor>(
    servers: &[Server],
    path: &str,
    initdata: Option<String>,
    num_retries: &NumRetries,
    executor: &E,
) -> Result<Jwk> {
    let key = fetch_luks_key(servers, path, initdata, num_retries, executor)?;
    let key = String::from_utf8(
        general_purpose::STANDARD
            .decode(&key)
            .map_err(|_| anyhow!("Error decoding key in base64"))?,
    )
    .context("Error decoding the key in JSON")?;
    // Hide key contents, do not print context
    let key: Key =
        serde_json::from_str(&key).map_err(|_| anyhow!("Error in parsing the fetched key"))?;

    let mut jwk = Jwk::new(&key.key_type);
    jwk.set_key_value(&key.key);
    jwk.set_key_operations(vec!["encrypt", "decrypt"]);

    Ok(jwk)
}

fn generate_attestation_key() -> Result<String> {
    fs::create_dir_all(TPM_DIR)
        .with_context(|| format!("couldn't create {} directory", TPM_DIR))?;

    if Path::new(AK_PATH).exists() {
        eprintln!("Attestation Key already exists, skipping generation");
        return fs::read_to_string(AK_PATH).context("Failed to read existing attestation key");
    }

    eprintln!("Generating Attestation Key");

    // Generate attestation key using tpm2_createak
    let output = StdCommand::new("tpm2_createak")
        .args([
            "-C",
            EK_HANDLE,
            "-c",
            AK_CTX_PATH,
            "-G",
            "rsa",
            "-g",
            "sha256",
            "-s",
            "rsassa",
            "-u",
            AK_PATH,
            "-f",
            "pem",
        ])
        .output()
        .context("Failed to execute tpm2_createak command")?;

    io::stderr().write_all(&output.stderr)?;
    io::stderr().write_all(&output.stdout)?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(anyhow!("failed to create attestation key: {}", stderr));
    }

    eprintln!("Persisting Attestation Key");

    // Persist attestation key using tpm2_evictcontrol
    let output = StdCommand::new("tpm2_evictcontrol")
        .args(["-c", AK_CTX_PATH, AK_HANDLE])
        .output()
        .context("Failed to execute tpm2_evictcontrol command")?;

    io::stderr().write_all(&output.stderr)?;
    io::stderr().write_all(&output.stdout)?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(anyhow!("failed to persist attestation key: {}", stderr));
    }

    // Read and return the generated attestation key
    fs::read_to_string(AK_PATH).context("Failed to read generated attestation key")
}

fn attestation_key_handle_with_deps<G, C, F>(
    attestation_key: &Option<AttestationKey>,
    generator: &G,
    http_client_factory: C,
    filesystem: &F,
) -> Result<()>
where
    G: AttestationKeyGeneratorTrait,
    C: Fn(&str) -> Result<Box<dyn HttpClient>>,
    F: FileSystem,
{
    if attestation_key.is_none() {
        return Ok(());
    }

    let key_config = attestation_key.as_ref().unwrap();
    let generated_key = generator.generate_attestation_key()?;

    if !key_config.registration.url.is_empty() {
        let payload = RegistrationPayload {
            attestation_key: generated_key,
            uuid: key_config.registration.uuid.clone(),
        };

        let client = http_client_factory(&key_config.registration.cert)?;

        let mut last_error = None;
        for attempt in 1..=DEFAULT_TRIES {
            eprintln!(
                "Attempting to register attestation key (attempt {}/{})",
                attempt, DEFAULT_TRIES
            );

            match client.put_json(&key_config.registration.url, &payload) {
                Ok(response) => {
                    if response.is_success() {
                        eprintln!("Attestation key registered successfully.");

                        // Create the registered marker file
                        filesystem.write_marker(AK_REGISTERD)?;

                        return Ok(());
                    } else {
                        last_error = Some(anyhow!(
                            "Attestation key registration failed with status: {}",
                            response.status_code()
                        ));
                        eprintln!(
                            "Registration attempt {} failed with status: {}",
                            attempt,
                            response.status_code()
                        );
                    }
                }
                Err(e) => {
                    last_error = Some(anyhow!(
                        "Failed to send PUT request for attestation key registration: {}",
                        e
                    ));
                    eprintln!("Registration attempt {} failed: {}", attempt, e);
                }
            }

            if attempt < DEFAULT_TRIES {
                eprintln!("Retrying in {:?}...", DELAY);
                thread::sleep(DELAY);
            }
        }

        return Err(last_error.unwrap_or_else(|| {
            anyhow!(
                "Failed to register attestation key after {} attempts",
                DEFAULT_TRIES
            )
        }));
    }

    Ok(())
}

fn attestation_key_handle(attestation_key: &Option<AttestationKey>) -> Result<()> {
    let generator = AttestationKeyGenerator;
    let filesystem = RealFileSystem;
    let http_client_factory = |cert: &str| -> Result<Box<dyn HttpClient>> {
        let client = if cert.is_empty() {
            reqwest::blocking::Client::new()
        } else {
            let cert = reqwest::Certificate::from_pem(cert.as_bytes())
                .context("Failed to parse TLS certificate")?;
            reqwest::blocking::Client::builder()
                .add_root_certificate(cert)
                .build()
                .context("Failed to build HTTPS client")?
        };
        Ok(Box::new(RealHttpClient { client }))
    };

    attestation_key_handle_with_deps(
        attestation_key,
        &generator,
        http_client_factory,
        &filesystem,
    )
}

/// Prepare `initdata` for storage in the JWE header. The documented
/// input format (a JSON object serialized as a string) is wrapped
/// into the TOML `Initdata` envelope; the stored header format is
/// validated and passed through verbatim, so that configs taken
/// from `clevis luks list` round-trip through encrypt. Passing the
/// stored form through byte-for-byte matters: the trustee
/// attestation service hashes the whole initdata string and verifies
/// the digest against the TPM-measured initdata, so any
/// re-serialization (key sorting, field normalization) would break
/// the binding's unlock after an edit.
fn prepare_initdata(s: &str) -> Result<String> {
    match serde_json::from_str::<BTreeMap<String, String>>(s) {
        Ok(data) => toml::to_string(&Initdata {
            version: "0.1.0".to_string(),
            algorithm: "sha256".to_string(),
            data,
        })
        .map_err(|e| anyhow!("Failed to serialize initdata: {e}")),
        Err(json_err) => {
            toml::from_str::<Initdata>(s).map_err(|toml_err| {
                anyhow!("Failed to parse config initdata as a JSON object ({json_err}) or as the stored TOML envelope ({toml_err})")
            })?;
            Ok(s.to_string())
        }
    }
}

fn encrypt(config: &str) -> Result<()> {
    let config: Config =
        serde_json::from_str(config).map_err(|e| anyhow!("Failed to parse config JSON: {}", e))?;

    let mut input = Vec::new();
    io::stdin().read_to_end(&mut input)?;

    if config.offline {
        offline_mode_allowed(std::env::var(OFFLINE_ENV_VAR).ok().as_deref())?;
        return encrypt_offline(&config, &input);
    }

    validate_online_config(&config)?;

    attestation_key_handle(&config.attestation_key)?;

    let initdata = build_initdata(&config)?;

    let executor = RealCommandExecutor;
    let num_retries = config
        .num_retries
        .as_ref()
        .unwrap_or(&NumRetries::Finite(DEFAULT_TRIES));
    let jwk = fetch_and_prepare_jwk(
        &config.servers,
        &config.path,
        initdata.clone(),
        num_retries,
        &executor,
    )?;

    let encrypter = Dir
        .encrypter_from_jwk(&jwk)
        .context("Error creating direct encrypter")?;

    let private_hdr = ClevisHeader {
        pin: "trustee".to_string(),
        trustee: ClevisConfig {
            servers: config.servers.clone(),
            path: config.path,
            initdata,
            num_retries: config.num_retries,
        },
    };

    let mut hdr = josekit::jwe::JweHeader::new();
    hdr.set_algorithm("ECDH-ES");
    hdr.set_content_encryption("A256GCM");
    hdr.set_claim(
        "clevis",
        Some(serde_json::value::to_value(private_hdr).context("Error serializing private header")?),
    )
    .context("Error adding clevis claim")?;

    let jwe_token = josekit::jwe::serialize_compact(&input, &hdr, &encrypter)
        .context("Error serializing JWE token")?;

    io::stdout()
        .write_all(jwe_token.as_bytes())
        .context("Error writing the token on stdout")?;
    eprintln!("Encryption successful.");

    Ok(())
}

fn generate_local_jwk() -> Result<(Jwk, Key)> {
    let mut raw_key = [0u8; 16];
    rand::rng().fill(&mut raw_key);
    // Hex-encode to 32 chars matching KBS convention (openssl rand -hex 16).
    // set_key_value treats the string bytes as raw key material (32 bytes = AES-256).
    let key_hex = hex::encode(raw_key);

    let key = Key {
        key_type: "oct".to_string(),
        key: key_hex.clone(),
    };

    let mut jwk = Jwk::new("oct");
    jwk.set_key_value(key_hex);
    jwk.set_key_operations(vec!["encrypt", "decrypt"]);

    Ok((jwk, key))
}

/// Build the initdata stored in the offline JWE header. Delegates to
/// `prepare_initdata` (the same normalization the online encrypt path
/// uses), so stored TOML envelopes taken verbatim from
/// `clevis luks list` round-trip through offline encrypt unchanged,
/// preserving the digest the attestation service measures.
fn build_initdata(config: &Config) -> Result<Option<String>> {
    config
        .initdata
        .as_ref()
        .map(|s| prepare_initdata(s))
        .transpose()
}

fn encrypt_offline_core(config: &Config, input: &[u8]) -> Result<(String, String)> {
    let (jwk, key) = generate_local_jwk()?;

    let encrypter = Dir
        .encrypter_from_jwk(&jwk)
        .context("Error creating direct encrypter")?;

    let initdata = build_initdata(config)?;

    let private_hdr = ClevisHeader {
        pin: "trustee".to_string(),
        trustee: ClevisConfig {
            servers: config.servers.clone(),
            path: config.path.clone(),
            initdata: initdata.clone(),
            num_retries: config.num_retries.clone(),
        },
    };

    let mut hdr = josekit::jwe::JweHeader::new();
    hdr.set_algorithm("ECDH-ES");
    hdr.set_content_encryption("A256GCM");
    hdr.set_claim(
        "clevis",
        Some(serde_json::value::to_value(private_hdr).context("Error serializing private header")?),
    )
    .context("Error adding clevis claim")?;

    let jwe_token = josekit::jwe::serialize_compact(input, &hdr, &encrypter)
        .context("Error serializing JWE token")?;

    let key_json = serde_json::to_string(&key).context("Error serializing generated key")?;

    Ok((jwe_token, key_json))
}

/// Charset allowed in each KBS resource (path) segment, mirroring the
/// validation the trustee resource backend applies (see ResourceDesc):
/// ^[a-zA-Z0-9_\-]+[a-zA-Z0-9_\-\.]*
/// i.e. the segment must be non-empty, start with an alphanumeric,
/// underscore or hyphen, and may continue with those plus dots.
fn is_valid_resource_segment(segment: &str) -> bool {
    let mut chars = segment.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphanumeric() || c == '_' || c == '-' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

/// Validate a server URL for offline bind: it must parse as an
/// http(s) URL with a host. The online mode discovers invalid URLs
/// by talking to the KBS; offline mode has no such round-trip, so
/// the reference is validated here before it is baked into the
/// JWE header.
fn validate_server_url(url: &str) -> Result<()> {
    let parsed = reqwest::Url::parse(url)
        .map_err(|e| anyhow!("server URL '{url}' is not a valid URL: {e}"))?;
    match parsed.scheme() {
        "http" | "https" => {}
        scheme => {
            return Err(anyhow!(
                "server URL '{url}' must use the http or https scheme, got '{scheme}'"
            ));
        }
    }
    if parsed.host_str().is_none_or(str::is_empty) {
        return Err(anyhow!("server URL '{url}' must include a host"));
    }
    Ok(())
}

/// Gate offline mode on an opt-in that cannot come from the clevis
/// config. Clevis passes the whole clevis.trustee object from the
/// LUKS2 token back to `clevis encrypt trustee` on `luks regen` and
/// `luks edit`, and the LUKS2 header is not authenticated (nothing
/// measures it: it sits outside the encrypted root, and the writer
/// is the host). A tampered header injecting `offline: true` plus an
/// `offline_key_path` on the unencrypted ESP would otherwise make a
/// later `regen -q` write the new key file there as root inside the
/// guest. Clevis passes the environment through to the pin, so
/// requiring this variable needs no change on the clevis side.
fn offline_mode_allowed(env_value: Option<&str>) -> Result<()> {
    if env_value == Some("1") {
        Ok(())
    } else {
        Err(anyhow!(
            "offline mode requested, but {OFFLINE_ENV_VAR} is not set to '1'. \
             The clevis config is read back from the unauthenticated LUKS2 header \
             on 'luks regen' and 'luks edit', so offline mode (which writes the key \
             file at a config-chosen path) is only honored when explicitly enabled \
             in the environment, e.g.: CLEVIS_PIN_TRUSTEE_OFFLINE=1 clevis luks bind ..."
        ))
    }
}

/// Validate an online bind config. `offline_key_path` is only
/// meaningful in offline mode; accepting it silently here would hide
/// a config that was meant to be offline (e.g. a missing
/// `"offline": true`), only to fail at bind time against the KBS.
fn validate_online_config(config: &Config) -> Result<()> {
    if config.offline_key_path.is_some() {
        return Err(anyhow!(
            "offline_key_path is set, but offline is not true: the field is only used in offline mode"
        ));
    }
    Ok(())
}

fn validate_offline_config(config: &Config) -> Result<&str> {
    if config.attestation_key.is_some() {
        return Err(anyhow!(
            "attestation_key must not be set when offline is true: offline bind never \
             registers an attestation key (running it on the prep host would register \
             the prep host's AK under the target's UUID), and the trustee default \
             policy ties quote verification to AKs registered out-of-band, so the \
             guest would fail attestation at first boot with nothing pointing at the \
             dropped field. Provision the registration on the target guest instead."
        ));
    }
    if config.servers.is_empty() {
        return Err(anyhow!("servers list must not be empty"));
    }
    for (i, server) in config.servers.iter().enumerate() {
        if server.url.is_empty() {
            return Err(anyhow!("servers[{}].url must not be empty", i));
        }
        validate_server_url(&server.url)?;
        if !server.cert.is_empty() {
            reqwest::Certificate::from_pem(server.cert.as_bytes())
                .map_err(|e| anyhow!("servers[{}].cert is not a valid PEM certificate: {e}", i))?;
        }
    }
    let segments: Vec<&str> = config.path.split('/').collect();
    if segments.len() != 3 || segments.iter().any(|s| s.is_empty()) {
        return Err(anyhow!(
            "path must follow the KBS resource format 'repo/type/tag', got: '{}'",
            config.path
        ));
    }
    for segment in &segments {
        if !is_valid_resource_segment(segment) {
            return Err(anyhow!(
                "path segment '{segment}' does not match the KBS resource charset \
                 ^[a-zA-Z0-9_-]+[a-zA-Z0-9_-.]*$ (path: '{}')",
                config.path
            ));
        }
    }
    config
        .offline_key_path
        .as_deref()
        .filter(|p| !p.is_empty())
        .ok_or_else(|| anyhow!("offline_key_path is required when offline is true"))
}

fn write_key_file(key_path: &str, key_json: &str) -> Result<()> {
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(key_path)
        .with_context(|| format!("Failed to create key file {}", key_path))?;
    f.write_all(key_json.as_bytes())?;
    f.sync_all()?;
    Ok(())
}

fn encrypt_offline(config: &Config, input: &[u8]) -> Result<()> {
    let key_path = validate_offline_config(config)?;

    let (jwe_token, key_json) = encrypt_offline_core(config, input)?;

    write_key_file(key_path, &key_json)
        .with_context(|| format!("Failed to write key to {}", key_path))?;

    io::stdout()
        .write_all(jwe_token.as_bytes())
        .context("Error writing the token on stdout")?;

    Ok(())
}

fn decrypt() -> Result<()> {
    let mut input = Vec::new();
    io::stdin().read_to_end(&mut input)?;
    let input = std::str::from_utf8(&input).context("Input is not valid UTF-8")?;

    let hdr = josekit::jwt::decode_header(input).context("Error decoding header")?;
    let clevis_claim = hdr.claim("clevis").context("Error getting clevis claim")?;
    let hdr_clevis = serde_json::from_value::<ClevisHeader>(clevis_claim.clone())
        .context("Error deserializing clevis header")?
        .trustee;

    eprintln!("Decrypt with header: {:?}", hdr_clevis);

    let executor = RealCommandExecutor;
    let num_retries = hdr_clevis
        .num_retries
        .as_ref()
        .unwrap_or(&NumRetries::Finite(DEFAULT_TRIES));
    let decrypter_jwk = fetch_and_prepare_jwk(
        &hdr_clevis.servers,
        &hdr_clevis.path,
        hdr_clevis.initdata,
        num_retries,
        &executor,
    )?;

    let decrypter = Dir
        .decrypter_from_jwk(&decrypter_jwk)
        .context("Error creating decrypter")?;

    let (payload, _) =
        josekit::jwe::deserialize_compact(input, &decrypter).context("Error decrypting JWE")?;

    io::stdout().write_all(&payload)?;

    eprintln!("Decryption successful.");
    Ok(())
}

fn try_fetch_from_servers<E: CommandExecutor>(
    servers: &[Server],
    path: &str,
    initdata: &Option<String>,
    executor: &E,
) -> Result<String> {
    let mut err = String::new();
    for (index, server) in servers.iter().enumerate() {
        eprintln!("Trying URL {}/{}: {}", index + 1, servers.len(), server.url);
        match executor.try_fetch_luks_key(&server.url, path, &server.cert, initdata.clone()) {
            Ok(key) => {
                eprintln!("Successfully fetched LUKS key from URL: {}", server.url);
                return Ok(key);
            }
            Err(e) => {
                err.push_str(&format!("\nError with URL {}: {e}", server.url));
            }
        }
    }
    Err(anyhow!("{err}"))
}

fn fetch_luks_key<E: CommandExecutor>(
    servers: &[Server],
    path: &str,
    initdata: Option<String>,
    num_retries: &NumRetries,
    executor: &E,
) -> Result<String> {
    if servers.is_empty() {
        return Err(anyhow!("No URLs provided"));
    }

    let mut last_err = anyhow!("");
    match num_retries {
        NumRetries::Finite(max_attempts) => (1..=*max_attempts)
            .find_map(|attempt| {
                eprintln!(
                    "Attempting to fetch LUKS key (attempt {}/{})",
                    attempt, max_attempts
                );

                match try_fetch_from_servers(servers, path, &initdata, executor) {
                    Ok(key) => return Some(Ok(key)),
                    Err(e) => last_err = e,
                }

                if attempt < *max_attempts {
                    eprintln!(
                        "All URLs failed for attempt {}. Retrying in {:?}...",
                        attempt, DELAY
                    );
                    thread::sleep(DELAY);
                }
                None
            })
            .unwrap_or_else(|| {
                Err(anyhow!(
                    "Failed to fetch the LUKS key from all URLs after {max_attempts} attempts, last errors were:{last_err}",
                ))
            }),
        NumRetries::Infinity => {
            let mut attempt = 0;
            loop {
                attempt += 1;
                eprintln!("Attempting to fetch LUKS key (attempt {})", attempt);

                let result = try_fetch_from_servers(servers, path, &initdata, executor);
                if result.is_ok() {
                    return result;
                }
                eprintln!(
                    "All URLs failed for attempt {attempt} with errors {}. Retrying in {:?}...",
                    result.unwrap_err(),
                    DELAY
                );
                thread::sleep(DELAY);
            }
        }
    }
}

/// Clevis PIN for Trustee
#[derive(Parser)]
#[command(name = "clevis-pin-trustee")]
#[command(version)]
#[command(about = "Clevis PIN for Trustee")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Encrypt data using the configuration
    Encrypt {
        /// Input data or arguments
        config: String,
        /// Confirm all prompts. Included for compatibility reasons, has no effect
        #[arg(short)]
        yes: bool,
    },
    /// Decrypt the input data
    Decrypt,
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Encrypt { config, yes: _ } => encrypt(&config),
        Commands::Decrypt => decrypt(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_fetch_luks_key_success() {
        let mock = MockCommandExecutor {
            response: Ok("test_luks_key_12345".to_string()),
        };

        let servers = vec![Server {
            url: "http://server1.example.com".to_string(),
            cert: String::new(),
        }];

        let num_retries = NumRetries::Finite(3);
        let result = fetch_luks_key(&servers, "/test/path", None, &num_retries, &mock);

        assert!(result.is_ok());
        assert_eq!(result.unwrap(), "test_luks_key_12345");
    }

    #[test]
    fn test_fetch_luks_key_error() {
        let mock = MockCommandExecutor {
            response: Err(anyhow!("Failed to connect to server")),
        };

        let servers = vec![Server {
            url: "http://server1.example.com".to_string(),
            cert: String::new(),
        }];

        let num_retries = NumRetries::Finite(3);
        let result = fetch_luks_key(&servers, "/test/path", None, &num_retries, &mock);

        assert!(result.is_err());
        assert_eq!(
            result.unwrap_err().to_string(),
            "Failed to fetch the LUKS key from all URLs after 3 attempts, last errors were:\nError with URL http://server1.example.com: Failed to connect to server"
        );
    }

    #[test]
    fn test_fetch_luks_key_infinity_retries() {
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        };
        use std::time::Instant;

        let mock = MockCommandExecutor {
            response: Err(anyhow!("Failed to connect to server")),
        };

        let servers = vec![Server {
            url: "http://server1.example.com".to_string(),
            cert: String::new(),
        }];

        let num_retries = NumRetries::Infinity;

        let returned = Arc::new(AtomicBool::new(false));
        let returned_clone = Arc::clone(&returned);
        let handle = std::thread::spawn(move || {
            let _ = fetch_luks_key(&servers, "/test/path", None, &num_retries, &mock);
            returned_clone.store(true, Ordering::SeqCst);
        });
        let start = Instant::now();
        let timeout = Duration::from_secs(60);

        while start.elapsed() < timeout {
            thread::sleep(Duration::from_secs(1));
            if returned.load(Ordering::SeqCst) {
                panic!("fetch_luks_key returned before 1 minute with infinite retries");
            }
        }

        assert!(
            !returned.load(Ordering::SeqCst),
            "fetch_luks_key should not have returned after 1 minute with infinite retries"
        );

        drop(handle);
    }

    #[test]
    fn test_attestation_key_handle_none() {
        let generator = MockAttestationKeyGenerator {
            response: Ok("mock_key".to_string()),
        };
        let filesystem = MockFileSystem {
            write_result: Ok(()),
            written: std::cell::RefCell::new(Vec::new()),
        };
        let http_client_factory = |_cert: &str| -> Result<Box<dyn HttpClient>> {
            panic!("HTTP client should not be called when attestation_key is None");
        };

        let result =
            attestation_key_handle_with_deps(&None, &generator, http_client_factory, &filesystem);

        assert!(result.is_ok());
        assert!(filesystem.written.borrow().is_empty());
    }

    #[test]
    fn test_attestation_key_handle_empty_registration_url() {
        let generator = MockAttestationKeyGenerator {
            response: Ok("mock_attestation_key".to_string()),
        };
        let filesystem = MockFileSystem {
            write_result: Ok(()),
            written: std::cell::RefCell::new(Vec::new()),
        };
        let http_client_factory = |_cert: &str| -> Result<Box<dyn HttpClient>> {
            panic!("HTTP client should not be called when registration URL is empty");
        };

        let attestation_key = Some(AttestationKey {
            registration: Registration {
                url: String::new(),
                cert: String::new(),
                uuid: "test-uuid".to_string(),
            },
        });

        let result = attestation_key_handle_with_deps(
            &attestation_key,
            &generator,
            http_client_factory,
            &filesystem,
        );

        assert!(result.is_ok());
        assert!(filesystem.written.borrow().is_empty());
    }

    #[test]
    fn test_attestation_key_handle_successful_registration() {
        let generator = MockAttestationKeyGenerator {
            response: Ok("mock_attestation_key".to_string()),
        };
        let filesystem = MockFileSystem {
            write_result: Ok(()),
            written: std::cell::RefCell::new(Vec::new()),
        };
        let http_client_factory = move |_cert: &str| -> Result<Box<dyn HttpClient>> {
            Ok(Box::new(MockHttpClient {
                responses: vec![Ok(200)],
                call_count: std::cell::RefCell::new(0),
            }))
        };

        let attestation_key = Some(AttestationKey {
            registration: Registration {
                url: "http://test.example.com/register".to_string(),
                cert: String::new(),
                uuid: "test-uuid-123".to_string(),
            },
        });

        let result = attestation_key_handle_with_deps(
            &attestation_key,
            &generator,
            http_client_factory,
            &filesystem,
        );

        assert!(result.is_ok());
        assert_eq!(filesystem.written.borrow().len(), 1);
        assert_eq!(filesystem.written.borrow()[0], AK_REGISTERD);
    }

    #[test]
    fn test_attestation_key_handle_registration_fails_with_retries() {
        let generator = MockAttestationKeyGenerator {
            response: Ok("mock_attestation_key".to_string()),
        };
        let filesystem = MockFileSystem {
            write_result: Ok(()),
            written: std::cell::RefCell::new(Vec::new()),
        };
        let http_client_factory = move |_cert: &str| -> Result<Box<dyn HttpClient>> {
            Ok(Box::new(MockHttpClient {
                responses: vec![
                    Ok(500),
                    Ok(500),
                    Ok(500),
                    Ok(500),
                    Ok(500),
                    Ok(500),
                    Ok(500),
                    Ok(500),
                    Ok(500),
                    Ok(500),
                ],
                call_count: std::cell::RefCell::new(0),
            }))
        };

        let attestation_key = Some(AttestationKey {
            registration: Registration {
                url: "http://test.example.com/register".to_string(),
                cert: String::new(),
                uuid: "test-uuid-123".to_string(),
            },
        });

        let result = attestation_key_handle_with_deps(
            &attestation_key,
            &generator,
            http_client_factory,
            &filesystem,
        );

        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("failed with status: 500")
        );
        assert!(filesystem.written.borrow().is_empty());
    }

    #[test]
    fn test_attestation_key_handle_registration_succeeds_after_retries() {
        let generator = MockAttestationKeyGenerator {
            response: Ok("mock_attestation_key".to_string()),
        };
        let filesystem = MockFileSystem {
            write_result: Ok(()),
            written: std::cell::RefCell::new(Vec::new()),
        };
        let http_client_factory = move |_cert: &str| -> Result<Box<dyn HttpClient>> {
            Ok(Box::new(MockHttpClient {
                responses: vec![Ok(500), Ok(500), Ok(200)],
                call_count: std::cell::RefCell::new(0),
            }))
        };

        let attestation_key = Some(AttestationKey {
            registration: Registration {
                url: "http://test.example.com/register".to_string(),
                cert: String::new(),
                uuid: "test-uuid-123".to_string(),
            },
        });

        let result = attestation_key_handle_with_deps(
            &attestation_key,
            &generator,
            http_client_factory,
            &filesystem,
        );

        assert!(result.is_ok());
        assert_eq!(filesystem.written.borrow().len(), 1);
        assert_eq!(filesystem.written.borrow()[0], AK_REGISTERD);
    }

    #[test]
    fn test_attestation_key_handle_generation_fails() {
        let generator = MockAttestationKeyGenerator {
            response: Err(anyhow!("Failed to generate attestation key")),
        };
        let filesystem = MockFileSystem {
            write_result: Ok(()),
            written: std::cell::RefCell::new(Vec::new()),
        };
        let http_client_factory = |_cert: &str| -> Result<Box<dyn HttpClient>> {
            panic!("HTTP client should not be called when key generation fails");
        };

        let attestation_key = Some(AttestationKey {
            registration: Registration {
                url: "http://test.example.com/register".to_string(),
                cert: String::new(),
                uuid: "test-uuid-123".to_string(),
            },
        });

        let result = attestation_key_handle_with_deps(
            &attestation_key,
            &generator,
            http_client_factory,
            &filesystem,
        );

        assert!(result.is_err());
        assert_eq!(
            result.unwrap_err().to_string(),
            "Failed to generate attestation key"
        );
        assert!(filesystem.written.borrow().is_empty());
    }

    #[test]
    fn test_attestation_key_handle_http_client_error() {
        let generator = MockAttestationKeyGenerator {
            response: Ok("mock_attestation_key".to_string()),
        };
        let filesystem = MockFileSystem {
            write_result: Ok(()),
            written: std::cell::RefCell::new(Vec::new()),
        };
        let http_client_factory = move |_cert: &str| -> Result<Box<dyn HttpClient>> {
            Ok(Box::new(MockHttpClient {
                responses: vec![
                    Err(anyhow!("Network error")),
                    Err(anyhow!("Network error")),
                    Err(anyhow!("Network error")),
                    Err(anyhow!("Network error")),
                    Err(anyhow!("Network error")),
                    Err(anyhow!("Network error")),
                    Err(anyhow!("Network error")),
                    Err(anyhow!("Network error")),
                    Err(anyhow!("Network error")),
                    Err(anyhow!("Network error")),
                ],
                call_count: std::cell::RefCell::new(0),
            }))
        };

        let attestation_key = Some(AttestationKey {
            registration: Registration {
                url: "http://test.example.com/register".to_string(),
                cert: String::new(),
                uuid: "test-uuid-123".to_string(),
            },
        });

        let result = attestation_key_handle_with_deps(
            &attestation_key,
            &generator,
            http_client_factory,
            &filesystem,
        );

        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("Network error"));
        assert!(filesystem.written.borrow().is_empty());
    }

    #[test]
    fn test_attestation_key_handle_filesystem_write_fails() {
        let generator = MockAttestationKeyGenerator {
            response: Ok("mock_attestation_key".to_string()),
        };
        let filesystem = MockFileSystem {
            write_result: Err(anyhow!("Permission denied")),
            written: std::cell::RefCell::new(Vec::new()),
        };
        let http_client_factory = move |_cert: &str| -> Result<Box<dyn HttpClient>> {
            Ok(Box::new(MockHttpClient {
                responses: vec![Ok(200)],
                call_count: std::cell::RefCell::new(0),
            }))
        };

        let attestation_key = Some(AttestationKey {
            registration: Registration {
                url: "http://test.example.com/register".to_string(),
                cert: String::new(),
                uuid: "test-uuid-123".to_string(),
            },
        });

        let result = attestation_key_handle_with_deps(
            &attestation_key,
            &generator,
            http_client_factory,
            &filesystem,
        );

        assert!(result.is_err());
        assert_eq!(result.unwrap_err().to_string(), "Permission denied");
    }

    #[test]
    fn test_cli_version_matches_cargo() {
        use clap::CommandFactory;
        let cmd = Cli::command();
        assert_eq!(cmd.get_version().unwrap(), env!("CARGO_PKG_VERSION"));
    }

    #[test]
    fn test_prepare_initdata_json_input() {
        let stored = prepare_initdata(r#"{"foo":"bar"}"#).unwrap();
        assert_eq!(
            stored,
            "version = \"0.1.0\"\nalgorithm = \"sha256\"\n\n[data]\nfoo = \"bar\"\n"
        );
    }

    #[test]
    fn test_prepare_initdata_stored_toml_verbatim() {
        // Keys deliberately in non-sorted order with irregular
        // spacing: a re-serializing implementation would reorder or
        // normalize them and fail this test.
        let stored =
            "version = \"0.1.0\"\nalgorithm = \"sha256\"\n\n[data]\nzzz = \"1\"\n  aaa = \"2\"\n";
        assert_eq!(prepare_initdata(stored).unwrap(), stored);
    }

    #[test]
    fn test_prepare_initdata_preserves_envelope_fields() {
        let stored = "version = \"9.9.9\"\nalgorithm = \"sha512\"\n\n[data]\nfoo = \"bar\"\n";
        assert_eq!(prepare_initdata(stored).unwrap(), stored);
    }

    #[test]
    fn test_prepare_initdata_bare_toml_rejected() {
        assert!(prepare_initdata(r#"foo = "bar""#).is_err());
    }

    #[test]
    fn test_prepare_initdata_non_string_json_rejected() {
        assert!(prepare_initdata(r#"{"n":5}"#).is_err());
    }

    #[test]
    fn test_prepare_initdata_invalid() {
        assert!(prepare_initdata("not an initdata config").is_err());
    }

    #[test]
    fn test_initdata_roundtrip_fixpoint() {
        let stored = prepare_initdata(r#"{"foo":"bar"}"#).unwrap();
        assert_eq!(prepare_initdata(&stored).unwrap(), stored);
    }

    #[test]
    fn test_build_initdata_wraps_json_input() {
        let mut config = make_offline_config();
        config.initdata = Some(r#"{"foo":"bar"}"#.to_string());
        assert_eq!(
            build_initdata(&config).unwrap(),
            Some(
                "version = \"0.1.0\"\nalgorithm = \"sha256\"\n\n[data]\nfoo = \"bar\"\n"
                    .to_string()
            )
        );
    }

    #[test]
    fn test_build_initdata_none_when_absent() {
        let config = make_offline_config();
        assert_eq!(build_initdata(&config).unwrap(), None);
    }

    #[test]
    fn test_build_initdata_stored_toml_verbatim() {
        // Regression test: a stored TOML envelope taken verbatim from
        // `clevis luks list` must pass through the offline path
        // unchanged (byte-for-byte), exactly like the online path,
        // so the initdata digest measured in the TEE still matches.
        let stored =
            "version = \"0.1.0\"\nalgorithm = \"sha256\"\n\n[data]\nzzz = \"1\"\n  aaa = \"2\"\n";
        let mut config = make_offline_config();
        config.initdata = Some(stored.to_string());
        assert_eq!(build_initdata(&config).unwrap(), Some(stored.to_string()));
    }

    #[test]
    fn test_encrypt_offline_stores_initdata_verbatim_in_header() {
        let stored = "version = \"9.9.9\"\nalgorithm = \"sha512\"\n\n[data]\nfoo = \"bar\"\n";
        let mut config = make_offline_config();
        config.initdata = Some(stored.to_string());

        let (jwe_token, _) = encrypt_offline_core(&config, b"passphrase").unwrap();

        let hdr = josekit::jwt::decode_header(&jwe_token).unwrap();
        let clevis: ClevisHeader =
            serde_json::from_value(hdr.claim("clevis").unwrap().clone()).unwrap();
        assert_eq!(clevis.trustee.initdata, Some(stored.to_string()));
    }

    #[test]
    fn test_build_initdata_rejects_invalid_input() {
        let mut config = make_offline_config();
        config.initdata = Some("not an initdata config".to_string());
        assert!(build_initdata(&config).is_err());
    }

    #[test]
    fn test_generate_local_jwk_produces_valid_key() {
        let (jwk, key) = generate_local_jwk().unwrap();

        assert_eq!(key.key_type, "oct");
        assert!(!key.key.is_empty());

        assert_eq!(key.key.len(), 32);
        assert!(key.key.chars().all(|c| c.is_ascii_hexdigit()));

        assert_eq!(jwk.key_type(), "oct");
    }

    #[test]
    fn test_generate_local_jwk_produces_unique_keys() {
        let (_, key1) = generate_local_jwk().unwrap();
        let (_, key2) = generate_local_jwk().unwrap();

        assert_ne!(key1.key, key2.key);
    }

    fn make_offline_config() -> Config {
        Config {
            servers: vec![Server {
                url: "http://kbs.example.com".to_string(),
                cert: String::new(),
            }],
            path: "test/key/path".to_string(),
            initdata: None,
            num_retries: None,
            attestation_key: None,
            offline: true,
            offline_key_path: Some("/tmp/test_key.json".to_string()),
        }
    }

    #[test]
    fn test_encrypt_offline_produces_valid_jwe() {
        let config = make_offline_config();
        let plaintext = b"my-secret-luks-passphrase";

        let (jwe_token, key_json) = encrypt_offline_core(&config, plaintext).unwrap();

        let hdr = josekit::jwt::decode_header(&jwe_token).unwrap();
        let clevis = hdr.claim("clevis").unwrap();
        let clevis: ClevisHeader = serde_json::from_value(clevis.clone()).unwrap();
        assert_eq!(clevis.pin, "trustee");
        assert_eq!(clevis.trustee.servers.len(), 1);
        assert_eq!(clevis.trustee.servers[0].url, "http://kbs.example.com");
        assert_eq!(clevis.trustee.path, "test/key/path");

        let key: Key = serde_json::from_str(&key_json).unwrap();
        assert_eq!(key.key_type, "oct");

        // Simulate the decrypt path: set_key_value(&key.key) matches fetch_and_prepare_jwk
        let mut jwk = Jwk::new("oct");
        jwk.set_key_value(&key.key);
        jwk.set_key_operations(vec!["encrypt", "decrypt"]);
        let decrypter = Dir.decrypter_from_jwk(&jwk).unwrap();
        let (payload, _) = josekit::jwe::deserialize_compact(&jwe_token, &decrypter).unwrap();
        assert_eq!(payload, plaintext);
    }

    #[test]
    fn test_encrypt_offline_config_from_json() {
        let json = r#"{"servers":[{"url":"http://kbs.example.com","cert":""}],"path":"test/key/path","offline":true,"offline_key_path":"/tmp/key.json"}"#;
        let config: Config = serde_json::from_str(json).unwrap();
        assert!(config.offline);
        assert_eq!(config.offline_key_path.as_deref(), Some("/tmp/key.json"));

        let (jwe_token, _) = encrypt_offline_core(&config, b"passphrase").unwrap();
        let hdr = josekit::jwt::decode_header(&jwe_token).unwrap();
        let clevis = hdr.claim("clevis").unwrap();
        let clevis: ClevisHeader = serde_json::from_value(clevis.clone()).unwrap();
        assert_eq!(clevis.pin, "trustee");
    }

    #[test]
    fn test_offline_defaults_to_false() {
        let json =
            r#"{"servers":[{"url":"http://kbs.example.com","cert":""}],"path":"test/key/path"}"#;
        let config: Config = serde_json::from_str(json).unwrap();
        assert!(!config.offline);
        assert!(config.offline_key_path.is_none());
    }

    #[test]
    fn test_encrypt_offline_invalid_config() {
        let result: std::result::Result<Config, _> = serde_json::from_str("not-valid-json");
        assert!(result.is_err());
    }

    #[test]
    fn test_encrypt_offline_writes_key_to_file() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join("offline_key.json");
        let config = Config {
            servers: vec![Server {
                url: "http://kbs.example.com".to_string(),
                cert: String::new(),
            }],
            path: "test/key/path".to_string(),
            initdata: None,
            num_retries: None,
            attestation_key: None,
            offline: true,
            offline_key_path: Some(key_path.to_str().unwrap().to_string()),
        };

        let result = encrypt_offline(&config, b"my-passphrase");
        assert!(result.is_ok());

        let metadata = fs::metadata(&key_path).unwrap();
        assert_eq!(metadata.permissions().mode() & 0o777, 0o600);

        let written = fs::read_to_string(&key_path).unwrap();
        let key: Key = serde_json::from_str(&written).unwrap();
        assert_eq!(key.key_type, "oct");
    }

    #[test]
    fn test_encrypt_offline_refuses_overwrite() {
        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join("existing_key.json");
        fs::write(&key_path, "old-key").unwrap();

        let config = Config {
            servers: vec![Server {
                url: "http://kbs.example.com".to_string(),
                cert: String::new(),
            }],
            path: "test/key/path".to_string(),
            initdata: None,
            num_retries: None,
            attestation_key: None,
            offline: true,
            offline_key_path: Some(key_path.to_str().unwrap().to_string()),
        };

        let result = encrypt_offline(&config, b"my-passphrase");
        assert!(result.is_err());

        let content = fs::read_to_string(&key_path).unwrap();
        assert_eq!(content, "old-key");
    }

    #[test]
    fn test_encrypt_offline_missing_key_path() {
        let config = Config {
            servers: vec![Server {
                url: "http://kbs.example.com".to_string(),
                cert: String::new(),
            }],
            path: "test/key/path".to_string(),
            initdata: None,
            num_retries: None,
            attestation_key: None,
            offline: true,
            offline_key_path: None,
        };

        let result = encrypt_offline(&config, b"my-passphrase");
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("offline_key_path is required")
        );
    }

    #[test]
    fn test_offline_mode_allowed_with_explicit_enable() {
        assert!(offline_mode_allowed(Some("1")).is_ok());
    }

    #[test]
    fn test_offline_mode_rejected_without_env_var() {
        let err = offline_mode_allowed(None).unwrap_err().to_string();
        assert!(err.contains(OFFLINE_ENV_VAR));
    }

    #[test]
    fn test_offline_mode_rejected_ambiguous_values() {
        assert!(offline_mode_allowed(Some("")).is_err());
        assert!(offline_mode_allowed(Some("0")).is_err());
        assert!(offline_mode_allowed(Some("true")).is_err());
        assert!(offline_mode_allowed(Some("yes")).is_err());
        assert!(offline_mode_allowed(Some("1 ")).is_err());
    }

    #[test]
    fn test_validate_offline_config_rejects_attestation_key() {
        let mut config = make_offline_config();
        config.attestation_key = Some(AttestationKey {
            registration: Registration {
                url: "https://as.example.com".to_string(),
                cert: String::new(),
                uuid: "00000000-0000-0000-0000-000000000000".to_string(),
            },
        });

        let result = validate_offline_config(&config);
        assert!(result.is_err());
        let msg = result.unwrap_err().to_string();
        assert!(msg.contains("attestation_key"));
        assert!(msg.contains("target guest"));
    }

    #[test]
    fn test_validate_online_config_rejects_offline_key_path() {
        let mut config = make_offline_config();
        config.offline = false;
        // offline_key_path is still set by make_offline_config.

        let result = validate_online_config(&config);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("offline_key_path"));
    }

    #[test]
    fn test_validate_online_config_ok_without_offline_fields() {
        let mut config = make_offline_config();
        config.offline = false;
        config.offline_key_path = None;

        assert!(validate_online_config(&config).is_ok());
    }

    #[test]
    fn test_validate_offline_config_empty_servers() {
        let config = Config {
            servers: vec![],
            path: "test/key/path".to_string(),
            initdata: None,
            num_retries: None,
            attestation_key: None,
            offline: true,
            offline_key_path: Some("/tmp/key.json".to_string()),
        };

        let result = validate_offline_config(&config);
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("servers list must not be empty")
        );
    }

    #[test]
    fn test_validate_offline_config_empty_url() {
        let config = Config {
            servers: vec![Server {
                url: String::new(),
                cert: String::new(),
            }],
            path: "test/key/path".to_string(),
            initdata: None,
            num_retries: None,
            attestation_key: None,
            offline: true,
            offline_key_path: Some("/tmp/key.json".to_string()),
        };

        let result = validate_offline_config(&config);
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("url must not be empty")
        );
    }

    #[test]
    fn test_validate_offline_config_invalid_path() {
        let config = Config {
            servers: vec![Server {
                url: "http://kbs.example.com".to_string(),
                cert: String::new(),
            }],
            path: "only-two/segments".to_string(),
            initdata: None,
            num_retries: None,
            attestation_key: None,
            offline: true,
            offline_key_path: Some("/tmp/key.json".to_string()),
        };

        let result = validate_offline_config(&config);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("repo/type/tag"));
    }

    #[test]
    fn test_validate_offline_config_path_segment_with_space() {
        let mut config = make_offline_config();
        config.path = "default/luks/a b".to_string();

        let result = validate_offline_config(&config);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("charset"));
    }

    #[test]
    fn test_validate_offline_config_path_dotdot_segment() {
        let mut config = make_offline_config();
        config.path = "default/../x".to_string();

        let result = validate_offline_config(&config);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("charset"));
    }

    #[test]
    fn test_validate_offline_config_path_with_query_string() {
        let mut config = make_offline_config();
        config.path = "a/b/c?x=1".to_string();

        let result = validate_offline_config(&config);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("charset"));
    }

    #[test]
    fn test_validate_offline_config_path_leading_dot_segment() {
        let mut config = make_offline_config();
        config.path = ".default/luks/tag".to_string();

        let result = validate_offline_config(&config);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("charset"));
    }

    #[test]
    fn test_validate_offline_config_path_valid_charset() {
        let mut config = make_offline_config();
        config.path = "Kbs_Repo.1/luks-v2/tag.v2".to_string();

        assert_eq!(
            validate_offline_config(&config).unwrap(),
            "/tmp/test_key.json"
        );
    }

    #[test]
    fn test_validate_offline_config_url_without_scheme() {
        let mut config = make_offline_config();
        config.servers[0].url = "kbs.example.com:8080".to_string();

        let result = validate_offline_config(&config);
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("http or https scheme")
        );
    }

    #[test]
    fn test_validate_offline_config_url_bad_scheme() {
        let mut config = make_offline_config();
        config.servers[0].url = "ftp://kbs.example.com".to_string();

        let result = validate_offline_config(&config);
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("http or https scheme")
        );
    }

    #[test]
    fn test_validate_offline_config_valid_https_url_with_port() {
        let mut config = make_offline_config();
        config.servers[0].url = "https://kbs.example.com:8080".to_string();

        assert!(validate_offline_config(&config).is_ok());
    }

    #[test]
    fn test_validate_offline_config_cert_not_pem() {
        let mut config = make_offline_config();
        config.servers[0].cert = "not a pem".to_string();

        let result = validate_offline_config(&config);
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("not a valid PEM certificate")
        );
    }

    #[test]
    fn test_validate_offline_config_valid_cert_pem() {
        // Self-signed ECDSA certificate (CN=clevis-pin-trustee-test),
        // generated with openssl; Certificate::from_pem accepts the
        // certificate without the private key.
        const TEST_CERT_PEM: &str = "-----BEGIN CERTIFICATE-----
MIIBeTCCASCgAwIBAgIUX8R5WDoogM7jeaFLazJv80+6Zs4wCgYIKoZIzj0EAwIw
IjEgMB4GA1UEAwwXY2xldmlzLXBpbi10cnVzdGVlLXRlc3QwIBcNMjYxMjExMTAx
NzQ4WhgPMjEyNjExMTcxMDE3NDhaMCIxIDAeBgNVBAMMF2NsZXZpcy1waW4tdHJ1
c3RlZS10ZXN0MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE1lyj8uxdOhXBW7Gf
CSwStnvzk/D1XQuQNg1CRyvWQSWsRlPHyLeUfUKzQZwumvjBLPSHuUWfsn7U4Enm
ou6hhaMyMDAwHQYDVR0OBBYEFNOr971ECEux6JEBqEqFTUn7OBunMA8GA1UdEwEB
/wQFMAMBAf8wCgYIKoZIzj0EAwIDRwAwRAIgU/UAzLymjmVToF8YBTDAiq+LMPAN
0RR109bBlpYwOC8CIAParwW+TYEqxg0+08A4syo8UZRSA2L9miEEga98JN6Y
-----END CERTIFICATE-----
";
        let mut config = make_offline_config();
        config.servers[0].cert = TEST_CERT_PEM.to_string();

        assert!(validate_offline_config(&config).is_ok());
    }
}
