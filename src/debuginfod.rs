use std::collections::{HashMap, VecDeque};
use std::io::{self, Read};
use std::path::Path;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use anyhow::{ensure, Context, Result};
use reqwest::blocking::{Client, Response};
use reqwest::{header::RANGE, Method, StatusCode, Url};
use tempfile::{NamedTempFile, TempPath};

use crate::{cli::Args, elf, progress::Progress};

pub struct Server {
    client: Client,
    bases: Vec<Url>,
    probe_timeout: Duration,
    cache: Mutex<HashMap<String, Arc<Mutex<Cached>>>>,
    artifacts: Mutex<ArtifactCache>,
}

#[derive(Default)]
struct Cached {
    probe: Option<Lookup<()>>,
    fetch: Option<Lookup<Weak<Artifact>>>,
}

pub struct Artifact {
    pub path: TempPath,
    bytes: u64,
}

#[derive(Default)]
struct ArtifactCache {
    files: VecDeque<Arc<Artifact>>,
    bytes: u64,
}

impl ArtifactCache {
    fn retain(&mut self, file: &Arc<Artifact>) {
        const MAX_BYTES: u64 = 512 * 1024 * 1024;
        const MAX_FILES: usize = 256;
        if file.bytes > MAX_BYTES {
            return;
        }
        self.bytes += file.bytes;
        self.files.push_back(file.clone());
        while self.bytes > MAX_BYTES || self.files.len() > MAX_FILES {
            self.bytes -= self.files.pop_front().expect("nonempty cache").bytes;
        }
    }
}

#[derive(Clone)]
pub enum Lookup<T> {
    Found { url: String, value: T },
    Missing,
    Failed(Arc<str>),
}

impl<T> Lookup<T> {
    fn availability(&self) -> Lookup<()> {
        match self {
            Self::Found { url, .. } => Lookup::Found {
                url: url.clone(),
                value: (),
            },
            Self::Missing => Lookup::Missing,
            Self::Failed(error) => Lookup::Failed(error.clone()),
        }
    }
}

impl Server {
    pub fn new(args: &Args) -> Result<Self> {
        let mut urls = args.debuginfod_urls.clone();
        if urls.is_empty() {
            if let Ok(configured) = std::env::var("DEBUGINFOD_URLS") {
                urls.extend(configured.split_whitespace().map(str::to_owned));
            }
        }
        if urls.is_empty() {
            urls.extend(
                [
                    "https://debuginfod.elfutils.org/",
                    "https://debuginfod.ubuntu.com/",
                    "https://debuginfod.fedoraproject.org/",
                    "https://debuginfod.debian.net/",
                ]
                .into_iter()
                .map(str::to_owned),
            );
        }

        let mut bases = Vec::with_capacity(urls.len());
        for (index, value) in urls.into_iter().enumerate() {
            let number = index + 1;
            let base = Url::parse(&value)
                .with_context(|| format!("invalid debuginfod URL at position {number}"))?;
            ensure!(
                matches!(base.scheme(), "http" | "https")
                    && base.host_str().is_some()
                    && base.query().is_none()
                    && base.fragment().is_none(),
                "invalid debuginfod base URL at position {number}"
            );
            if !bases.contains(&base) {
                bases.push(base);
            }
        }
        let timeout = Duration::from_secs(args.remote_timeout);
        let client = Client::builder()
            .connect_timeout(timeout.min(Duration::from_secs(5)))
            .timeout(timeout)
            .build()?;
        Ok(Self {
            client,
            bases,
            probe_timeout: timeout.min(Duration::from_secs(5)),
            cache: Mutex::default(),
            artifacts: Mutex::default(),
        })
    }

    pub fn probe(&self, id: &str, progress: &Progress) -> Lookup<()> {
        let entry = self.entry(id);
        let mut cached = entry.lock().unwrap();
        if let Some(transfer @ (Lookup::Found { .. } | Lookup::Missing)) = &cached.fetch {
            return transfer.availability();
        }
        cached
            .probe
            .get_or_insert_with(|| {
                self.lookup(id, None, |url| {
                    let response = self.send(Method::HEAD, url, false, progress)?;
                    let status = if matches!(
                        response.status(),
                        StatusCode::METHOD_NOT_ALLOWED | StatusCode::NOT_IMPLEMENTED
                    ) {
                        self.send(Method::GET, url, true, progress)?.status()
                    } else {
                        response.status()
                    };

                    Ok(match status {
                        StatusCode::OK | StatusCode::PARTIAL_CONTENT => Attempt::Found(()),
                        _ => Attempt::Rejected(status),
                    })
                })
            })
            .clone()
    }

    pub fn fetch(&self, id: &str, staging: &Path, progress: &Progress) -> Lookup<Arc<Artifact>> {
        let entry = self.entry(id);
        let mut cached = entry.lock().unwrap();
        match &cached.fetch {
            Some(Lookup::Found { url, value }) => {
                if let Some(value) = value.upgrade() {
                    return Lookup::Found {
                        url: url.clone(),
                        value,
                    };
                }
            }
            Some(Lookup::Missing) => return Lookup::Missing,
            Some(Lookup::Failed(error)) => return Lookup::Failed(error.clone()),
            None => {}
        }
        if matches!(cached.probe, Some(Lookup::Missing)) {
            return Lookup::Missing;
        }
        let preferred = match (&cached.fetch, &cached.probe) {
            (Some(Lookup::Found { url, .. }), _) | (_, Some(Lookup::Found { url, .. })) => {
                Some(url.as_str())
            }
            _ => None,
        };
        let result = self.lookup(id, preferred, |url| {
            let mut response = self.send(Method::GET, url, false, progress)?;
            if response.status() != StatusCode::OK {
                return Ok(Attempt::Rejected(response.status()));
            }
            let expected = response.content_length();
            let mut file = NamedTempFile::new_in(staging).context("create staging file")?;
            let bytes = io::copy(&mut Metered(&mut response, progress), file.as_file_mut())
                .context("receive debug symbols")?;
            ensure!(
                expected.is_none_or(|expected| expected == bytes),
                "incomplete response: received {bytes} B"
            );
            let actual =
                elf::build_id(file.path()).context("validate downloaded ELF debug file")?;
            ensure!(
                actual.as_deref() == Some(id),
                "downloaded ELF build ID mismatch (expected {id}, got {actual:?})"
            );
            Ok(Attempt::Found(Arc::new(Artifact {
                path: file.into_temp_path(),
                bytes,
            })))
        });
        cached.fetch = Some(match &result {
            Lookup::Found { url, value } => {
                self.artifacts.lock().unwrap().retain(value);
                Lookup::Found {
                    url: url.clone(),
                    value: Arc::downgrade(value),
                }
            }
            Lookup::Missing => Lookup::Missing,
            Lookup::Failed(error) => Lookup::Failed(error.clone()),
        });
        result
    }

    pub fn cached_availability(&self, id: &str) -> Option<Lookup<()>> {
        let entry = self.entry(id);
        let cached = entry.lock().unwrap();
        cached
            .fetch
            .as_ref()
            .map(Lookup::availability)
            .or_else(|| cached.probe.clone())
    }

    fn entry(&self, id: &str) -> Arc<Mutex<Cached>> {
        let mut cache = self.cache.lock().unwrap();
        if let Some(entry) = cache.get(id) {
            return entry.clone();
        }
        let entry = Arc::new(Mutex::default());
        cache.insert(id.to_owned(), entry.clone());
        entry
    }

    fn lookup<T>(
        &self,
        id: &str,
        preferred: Option<&str>,
        mut request: impl FnMut(&Url) -> Result<Attempt<T>>,
    ) -> Lookup<T> {
        let mut urls: Vec<_> = self
            .bases
            .iter()
            .cloned()
            .map(|mut url| {
                url.path_segments_mut()
                    .expect("validated HTTP base")
                    .pop_if_empty()
                    .extend(["buildid", id, "debuginfo"]);
                url
            })
            .collect();
        if let Some(preferred) = preferred {
            if let Some(index) = urls
                .iter()
                .position(|url| public_url(url).as_str() == preferred)
            {
                urls.swap(0, index);
            }
        }
        let mut errors = Vec::new();
        for url in urls {
            for retry in 0..=2 {
                let (error, transient) = match request(&url) {
                    Ok(Attempt::Found(value)) => {
                        return Lookup::Found {
                            url: public_url(&url).into(),
                            value,
                        };
                    }
                    Ok(Attempt::Rejected(StatusCode::NOT_FOUND | StatusCode::GONE)) => break,
                    Ok(Attempt::Rejected(status)) => (format!("HTTP {status}"), retryable(status)),
                    Err(error) => {
                        let transient = error.chain().any(|cause| {
                            cause
                                .downcast_ref::<reqwest::Error>()
                                .is_some_and(|e| e.is_connect() || e.is_timeout() || e.is_body())
                                || cause.downcast_ref::<io::Error>().is_some_and(|e| {
                                    matches!(
                                        e.kind(),
                                        io::ErrorKind::UnexpectedEof
                                            | io::ErrorKind::TimedOut
                                            | io::ErrorKind::ConnectionReset
                                    )
                                })
                        });
                        (format!("{error:#}"), transient)
                    }
                };
                if !transient || retry == 2 {
                    errors.push(format!("{}: {error}", public_url(&url)));
                    break;
                }
                std::thread::sleep(Duration::from_millis(100 << retry));
            }
        }
        if errors.is_empty() {
            Lookup::Missing
        } else {
            Lookup::Failed(errors.join("; ").into())
        }
    }

    fn send(
        &self,
        method: Method,
        url: &Url,
        range: bool,
        progress: &Progress,
    ) -> Result<Response> {
        ensure!(!progress.cancelled.load(Relaxed), "scan cancelled");

        let probe = method == Method::HEAD || range;
        let mut request = self.client.request(method, url.clone());
        if probe {
            request = request.timeout(self.probe_timeout);
        }
        if range {
            request = request.header(RANGE, "bytes=0-0");
        }
        progress.requests.fetch_add(1, Relaxed);
        Ok(request.send().map_err(reqwest::Error::without_url)?)
    }
}

fn retryable(status: StatusCode) -> bool {
    matches!(status.as_u16(), 408 | 429 | 500 | 502 | 503 | 504)
}

enum Attempt<T> {
    Found(T),
    Rejected(StatusCode),
}

fn public_url(url: &Url) -> Url {
    let mut url = url.clone();
    let _ = url.set_password(None);
    let _ = url.set_username("");
    url
}

struct Metered<'a>(&'a mut Response, &'a Progress);

impl Read for Metered<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let bytes = self.0.read(buf)?;
        self.1.downloaded_bytes.fetch_add(bytes as u64, Relaxed);
        Ok(bytes)
    }
}
