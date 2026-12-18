use std::{
    collections::{BTreeMap, HashSet},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use panel_adapters::{Panel, V2Node, Xboard, ppanel::Ppanel};
use proxy_config::{RemoteConfig, XboardMode};
use tokio::task::JoinHandle;

use super::{
    super::{config_source, connections::Shared},
    Binding, certificate_directory,
    ppanel::Server,
    traffic_cache,
    xbnode::Machine,
};

#[derive(Default)]
pub(crate) struct Sources {
    nodes: Vec<Binding>,
    machines: Vec<Machine>,
    ppanel_servers: Vec<Server>,
}

pub(super) struct NodeSource {
    config: PathBuf,
    name: String,
    url: String,
    proxy: Option<reqwest::Proxy>,
    max_staleness: Duration,
}

impl NodeSource {
    fn new(
        config: &Path,
        name: String,
        url: String,
        proxy: Option<reqwest::Proxy>,
        max_user_staleness: Option<&str>,
    ) -> Result<Self> {
        Ok(Self {
            config: config.to_owned(),
            name,
            url,
            proxy,
            max_staleness: max_user_staleness.map_or(
                Ok(Duration::from_secs(30 * 60)),
                proxy_config::parse_duration,
            )?,
        })
    }

    pub(super) fn binding(&self, id: u64, adapter: Arc<dyn Panel>) -> Binding {
        self.scoped_binding(&id.to_string(), id, adapter)
    }

    pub(super) fn scoped_binding(&self, scope: &str, id: u64, adapter: Arc<dyn Panel>) -> Binding {
        let name = format!("{}/{scope}", self.name);
        Binding {
            traffic_cache: traffic_cache(&self.config, &name, &self.url),
            certificate_dir: certificate_directory(&self.config, &name, &self.url),
            acme_scope: self.state_directory("acme"),
            geo_cache: config_source::cache_directory(&self.config, "geodata", "remote", &name),
            name,
            proxy: self.proxy.clone(),
            adapter,
            id,
            max_staleness: self.max_staleness,
            admission: None,
            applied: None,
        }
    }

    pub(super) fn state_directory(&self, category: &str) -> PathBuf {
        super::node_directory(&self.config, &self.name, &self.url, category)
    }

    pub(super) fn certificate_directory(&self, slot: &str) -> PathBuf {
        certificate_directory(&self.config, &format!("{}/{slot}", self.name), &self.url)
    }

    pub(super) fn config_path(&self) -> &Path {
        &self.config
    }

    pub(super) fn name(&self) -> &str {
        &self.name
    }
}

impl Sources {
    pub(crate) fn prepare(
        bindings: BTreeMap<String, RemoteConfig>,
        path: &Path,
        proxy: Option<reqwest::Proxy>,
    ) -> Result<Self> {
        let mut sources = Self::default();
        let mut machines = HashSet::new();
        let mut ppanel_servers = HashSet::new();
        let directory = path.parent().unwrap_or_else(|| Path::new("."));
        for (name, binding) in bindings {
            let field = format!("remote_configs.{name}");
            match binding {
                RemoteConfig::V2node(mut binding) => {
                    for files in binding.tls_certificates.values_mut() {
                        files.certificate_file = directory.join(&files.certificate_file);
                        files.private_key_file = directory.join(&files.private_key_file);
                    }
                    let token = binding
                        .token
                        .read(directory)
                        .with_context(|| format!("{field}.token"))?;
                    let panel = Arc::new(
                        V2Node::new(
                            &binding.url,
                            token,
                            proxy.clone(),
                            binding.tls_certificates,
                            binding.trusted_proxies,
                        )
                        .with_context(|| format!("{field}.url"))?,
                    );
                    let source = NodeSource::new(
                        path,
                        format!("v2node/{name}"),
                        panel.origin(),
                        proxy.clone(),
                        binding.max_user_staleness.as_deref(),
                    )
                    .with_context(|| format!("{field}.max_user_staleness"))?;
                    for id in binding.node_ids {
                        sources.nodes.push(source.binding(id, panel.clone()));
                    }
                }
                RemoteConfig::Ppanel(mut binding) => {
                    let secret = binding
                        .secret_key
                        .read(directory)
                        .with_context(|| format!("{field}.secret_key"))?;
                    for files in binding.tls_certificates.values_mut() {
                        files.certificate_file = directory.join(&files.certificate_file);
                        files.private_key_file = directory.join(&files.private_key_file);
                    }
                    let panel = Arc::new(
                        Ppanel::new(
                            &binding.url,
                            secret,
                            proxy.clone(),
                            binding.tls_certificates,
                        )
                        .with_context(|| format!("{field}.url"))?,
                    );
                    for id in binding.server_ids {
                        ensure!(
                            ppanel_servers.insert((panel.url().to_owned(), id)),
                            "{field} duplicates a PPanel server binding"
                        );
                        let source = NodeSource::new(
                            path,
                            format!("ppanel/{name}/{id}"),
                            panel.url().to_owned(),
                            proxy.clone(),
                            binding.max_user_staleness.as_deref(),
                        )
                        .with_context(|| format!("{field}.max_user_staleness"))?;
                        sources
                            .ppanel_servers
                            .push(Server::new(panel.clone(), source, id));
                    }
                }
                RemoteConfig::Xbnode(XboardMode::Machine(mut binding)) => {
                    let token = binding
                        .token
                        .read(directory)
                        .with_context(|| format!("{field}.token"))?;
                    for certificate in binding.tls_certificates.values_mut() {
                        certificate.certificate_file =
                            directory.join(&certificate.certificate_file);
                        certificate.private_key_file =
                            directory.join(&certificate.private_key_file);
                    }
                    let panel = Arc::new(
                        Xboard::new(
                            &binding.url,
                            binding.machine_id,
                            token,
                            binding.tls_certificates,
                            proxy.clone(),
                        )
                        .with_context(|| format!("{field}.url"))?,
                    );
                    ensure!(
                        machines.insert((panel.url().to_owned(), binding.machine_id)),
                        "{field} duplicates an Xboard machine binding"
                    );
                    let source = NodeSource::new(
                        path,
                        format!("xbnode/{name}/{}", binding.machine_id),
                        panel.url().to_owned(),
                        proxy.clone(),
                        binding.max_user_staleness.as_deref(),
                    )
                    .with_context(|| format!("{field}.max_user_staleness"))?;
                    sources.machines.push(Machine::new(panel, source));
                }
            }
        }
        Ok(sources)
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.nodes.is_empty() && self.machines.is_empty() && self.ppanel_servers.is_empty()
    }

    pub(crate) fn start(self, shared: &Arc<Shared>) -> Vec<JoinHandle<()>> {
        let mut tasks =
            Vec::with_capacity(self.nodes.len() + self.machines.len() + self.ppanel_servers.len());
        for binding in self.nodes {
            tasks.push(tokio::spawn(super::run(
                binding,
                shared.clone(),
                shared.shutdown.child_token(),
                None,
            )));
        }
        for machine in self.machines {
            tasks.push(tokio::spawn(machine.run(shared.clone())));
        }
        for server in self.ppanel_servers {
            tasks.push(tokio::spawn(server.run(shared.clone())));
        }
        tasks
    }
}
