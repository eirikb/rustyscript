use std::sync::Arc;

use deno_core::{extension, Extension, OpState};

use super::ExtensionTrait;

mod options;
pub use options::WebOptions;

mod permissions;
pub(crate) use permissions::PermissionsContainer;
pub use permissions::{
    to_permissions_options, AllowlistWebPermissions, CheckedPath, DefaultWebPermissions,
    PermissionCheckError, PermissionDeniedError, PermissionsOptions, SystemsPermissionKind,
    WebPermissions,
};

/// Stub for a node op deno_net expects to find
/// We return None to show no cert available
#[deno_core::op2]
#[serde]
pub fn op_tls_peer_certificate(
    #[smi] _rid: u32,
    _detailed: bool,
) -> Option<deno_core::serde_json::Value> {
    None
}

/// `WebOptions::raw_net`, for `op_check_client_proxy`
struct RawNet(bool);

/// Only an HTTP proxy is reached the way `fetch` reaches a server, with the address held against
/// the permissions. A SOCKS proxy's name is looked up unchecked, and `tcp`, `unix` and `vsock`
/// proxies are connections of the script's own, which it may not have without `raw_net`.
#[deno_core::op2(fast)]
fn op_check_client_proxy(
    state: &mut OpState,
    #[string] transport: &str,
    #[string] url: &str,
) -> Result<(), deno_error::JsErrorBox> {
    let over_http = matches!(transport, "http" | "https")
        && deno_core::url::Url::parse(url).is_ok_and(|u| matches!(u.scheme(), "http" | "https"));
    if over_http || state.borrow::<RawNet>().0 {
        return Ok(());
    }
    Err(deno_error::JsErrorBox::new(
        "NotCapable",
        "Deno.createHttpClient() takes only an http or https proxy here",
    ))
}

extension!(
    init_fetch,
    deps = [rustyscript],
    ops = [op_check_client_proxy],
    esm_entry_point = "ext:init_fetch/init_fetch.js",
    esm = [ dir "src/ext/web", "init_fetch.js" ],
    options = { raw_net: bool },
    state = |state, config| state.put(RawNet(config.raw_net)),
);
impl ExtensionTrait<WebOptions> for init_fetch {
    fn init(options: WebOptions) -> Extension {
        init_fetch::init(options.raw_net)
    }
}
impl ExtensionTrait<WebOptions> for deno_fetch::deno_fetch {
    fn init(options: WebOptions) -> Extension {
        let options = deno_fetch::Options {
            user_agent: options.user_agent.clone(),
            root_cert_store_provider: options.root_cert_store_provider.clone(),
            proxy: options.proxy.clone(),
            request_builder_hook: options.request_builder_hook,
            unsafely_ignore_certificate_errors: options.unsafely_ignore_certificate_errors.clone(),
            client_cert_chain_and_key: options.client_cert_chain_and_key.clone(),
            file_fetch_handler: options.file_fetch_handler.clone(),
            client_builder_hook: options.client_builder_hook,
            resolver: options.resolver.clone(),
        };

        deno_fetch::deno_fetch::init(options)
    }
}

#[cfg(not(feature = "node_experimental"))]
extension!(
    init_net,
    deps = [rustyscript],
    ops = [op_tls_peer_certificate],
    esm_entry_point = "ext:init_net/init_net.js",
    esm = [ dir "src/ext/web", "init_net.js" ],
);

#[cfg(feature = "node_experimental")]
extension!(
    init_net,
    deps = [rustyscript],
    esm_entry_point = "ext:init_net/init_net.js",
    esm = [ dir "src/ext/web", "init_net.js" ],
);

impl ExtensionTrait<WebOptions> for init_net {
    fn init(options: WebOptions) -> Extension {
        let provider = rustls::crypto::aws_lc_rs::default_provider();
        let _ = rustls::crypto::CryptoProvider::install_default(provider); // Failure means already done for us
        init_net::init()
    }
}
impl ExtensionTrait<WebOptions> for deno_net::deno_net {
    fn init(options: WebOptions) -> Extension {
        let mut extension = deno_net::deno_net::init(
            options.root_cert_store_provider.clone(),
            options.unsafely_ignore_certificate_errors.clone(),
        );
        if !options.raw_net {
            // All but what fetch needs, so an op Deno adds later is off too
            let ops = extension.ops.iter().map(|op| match op.name {
                "op_tls_key_null" | "op_tls_key_static" => *op,
                _ => op.disable(),
            });
            extension.ops = ops.collect();
        }
        extension
    }
}

extension!(
    init_telemetry,
    deps = [rustyscript],
    esm_entry_point = "ext:init_telemetry/init_telemetry.js",
    esm = [ dir "src/ext/web", "init_telemetry.js" ],
);
impl ExtensionTrait<()> for init_telemetry {
    fn init((): ()) -> Extension {
        init_telemetry::init()
    }
}

impl ExtensionTrait<()> for deno_telemetry::deno_telemetry {
    fn init((): ()) -> Extension {
        deno_telemetry::deno_telemetry::init()
    }
}

extension!(
    init_web,
    deps = [rustyscript],
    esm_entry_point = "ext:init_web/init_web.js",
    esm = [ dir "src/ext/web", "init_web.js", "init_errors.js" ],
    options = {
        permissions: Arc<dyn WebPermissions>,
        deno_permissions: Option<deno_permissions::Permissions>,
    },
    state = |state, config| {
        state.put(PermissionsContainer(config.permissions.clone()));
        state.put(match config.deno_permissions {
            Some(permissions) => permissions_container(permissions),
            None => deno_permissions_from(&permissions::to_permissions_options(
                config.permissions.as_ref(),
            )),
        });
    },
);
impl ExtensionTrait<WebOptions> for init_web {
    fn init(options: WebOptions) -> Extension {
        init_web::init(options.permissions, options.deno_permissions)
    }
}

/// Options Deno cannot read give a script nothing, never everything
fn deno_permissions_from(options: &PermissionsOptions) -> deno_permissions::PermissionsContainer {
    let permissions = deno_permissions::Permissions::from_options(&*descriptor_parser(), options)
        .unwrap_or_else(|_| deno_permissions::Permissions::none_without_prompt());
    permissions_container(permissions)
}

fn descriptor_parser() -> Arc<dyn deno_permissions::PermissionDescriptorParser> {
    Arc::new(deno_permissions::RuntimePermissionDescriptorParser::new(
        sys_traits::impls::RealSys,
    ))
}

/// The permissions as Deno's checks use them. Public so a caller can test its own set.
#[must_use]
pub fn permissions_container(
    permissions: deno_permissions::Permissions,
) -> deno_permissions::PermissionsContainer {
    deno_permissions::PermissionsContainer::new(descriptor_parser(), permissions)
}

impl ExtensionTrait<WebOptions> for deno_web::deno_web {
    fn init(options: WebOptions) -> Extension {
        let mut extension = deno_web::deno_web::init(
            options.blob_store,
            options.base_url,
            false,
            options.broadcast_channel,
        );
        // Web Locks live in one list for the whole process, so a script could see, hold and steal
        // the locks of every other runtime. `navigator.locks` is not there, so nothing needs them.
        for op in extension.ops.to_mut() {
            if op.name.starts_with("op_lock_manager_") {
                *op = op.disable();
            }
        }
        extension
    }
}

impl ExtensionTrait<()> for deno_tls::deno_tls {
    fn init((): ()) -> Extension {
        deno_tls::deno_tls::init()
    }
}

pub fn extensions(options: WebOptions, is_snapshot: bool) -> Vec<Extension> {
    vec![
        deno_web::deno_web::build(options.clone(), is_snapshot),
        deno_telemetry::deno_telemetry::build((), is_snapshot),
        deno_net::deno_net::build(options.clone(), is_snapshot),
        deno_fetch::deno_fetch::build(options.clone(), is_snapshot),
        deno_tls::deno_tls::build((), is_snapshot),
        init_web::build(options.clone(), is_snapshot),
        init_telemetry::build((), is_snapshot),
        init_net::build(options.clone(), is_snapshot),
        init_fetch::build(options, is_snapshot),
    ]
}
