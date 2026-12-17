//! HTTP API, Prometheus endpoint and the embedded dashboard.

use crate::engine::{build_jail, now, Engine};
use crate::geoip::Geo;
use axum::extract::{Path, Query, Request, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::sse::{Event as Sse, KeepAlive, Sse as SseResp};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use oxguard_core::filter::{Filter, FilterDef, Outcome, UseDns};
use oxguard_core::ini::{ConfigDir, Ini, Options};
use oxguard_core::jail::{GeoProvider, JailConfig};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use tokio_stream::wrappers::BroadcastStream;
use tokio_stream::StreamExt;

#[derive(Clone)]
pub struct App {
    pub engine: Engine,
    pub token: Arc<String>,
    /// Whether MCP clients may ban and unban (`--mcp-write`).
    pub mcp_write: bool,
}

#[derive(Debug)]
struct ApiError(StatusCode, String);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(json!({ "error": self.1 }))).into_response()
    }
}

impl From<oxguard_core::Error> for ApiError {
    fn from(e: oxguard_core::Error) -> Self {
        use oxguard_core::Error as E;
        let code = match e {
            E::NotFound { .. } => StatusCode::NOT_FOUND,
            E::Invalid { .. } | E::Regex { .. } | E::Config(_) => StatusCode::UNPROCESSABLE_ENTITY,
            _ => StatusCode::INTERNAL_SERVER_ERROR,
        };
        ApiError(code, e.to_string())
    }
}

type ApiResult<T = Json<Value>> = Result<T, ApiError>;

fn ok() -> Json<Value> {
    Json(json!({ "ok": true }))
}

/// Compare in constant time (length leaks, content does not).
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

async fn auth(State(app): State<App>, req: Request, next: Next) -> Response {
    let given = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or("");
    if !ct_eq(given.as_bytes(), app.token.as_bytes()) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "missing or wrong API token" })),
        )
            .into_response();
    }
    next.run(req).await
}

async fn security_headers(req: Request, next: Next) -> Response {
    let mut r = next.run(req).await;
    let h = r.headers_mut();
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"),
    );
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    r
}

macro_rules! asset {
    ($path:literal, $mime:literal) => {
        (
            [
                (header::CONTENT_TYPE, $mime),
                (header::CACHE_CONTROL, "no-cache"),
            ],
            include_str!($path),
        )
    };
}

/// Build the router.
pub fn router(app: App) -> Router {
    let api = Router::new()
        .route("/status", get(status))
        .route("/jails", get(jails))
        .route("/jails/{name}", get(jail))
        .route("/jails/{name}/ban", post(ban))
        .route("/jails/{name}/unban", post(unban))
        .route("/jails/{name}/flush", post(flush))
        .route("/jails/{name}/start", post(start))
        .route("/jails/{name}/stop", post(stop))
        .route("/bans", get(bans))
        .route("/rules", get(rules))
        .route("/whois/{ip}", get(whois))
        .route("/top", get(top))
        .route("/timeseries", get(timeseries))
        .route("/history", get(history))
        .route("/events", get(events))
        .route("/config", get(config))
        .route("/config/jails", post(create_jail))
        .route("/config/jails/{name}", put(put_jail).delete(delete_jail))
        .route("/config/global", put(put_global))
        .route("/config/validate", post(validate))
        .route("/reload", post(reload))
        .route("/filters/{name}", get(filter_get))
        .route("/filters/test", post(filter_test))
        .layer(middleware::from_fn_with_state(app.clone(), auth));
    Router::new()
        .route(
            "/",
            get(|| async {
                asset!(
                    "../../../dashboard/ui/index.html",
                    "text/html; charset=utf-8"
                )
            }),
        )
        .route(
            "/assets/tokens.css",
            get(|| async { asset!("../../../design-system/tokens.css", "text/css") }),
        )
        .route(
            "/assets/components.css",
            get(|| async { asset!("../../../design-system/components.css", "text/css") }),
        )
        .route(
            "/assets/app.css",
            get(|| async { asset!("../../../dashboard/ui/app.css", "text/css") }),
        )
        .route(
            "/assets/app.js",
            get(|| async { asset!("../../../dashboard/ui/app.js", "text/javascript") }),
        )
        .route(
            "/assets/api.js",
            get(|| async { asset!("../../../dashboard/ui/api.js", "text/javascript") }),
        )
        .route(
            "/assets/table.js",
            get(|| async { asset!("../../../dashboard/ui/table.js", "text/javascript") }),
        )
        .route(
            "/assets/nav.js",
            get(|| async { asset!("../../../dashboard/ui/nav.js", "text/javascript") }),
        )
        .route(
            "/assets/palette.js",
            get(|| async { asset!("../../../dashboard/ui/palette.js", "text/javascript") }),
        )
        .route(
            "/assets/ui.js",
            get(|| async { asset!("../../../dashboard/ui/ui.js", "text/javascript") }),
        )
        .route(
            "/assets/views.js",
            get(|| async { asset!("../../../dashboard/ui/views.js", "text/javascript") }),
        )
        .route(
            "/assets/views2.js",
            get(|| async { asset!("../../../dashboard/ui/views2.js", "text/javascript") }),
        )
        .route(
            "/assets/firewall.js",
            get(|| async { asset!("../../../dashboard/ui/firewall.js", "text/javascript") }),
        )
        .route(
            "/assets/mock.js",
            get(|| async { asset!("../../../dashboard/ui/mock.js", "text/javascript") }),
        )
        .route(
            "/assets/logo.svg",
            get(|| async { asset!("../../../dashboard/ui/logo.svg", "image/svg+xml") }),
        )
        .route(
            "/assets/logo-light.svg",
            get(|| async { asset!("../../../dashboard/ui/logo-light.svg", "image/svg+xml") }),
        )
        .route(
            "/assets/favicon.svg",
            get(|| async { asset!("../../../dashboard/ui/favicon.svg", "image/svg+xml") }),
        )
        .route(
            "/metrics",
            get(metrics).layer(middleware::from_fn_with_state(app.clone(), auth)),
        )
        .route(
            "/mcp",
            post(crate::mcp::post)
                .get(|| async { StatusCode::METHOD_NOT_ALLOWED })
                .layer(middleware::from_fn_with_state(app.clone(), auth)),
        )
        .nest("/api/v1", api)
        .layer(middleware::from_fn(security_headers))
        .with_state(app)
}

async fn status(State(a): State<App>) -> Json<Value> {
    Json(a.engine.status())
}

async fn jails(State(a): State<App>) -> Json<Value> {
    Json(Value::Array(
        a.engine
            .jails()
            .iter()
            .map(|j| a.engine.jail_json(j, false))
            .collect(),
    ))
}

async fn jail(State(a): State<App>, Path(n): Path<String>) -> ApiResult {
    let j = a.engine.jail(&n)?;
    let mut v = a.engine.jail_json(&j, true);
    add_country(a.engine.geo(), &mut v["banned"]);
    Ok(Json(v))
}

/// Add `country` (two-letter code or null) to every row that has an `ip`.
pub(crate) fn add_country(geo: &Geo, rows: &mut Value) {
    for row in rows.as_array_mut().into_iter().flatten() {
        if let Some(ip) = row["ip"].as_str().and_then(|s| s.parse().ok()) {
            row["country"] = json!(geo.country(ip));
        }
    }
}

#[derive(Deserialize)]
struct IpBody {
    ip: String,
}

fn parse_ip(s: &str) -> Result<IpAddr, ApiError> {
    oxguard_core::net::parse_ip(s).ok_or_else(|| {
        ApiError(
            StatusCode::UNPROCESSABLE_ENTITY,
            format!("`{s}` is not an IP address"),
        )
    })
}

async fn ban(State(a): State<App>, Path(n): Path<String>, Json(b): Json<IpBody>) -> ApiResult {
    a.engine.ban_ip(&n, parse_ip(&b.ip)?).await?;
    Ok(ok())
}

async fn flush(State(a): State<App>, Path(n): Path<String>) -> ApiResult {
    let n = a.engine.flush_bans(&n).await?;
    Ok(Json(serde_json::json!({ "unbanned": n })))
}

async fn unban(State(a): State<App>, Path(n): Path<String>, Json(b): Json<IpBody>) -> ApiResult {
    a.engine.unban_ip(&n, parse_ip(&b.ip)?).await?;
    Ok(ok())
}

async fn start(State(a): State<App>, Path(n): Path<String>) -> ApiResult {
    a.engine.start_jail(&n).await?;
    Ok(ok())
}

async fn stop(State(a): State<App>, Path(n): Path<String>) -> ApiResult {
    a.engine.stop_jail(&n).await?;
    Ok(ok())
}

#[derive(Deserialize)]
struct BansQ {
    q: Option<String>,
    jail: Option<String>,
    limit: Option<usize>,
}

async fn bans(State(a): State<App>, Query(q): Query<BansQ>) -> Json<Value> {
    let v = a.engine.all_bans(
        q.q.as_deref().unwrap_or(""),
        q.jail.as_deref().unwrap_or(""),
        q.limit.unwrap_or(500).min(5000),
    );
    let mut v = serde_json::to_value(v).unwrap_or_default();
    add_country(a.engine.geo(), &mut v);
    Json(v)
}

/// The firewall commands rendered for the jails and active bans.
/// Registry data for one address. Off unless `whois = on`: the address leaves the machine.
async fn whois(State(a): State<App>, Path(ip): Path<String>) -> ApiResult {
    use crate::whois::WhoisError as W;
    let addr = oxguard_core::net::parse_ip(&ip).ok_or_else(|| {
        ApiError(
            StatusCode::BAD_REQUEST,
            format!("`{ip}` is not an IP address"),
        )
    })?;
    match a.engine.whois().lookup(addr).await {
        Ok(info) => Ok(Json(serde_json::to_value(info).unwrap_or_default())),
        Err(e) => Err(ApiError(
            match e {
                W::Disabled => StatusCode::FORBIDDEN,
                W::NotPublic => StatusCode::UNPROCESSABLE_ENTITY,
                W::RateLimited => StatusCode::TOO_MANY_REQUESTS,
                W::Failed(_) => StatusCode::BAD_GATEWAY,
            },
            e.to_string(),
        )),
    }
}

async fn rules(State(a): State<App>, Query(q): Query<BansQ>) -> Json<Value> {
    let r = a.engine.rules(
        q.jail.as_deref().unwrap_or(""),
        q.q.as_deref().unwrap_or(""),
        q.limit.unwrap_or(500).min(5000),
    );
    let mut v = serde_json::to_value(r).unwrap_or_default();
    add_country(a.engine.geo(), &mut v["rules"]);
    Json(v)
}

#[derive(Deserialize)]
struct WinQ {
    window: Option<i64>,
    limit: Option<usize>,
}

async fn top(State(a): State<App>, Query(q): Query<WinQ>) -> ApiResult {
    let r = a
        .engine
        .db()
        .await
        .top(
            now(),
            q.window.unwrap_or(3600).clamp(60, 31_536_000),
            q.limit.unwrap_or(10).min(100),
        )
        .await?;
    let mut v = serde_json::to_value(r).unwrap_or_default();
    add_country(a.engine.geo(), &mut v);
    Ok(Json(v))
}

async fn timeseries(State(a): State<App>, Query(q): Query<WinQ>) -> ApiResult {
    let window = q.window.unwrap_or(3600).clamp(60, 31_536_000);
    let step = (window / 60).max(1);
    let pts = a.engine.db().await.timeseries(now(), window, step).await?;
    Ok(Json(json!({ "step_s": step, "points": pts })))
}

#[derive(Deserialize)]
struct RangeQ {
    from: Option<i64>,
    to: Option<i64>,
    limit: Option<usize>,
}

/// The entries behind the chart: `from <= ts < to`, by default the last hour.
async fn history(State(a): State<App>, Query(q): Query<RangeQ>) -> ApiResult {
    let to = q.to.unwrap_or_else(|| now() + 1);
    let from = q.from.unwrap_or_else(|| to.saturating_sub(3600));
    let (total, rows) = a
        .engine
        .db()
        .await
        .history(from, to, q.limit.unwrap_or(5000).min(5000))
        .await?;
    let mut v = serde_json::to_value(rows).unwrap_or_default();
    add_country(a.engine.geo(), &mut v);
    Ok(Json(json!({ "total": total, "entries": v })))
}

async fn events(State(a): State<App>) -> impl IntoResponse {
    let stream = BroadcastStream::new(a.engine.subscribe())
        .filter_map(|e| e.ok())
        .map(|e| {
            Ok::<_, std::convert::Infallible>(
                Sse::default().data(serde_json::to_string(&e).unwrap_or_default()),
            )
        });
    SseResp::new(stream).keep_alive(KeepAlive::default())
}

async fn config(State(a): State<App>) -> Json<Value> {
    let cfg = a.engine.config_dir();
    let g = a.engine.global();
    let mut jails = BTreeMap::new();
    for j in a.engine.jails() {
        jails.insert(j.cfg.name.clone(), j.cfg.options.clone());
    }
    Json(json!({
        "global": {
            "loglevel": g.loglevel,
            "dbpurgeage": format!("{}", g.dbpurgeage),
            "geoip": g.geoip.as_str(),
            "whois": g.whois,
        },
        "jails": jails,
        "filters": cfg.list_names("filter.d"),
        "actions": cfg.list_names("action.d"),
    }))
}

fn valid_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 64
        && n.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        && !n.starts_with('.')
}

fn valid_key(k: &str) -> bool {
    !k.is_empty()
        && k.len() <= 64
        && k.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '?' | '=' | '/'))
}

#[derive(Deserialize)]
struct OptionsBody {
    options: BTreeMap<String, String>,
}

/// Check that `options` applied to jail `name` produce a loadable jail.
fn check_jail(
    a: &App,
    name: &str,
    options: &BTreeMap<String, String>,
) -> Result<Vec<String>, ApiError> {
    let mut o: Options = a
        .engine
        .jail(name)
        .map(|j| j.cfg.options.clone())
        .unwrap_or_default();
    for (k, v) in options {
        if !valid_key(k) {
            return Err(ApiError(
                StatusCode::UNPROCESSABLE_ENTITY,
                format!("invalid option name `{k}`"),
            ));
        }
        if v.contains('\0') {
            return Err(ApiError(
                StatusCode::UNPROCESSABLE_ENTITY,
                format!("option `{k}` contains a NUL byte"),
            ));
        }
        o.insert(k.clone(), v.clone());
    }
    let jc = JailConfig::from_options(name, o)?;
    let mut warnings = Vec::new();
    if jc.enabled && jc.logpaths.is_empty() && jc.backend == oxguard_core::jail::Backend::Polling {
        warnings.push("jail is enabled but has no logpath".to_string());
    }
    for p in &jc.logpaths {
        if crate::tail::expand_glob(p).iter().all(|f| !f.exists()) {
            warnings.push(format!("logpath {p} matches no existing file"));
        }
    }
    build_jail(a.engine.config_dir(), jc)?;
    Ok(warnings)
}

fn write_local(
    cfg: &ConfigDir,
    rel_dir: &str,
    file: &str,
    section: &str,
    options: &BTreeMap<String, String>,
) -> Result<String, ApiError> {
    let dir = cfg.root.join(rel_dir);
    let path = dir.join(file);
    let internal = |e: std::io::Error| {
        ApiError(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("{}: {e}", path.display()),
        )
    };
    std::fs::create_dir_all(&dir).map_err(internal)?;
    let mut ini = match std::fs::read_to_string(&path) {
        Ok(t) => Ini::parse(&t, &path.display().to_string())?,
        Err(_) => Ini::default(),
    };
    ini.sections
        .entry(section.to_string())
        .or_default()
        .extend(options.clone());
    let mut out = String::from("# managed by the oxguard dashboard\n");
    for (name, opts) in &ini.sections {
        out.push_str(&format!("\n[{name}]\n"));
        for (k, v) in opts {
            out.push_str(&format!("{k} = {}\n", v.replace('\n', "\n    ")));
        }
    }
    let tmp = dir.join(format!(".{file}.tmp"));
    std::fs::write(&tmp, out).map_err(internal)?;
    std::fs::rename(&tmp, &path).map_err(internal)?;
    Ok(path.display().to_string())
}

async fn put_jail(
    State(a): State<App>,
    Path(n): Path<String>,
    Json(b): Json<OptionsBody>,
) -> ApiResult {
    if !valid_name(&n) {
        return Err(ApiError(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid jail name".into(),
        ));
    }
    a.engine.jail(&n)?;
    check_jail(&a, &n, &b.options)?;
    let path = write_local(
        a.engine.config_dir(),
        "jail.d",
        &format!("{n}.local"),
        &n,
        &b.options,
    )?;
    Ok(Json(json!({ "ok": true, "path": path })))
}

#[derive(Deserialize)]
struct CreateBody {
    name: String,
    options: BTreeMap<String, String>,
}

async fn create_jail(State(a): State<App>, Json(b): Json<CreateBody>) -> ApiResult {
    if !valid_name(&b.name)
        || b.name.eq_ignore_ascii_case("default")
        || b.name.eq_ignore_ascii_case("includes")
    {
        return Err(ApiError(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid jail name".into(),
        ));
    }
    let exists = a
        .engine
        .config_dir()
        .read_layered("", "jail")
        .map(|i| i.has_section(&b.name))
        .unwrap_or(false);
    if exists || a.engine.jail(&b.name).is_ok() {
        return Err(ApiError(
            StatusCode::CONFLICT,
            format!("jail `{}` already exists", b.name),
        ));
    }
    check_jail(&a, &b.name, &b.options)?;
    let path = write_local(
        a.engine.config_dir(),
        "jail.d",
        &format!("{}.local", b.name),
        &b.name,
        &b.options,
    )?;
    Ok(Json(json!({ "ok": true, "path": path })))
}

async fn delete_jail(State(a): State<App>, Path(n): Path<String>) -> ApiResult {
    if !valid_name(&n) {
        return Err(ApiError(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid jail name".into(),
        ));
    }
    let cfg = a.engine.config_dir();
    let defined = cfg
        .read_layered("", "jail")
        .map(|i| i.has_section(&n))
        .unwrap_or(false);
    if !defined && a.engine.jail(&n).is_err() {
        return Err(ApiError(
            StatusCode::NOT_FOUND,
            format!("jail `{n}` not found"),
        ));
    }
    if a.engine.jail(&n).is_ok() {
        a.engine.stop_jail(&n).await?;
    }
    let file = cfg.root.join("jail.d").join(format!("{n}.local"));
    if file.exists() {
        std::fs::remove_file(&file).map_err(|e| {
            ApiError(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("{}: {e}", file.display()),
            )
        })?;
    }
    // still defined in a stock file: disable instead of removing
    let still = cfg.read_layered("", "jail")?.has_section(&n);
    if still {
        let mut o = BTreeMap::new();
        o.insert("enabled".to_string(), "false".to_string());
        write_local(cfg, "jail.d", &format!("{n}.local"), &n, &o)?;
        Ok(Json(json!({ "ok": true, "note": "disabled" })))
    } else {
        Ok(Json(json!({ "ok": true, "note": "removed override" })))
    }
}

/// Check that the API may write every one of these global options.
fn check_global(options: &BTreeMap<String, String>) -> Result<(), ApiError> {
    let invalid = |detail: String| ApiError(StatusCode::UNPROCESSABLE_ENTITY, detail);
    for (k, v) in options {
        match k.as_str() {
            "loglevel" => {}
            "dbpurgeage" => {
                oxguard_core::jail::parse_time_span(v)?;
            }
            // exact setting names only: the value is written to a config file
            "geoip" if GeoProvider::parse(v).is_some_and(|p| p.as_str() == v) => {}
            "geoip" => return Err(invalid("geoip must be off, maxmind or ip-api".into())),
            _ => return Err(invalid(format!("unsupported global option `{k}`"))),
        }
    }
    Ok(())
}

async fn put_global(State(a): State<App>, Json(b): Json<OptionsBody>) -> ApiResult {
    check_global(&b.options)?;
    let path = write_local(
        a.engine.config_dir(),
        "fail2ban.d",
        "oxguard.local",
        "Definition",
        &b.options,
    )?;
    let geoip = b.options.get("geoip");
    let engine = a.engine.clone();
    let reloaded = tokio::task::spawn_blocking(move || engine.reload_global())
        .await
        .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    if let Err(e) = reloaded {
        // fail safe: a request to stop lookups takes effect even without a reload
        if geoip.is_some_and(|v| v == GeoProvider::Off.as_str()) {
            a.engine.geo().configure(GeoProvider::Off, "");
        }
        return Err(e.into());
    }
    let effective = a.engine.global().geoip.as_str();
    if geoip.is_some_and(|v| v != effective) {
        return Err(ApiError(
            StatusCode::UNPROCESSABLE_ENTITY,
            format!(
                "saved to {path}, but geoip is still `{effective}`: \
                 another config file in fail2ban.d overrides it"
            ),
        ));
    }
    Ok(Json(json!({ "ok": true, "path": path })))
}

#[derive(Deserialize)]
struct ValidateBody {
    jail: String,
    options: BTreeMap<String, String>,
}

async fn validate(State(a): State<App>, Json(b): Json<ValidateBody>) -> Json<Value> {
    match check_jail(&a, &b.jail, &b.options) {
        Ok(w) => Json(json!({ "ok": true, "warnings": w })),
        Err(e) => Json(json!({ "ok": false, "errors": [e.1] })),
    }
}

async fn reload(State(a): State<App>) -> ApiResult {
    let errors = a.engine.reload().await?;
    if errors.is_empty() {
        Ok(ok())
    } else {
        Err(ApiError(
            StatusCode::UNPROCESSABLE_ENTITY,
            errors.join("; "),
        ))
    }
}

async fn filter_get(State(a): State<App>, Path(n): Path<String>) -> ApiResult {
    if !valid_name(&n) {
        return Err(ApiError(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid filter name".into(),
        ));
    }
    let d = FilterDef::load(a.engine.config_dir(), &n, &Options::new())?;
    Ok(Json(json!({
        "name": d.name, "prefregex": d.prefregex, "failregex": d.failregex,
        "ignoreregex": d.ignoreregex, "datepattern": d.datepattern,
    })))
}

#[derive(Deserialize)]
struct TestBody {
    filter: Option<String>,
    failregex: Option<Vec<String>>,
    prefregex: Option<String>,
    ignoreregex: Option<Vec<String>>,
    datepattern: Option<String>,
    lines: Vec<String>,
}

async fn filter_test(State(a): State<App>, Json(b): Json<TestBody>) -> ApiResult {
    if b.lines.len() > 1000 || b.lines.iter().any(|l| l.len() > 16_384) {
        return Err(ApiError(
            StatusCode::PAYLOAD_TOO_LARGE,
            "at most 1000 lines of 16 KiB".into(),
        ));
    }
    let cfg = a.engine.config_dir().clone();
    let res = tokio::task::spawn_blocking(move || -> oxguard_core::Result<Value> {
        let mut f = match &b.filter {
            Some(name) if !name.is_empty() => {
                if !valid_name(name.split('[').next().unwrap_or("")) {
                    return Err(oxguard_core::Error::Invalid { what: "filter", detail: name.clone() });
                }
                Filter::compile(FilterDef::load(&cfg, name, &Options::new())?, UseDns::Raw)?
            }
            _ => Filter::from_parts(
                b.prefregex.clone().filter(|s| !s.trim().is_empty()),
                b.failregex.clone().unwrap_or_default(),
                b.ignoreregex.clone().unwrap_or_default(),
                b.datepattern.clone().filter(|s| !s.trim().is_empty()),
            )?,
        };
        let t = now();
        let results: Vec<Value> = b
            .lines
            .iter()
            .map(|l| match f.process_line(l, t) {
                Outcome::Failure(x) => json!({
                    "line": l, "matched": true, "ignored": false,
                    "host": x.ip.map(|i| i.to_string()).unwrap_or(x.id.clone()),
                    "groups": x.groups.iter().filter(|(k, _)| !matches!(k.as_str(), "ip4" | "ip6" | "dns" | "fid" | "content" | "mlfid")).collect::<BTreeMap<_, _>>(),
                    "time": x.time as i64, "error": null,
                }),
                Outcome::Ignored => json!({ "line": l, "matched": false, "ignored": true, "host": null, "groups": {}, "time": null, "error": null }),
                Outcome::NoMatch => json!({ "line": l, "matched": false, "ignored": false, "host": null, "groups": {}, "time": null, "error": null }),
            })
            .collect();
        Ok(json!({ "results": results, "errors": [] }))
    })
    .await
    .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    match res {
        Ok(v) => Ok(Json(v)),
        Err(e) => Ok(Json(json!({ "results": [], "errors": [e.to_string()] }))),
    }
}

async fn metrics(State(a): State<App>) -> impl IntoResponse {
    let m = a.engine.metrics();
    let mut s = String::new();
    let mut counter = |name: &str, help: &str, v: u64| {
        s.push_str(&format!(
            "# HELP {name} {help}\n# TYPE {name} counter\n{name} {v}\n"
        ));
    };
    counter(
        "oxguard_lines_total",
        "Log lines read.",
        m.lines.load(Ordering::Relaxed),
    );
    counter(
        "oxguard_failures_total",
        "Failures counted.",
        m.failures.load(Ordering::Relaxed),
    );
    counter(
        "oxguard_bans_total",
        "Bans issued.",
        m.bans.load(Ordering::Relaxed),
    );
    counter(
        "oxguard_unbans_total",
        "Bans lifted.",
        m.unbans.load(Ordering::Relaxed),
    );
    counter(
        "oxguard_action_errors_total",
        "Failed ban actions.",
        m.action_errors.load(Ordering::Relaxed),
    );
    s.push_str("# HELP oxguard_jail_banned Currently banned addresses per jail.\n# TYPE oxguard_jail_banned gauge\n");
    for j in a.engine.jails() {
        let v = a.engine.jail_json(&j, false);
        s.push_str(&format!(
            "oxguard_jail_banned{{jail=\"{}\"}} {}\n",
            j.cfg.name.replace(['\\', '"', '\n'], "_"),
            v["currently_banned"]
        ));
    }
    s.push_str(&format!(
        "# TYPE oxguard_uptime_seconds gauge\noxguard_uptime_seconds {}\n",
        a.engine.uptime()
    ));
    ([(header::CONTENT_TYPE, "text/plain; version=0.0.4")], s)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[test]
    fn constant_time_compare() {
        assert!(ct_eq(b"abc", b"abc"));
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(!ct_eq(b"abc", b"ab"));
    }

    #[test]
    fn name_rules() {
        assert!(valid_name("sshd"));
        assert!(valid_name("nginx-http-auth.v2"));
        assert!(!valid_name("../etc/passwd"));
        assert!(!valid_name(".hidden"));
        assert!(!valid_name(""));
        assert!(valid_key("bantime.increment"));
        assert!(!valid_key("a b"));
        assert!(!valid_key("a\nb"));
    }

    const DB: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/data/GeoIP2-Country-Test.mmdb"
    );

    #[test]
    fn rows_gain_country() {
        let geo = Geo::new(GeoProvider::MaxMind, DB);
        let mut v = json!([{"ip": "81.2.69.142"}, {"ip": "10.0.0.1"}]);
        add_country(&geo, &mut v);
        assert_eq!(v[0]["country"], "GB");
        assert!(v[1]["country"].is_null());
    }

    #[test]
    fn global_options_are_checked() {
        let one =
            |k: &str, v: &str| check_global(&BTreeMap::from([(k.to_string(), v.to_string())]));
        for v in ["off", "maxmind", "ip-api"] {
            assert!(one("geoip", v).is_ok());
        }
        assert!(one("geoip", "ipapi").is_err());
        assert!(one("geoip", "off\ndbfile = /tmp/x").is_err());
        assert!(one("geoip_db", "/etc/shadow").is_err());
    }

    /// An app over a fresh config directory, with one banned GB address in jail `t`.
    async fn geo_app(tag: &str) -> (std::path::PathBuf, App) {
        let dir = std::env::temp_dir().join(format!("oxguard-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("fail2ban.d")).unwrap();
        let write = |file: &str, text: String| std::fs::write(dir.join(file), text).unwrap();
        write("fail2ban.conf", format!("[Definition]\ngeoip_db = {DB}\n"));
        write("jail.conf", "[t]\nenabled = false\n".into());
        let engine = Engine::new(
            dir.to_str().unwrap(),
            Some(dir.join("db.sqlite3").to_str().unwrap()),
            Arc::new(crate::engine::DryRunner),
        )
        .await
        .unwrap();
        engine
            .ban_ip("t", "81.2.69.142".parse().unwrap())
            .await
            .unwrap();
        let a = App {
            engine,
            token: Arc::new(String::new()),
            mcp_write: false,
        };
        (dir, a)
    }

    /// The `country` of the first row of /bans, /top and /jails/t.
    async fn countries(a: &App) -> [Value; 3] {
        let q = BansQ {
            q: None,
            jail: None,
            limit: None,
        };
        let Json(bans) = bans(State(a.clone()), Query(q)).await;
        let w = WinQ {
            window: None,
            limit: None,
        };
        let Ok(Json(top)) = top(State(a.clone()), Query(w)).await else {
            panic!("top failed");
        };
        let Ok(Json(jail)) = jail(State(a.clone()), Path("t".into())).await else {
            panic!("jail failed");
        };
        [&bans[0], &top[0], &jail["banned"][0]].map(|row| row["country"].clone())
    }

    async fn put(a: &App, key: &str, value: &str) -> ApiResult {
        let options = BTreeMap::from([(key.to_string(), value.to_string())]);
        put_global(State(a.clone()), Json(OptionsBody { options })).await
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn api_shows_country_until_geoip_is_off() {
        let (dir, a) = geo_app("webgeo").await;

        assert_eq!(countries(&a).await, ["GB", "GB", "GB"]);
        let Json(c) = config(State(a.clone())).await;
        assert_eq!(c["global"]["geoip"], "maxmind");

        assert!(put(&a, "geoip", "off").await.is_ok());
        assert_eq!(countries(&a).await, [Value::Null, Value::Null, Value::Null]);
        let Json(c) = config(State(a.clone())).await;
        assert_eq!(c["global"]["geoip"], "off");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn put_global_reports_an_overridden_geoip() {
        let (dir, a) = geo_app("webgeo-override").await;
        std::fs::write(
            dir.join("fail2ban.d/zz.local"),
            "[Definition]\ngeoip = maxmind\n",
        )
        .unwrap();

        let Err(e) = put(&a, "geoip", "off").await else {
            panic!("an overridden geoip must not report ok");
        };
        assert_eq!(e.0, StatusCode::UNPROCESSABLE_ENTITY);
        assert!(e.1.contains("fail2ban.d overrides"), "{}", e.1);
        // the override does not concern requests that leave `geoip` alone
        assert!(put(&a, "loglevel", "DEBUG").await.is_ok());
        assert!(put(&a, "geoip", "maxmind").await.is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn geoip_off_applies_even_if_the_reload_fails() {
        let (dir, a) = geo_app("webgeo-broken").await;
        // an option outside a section makes the whole configuration unloadable
        std::fs::write(dir.join("fail2ban.d/zz.local"), "broken\n").unwrap();

        assert!(put(&a, "geoip", "maxmind").await.is_err());
        assert_eq!(countries(&a).await, ["GB", "GB", "GB"]);
        assert!(put(&a, "geoip", "off").await.is_err());
        assert_eq!(countries(&a).await, [Value::Null, Value::Null, Value::Null]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn newlines_in_a_global_value_cannot_add_options() {
        let (dir, a) = geo_app("webgeo-inject").await;
        std::fs::write(dir.join("fail2ban.conf"), "[Definition]\n").unwrap();
        let defaults = oxguard_core::jail::load_global(a.engine.config_dir()).unwrap();

        for value in ["INFO\ngeoip_db = /etc/shadow", "INFO\n\ngeoip = ip-api"] {
            assert!(put(&a, "loglevel", value).await.is_ok());
            let g = oxguard_core::jail::load_global(a.engine.config_dir()).unwrap();
            assert_eq!(g.geoip_db, defaults.geoip_db, "{value:?}");
            assert_eq!(g.geoip, defaults.geoip, "{value:?}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
    /// An app with one enabled jail `t` whose action `rec` runs `ban <ip>`.
    pub(crate) async fn rules_app(tag: &str, mcp_write: bool) -> (std::path::PathBuf, App) {
        let dir = std::env::temp_dir().join(format!("oxguard-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for sub in ["filter.d", "action.d"] {
            std::fs::create_dir_all(dir.join(sub)).unwrap();
        }
        let write = |file: &str, text: String| std::fs::write(dir.join(file), text).unwrap();
        write("fail2ban.conf", "[Definition]\n".into());
        write("log", String::new());
        write(
            "filter.d/t.conf",
            "[Definition]\nfailregex = ^bad <HOST>$\n".into(),
        );
        write(
            "action.d/rec.conf",
            "[Definition]\nactionstart = start\nactionban = ban <ip>\n".into(),
        );
        write(
            "jail.conf",
            format!(
                "[t]\nenabled = true\nfilter = t\nlogpath = {}/log\naction = rec\nignoreself = false\n",
                dir.display()
            ),
        );
        let engine = Engine::new(
            dir.to_str().unwrap(),
            Some(dir.join("db.sqlite3").to_str().unwrap()),
            Arc::new(crate::engine::DryRunner),
        )
        .await
        .unwrap();
        let a = App {
            engine,
            token: Arc::new("a-test-token-of-16-chars".into()),
            mcp_write,
        };
        (dir, a)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn rules_route_returns_setup_and_rules() {
        let (dir, a) = rules_app("webrules", false).await;
        a.engine
            .ban_ip("t", "192.0.2.9".parse().unwrap())
            .await
            .unwrap();
        let q = BansQ {
            q: None,
            jail: None,
            limit: None,
        };
        let Json(v) = rules(State(a.clone()), Query(q)).await;
        assert!(v["setup"].is_array(), "{v}");
        assert_eq!(v["setup"][0]["start"], "start");
        assert_eq!(v["rules"][0]["ip"], "192.0.2.9");
        assert_eq!(v["rules"][0]["command"], "ban 192.0.2.9");
        assert!(v["rules"][0].get("country").is_some(), "{v}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn whois_route_is_off_by_default_and_checks_the_address() {
        let (dir, a) = rules_app("webwhois-off", false).await;
        let e = whois(State(a.clone()), Path("8.8.8.8".into()))
            .await
            .unwrap_err();
        assert_eq!(e.0, StatusCode::FORBIDDEN);
        assert!(e.1.contains("whois = on"), "{}", e.1);
        a.engine.whois().configure(true);
        let e = whois(State(a.clone()), Path("not-an-ip".into()))
            .await
            .unwrap_err();
        assert_eq!(e.0, StatusCode::BAD_REQUEST);
        let e = whois(State(a.clone()), Path("192.0.2.9".into()))
            .await
            .unwrap_err();
        assert_eq!(e.0, StatusCode::UNPROCESSABLE_ENTITY);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn whois_route_returns_the_registry_data() {
        use crate::whois::tests::{fake, ARIN};
        let (dir, a) = rules_app("webwhois", false).await;
        let (rir, _) = fake(|_| ARIN.to_string()).await;
        let r = rir.clone();
        let (iana, _) = fake(move |_| format!("refer: {r}\n")).await;
        a.engine.whois().configure(true);
        a.engine.whois().test_servers(iana, vec![rir]);
        let Json(v) = whois(State(a.clone()), Path("8.8.4.4".into()))
            .await
            .unwrap();
        assert_eq!(v["ip"], "8.8.4.4");
        assert_eq!(v["organization"], "Example Hosting, Inc.");
        assert_eq!(v["country"], "US");
        assert!(v["raw"].as_str().unwrap().contains("NetRange"), "{v}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn whois_route_requires_token() {
        let (dir, a) = rules_app("webwhois-auth", false).await;
        assert!(get_status(&a, "/api/v1/whois/8.8.8.8", None)
            .await
            .contains("401"));
        // authenticated, but the setting is off
        assert!(get_status(
            &a,
            "/api/v1/whois/8.8.8.8",
            Some("a-test-token-of-16-chars")
        )
        .await
        .contains("403"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Status line of a raw HTTP/1.1 GET against a real listener serving `router(a)`.
    async fn get_status(a: &App, path: &str, bearer: Option<&str>) -> String {
        use std::future::IntoFuture;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(axum::serve(listener, router(a.clone())).into_future());
        let auth = bearer
            .map(|t| format!("Authorization: Bearer {t}\r\n"))
            .unwrap_or_default();
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        s.write_all(
            format!("GET {path} HTTP/1.1\r\nHost: x\r\n{auth}Connection: close\r\n\r\n").as_bytes(),
        )
        .await
        .unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).await.unwrap();
        out.lines().next().unwrap_or_default().to_string()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn rules_route_requires_token() {
        let (dir, a) = rules_app("webrules-auth", false).await;
        assert!(get_status(&a, "/api/v1/rules", None).await.contains("401"));
        assert!(
            get_status(&a, "/api/v1/rules", Some("wrong-wrong-wrong-wrong"))
                .await
                .contains("401")
        );
        assert!(
            get_status(&a, "/api/v1/rules", Some("a-test-token-of-16-chars"))
                .await
                .contains("200")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[tokio::test(flavor = "multi_thread")]
    async fn mcp_route_needs_token_and_has_no_get_stream() {
        let (dir, a) = rules_app("webmcp", false).await;
        assert!(get_status(&a, "/mcp", None).await.contains("401"));
        assert!(get_status(&a, "/mcp", Some("a-test-token-of-16-chars"))
            .await
            .contains("405"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
