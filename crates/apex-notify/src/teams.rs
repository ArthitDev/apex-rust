use std::collections::BTreeSet;
use std::sync::{LazyLock, RwLock};

use regex::Regex;
use serde_json::{json, Map, Value};

use crate::channel::{cfg_string, CallContext, Channel, ConfigMap, NotifyError};
use crate::event::{Item, Limits, Message};
use crate::http::{do_json, parse_url, validate_http_url};
use crate::markdown::markdown_title;
use crate::render::{asset_line, byte_size, one_line, pack_item_count, truncate_html};
use crate::{format_with_severity, status_label, KIND_TEAMS};

/// Teams documents about 28 KB per message; leave headroom for envelope overhead.
pub const TEAMS_CARD_BUDGET: usize = 24 * 1024;

static TEAMS_HOST_SUFFIXES: &[&str] = &[".environment.api.powerplatform.com"];
static TEAMS_LEGACY_HOST_SUFFIXES: &[&str] = &[".webhook.office.com", ".logic.azure.com"];

static TEAMS_EXTRA_HOSTS: LazyLock<RwLock<BTreeSet<String>>> =
    LazyLock::new(|| RwLock::new(BTreeSet::new()));
static TEAMS_INSECURE_HOSTS: LazyLock<RwLock<BTreeSet<String>>> =
    LazyLock::new(|| RwLock::new(BTreeSet::new()));

static TEAMS_WEBHOOK_PATH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^/powerautomate/automations/direct/([A-Za-z0-9]+/)*workflows/[A-Za-z0-9]+/triggers/manual/paths/invoke$").unwrap()
});

#[cfg(test)]
pub(crate) fn add_test_teams_host(host: &str) {
    TEAMS_EXTRA_HOSTS.write().unwrap().insert(host.to_string());
    TEAMS_INSECURE_HOSTS
        .write()
        .unwrap()
        .insert(host.to_string());
}

#[cfg(test)]
pub(crate) fn remove_test_teams_host(host: &str) {
    TEAMS_EXTRA_HOSTS.write().unwrap().remove(host);
    TEAMS_INSECURE_HOSTS.write().unwrap().remove(host);
}

fn teams_host_allowed(host: &str) -> bool {
    if TEAMS_EXTRA_HOSTS.read().unwrap().contains(host) {
        return true;
    }
    for s in TEAMS_HOST_SUFFIXES {
        let Some(prefix) = host.strip_suffix(s) else {
            continue;
        };
        if prefix.is_empty()
            || prefix.starts_with('.')
            || prefix.ends_with('.')
            || prefix.contains("..")
        {
            continue;
        }
        return true;
    }
    false
}

fn teams_legacy_host(host: &str) -> bool {
    TEAMS_LEGACY_HOST_SUFFIXES
        .iter()
        .any(|s| host.ends_with(s))
}

#[derive(Debug, Clone, Copy, Default)]
pub struct TeamsChannel;

impl Channel for TeamsChannel {
    fn kind(&self) -> &'static str {
        KIND_TEAMS
    }

    fn default_rate_per_min(&self) -> i32 {
        60
    }

    fn secret_keys(&self) -> Vec<&'static str> {
        vec!["webhook"]
    }

    fn destination_keys(&self) -> Vec<&'static str> {
        vec!["webhook"]
    }

    fn validate(&self, cfg: &ConfigMap) -> Result<(), String> {
        let hook = cfg_string(cfg, "webhook");
        if hook.is_empty() {
            return Err("missing Webhook address".to_string());
        }
        if hook.chars().any(|c| c.is_whitespace()) {
            return Err(
                "invalid Webhook address: it contains whitespace, copy it again from the Teams workflow"
                    .to_string(),
            );
        }
        let Ok(u) = parse_url(&hook) else {
            return Err(
                "invalid Webhook address: it should look like https://….environment.api.powerplatform.com/powerautomate/..."
                    .to_string(),
            );
        };
        if u.host.is_empty() {
            return Err(
                "invalid Webhook address: it should look like https://….environment.api.powerplatform.com/powerautomate/..."
                    .to_string(),
            );
        }
        if u.user.is_some() {
            return Err("invalid Webhook address: user info is not allowed".to_string());
        }
        let host = u.hostname.to_ascii_lowercase();
        let insecure = TEAMS_INSECURE_HOSTS.read().unwrap().contains(&host);
        if u.scheme != "https" && !(u.scheme == "http" && insecure) {
            return Err("invalid Webhook address: https is required".to_string());
        }
        if teams_legacy_host(&host) {
            return Err(
                "invalid Webhook address: this is an old-style Teams webhook URL; in Teams, create a Workflows webhook (channel or chat ⋯ → Workflows → \"Send webhook alerts to a channel\") and paste its URL"
                    .to_string(),
            );
        }
        if !teams_host_allowed(&host) {
            return Err(format!(
                "invalid Webhook address: host {:?} is not a Teams Workflows webhook host (….environment.api.powerplatform.com)",
                host
            ));
        }
        if let Some(p) = u.port
            && p != 443
            && !insecure
        {
            return Err("invalid Webhook address: only port 443 is allowed".to_string());
        }
        if !u.fragment.is_empty() || hook.contains('#') {
            return Err("invalid Webhook address: it should not have a fragment".to_string());
        }
        let mut has_sig = false;
        let query = u.raw_query.trim_start_matches('?');
        for pair in query.split('&').filter(|s| !s.is_empty()) {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            match k {
                "api-version" | "sp" | "sv" => {}
                "sig" => {
                    if !v.trim().is_empty() {
                        has_sig = true;
                    }
                }
                _ => {
                    return Err(
                        "invalid Webhook address: the query has an unexpected parameter; only api-version, sp, sv and sig are allowed"
                            .to_string(),
                    );
                }
            }
        }
        if !has_sig {
            return Err(
                "invalid Webhook address: the sig parameter is missing, copy the full URL from the Teams workflow"
                    .to_string(),
            );
        }
        if !TEAMS_WEBHOOK_PATH.is_match(&u.path) {
            return Err(
                "invalid Webhook address: the path should look like /powerautomate/automations/direct/workflows/…/triggers/manual/paths/invoke"
                    .to_string(),
            );
        }
        validate_http_url(&hook).map_err(|e| format!("invalid Webhook address: {}", e))?;
        Ok(())
    }

    fn send(&self, ctx: &CallContext, cfg: &ConfigMap, m: &Message) -> Result<usize, NotifyError> {
        if let Err(e) = self.validate(cfg) {
            return Err(NotifyError::permanent(e));
        }
        let (card, kept) = teams_card(m);
        do_json(
            ctx,
            "POST",
            &cfg_string(cfg, "webhook"),
            None,
            Some(&teams_payload(card)),
        )?;
        Ok(kept)
    }
}

fn teams_batch_line(it: &Item, idx: usize, lim: Limits) -> String {
    let head = format_with_severity(&it.severity, " · ", it.title());
    let a = asset_line(&it.assets, lim.assets_shown);
    let raw = if !a.is_empty() {
        format!("{}. {} — {}", idx, head, a)
    } else {
        format!("{}. {}", idx, head)
    };
    one_line(&raw, 0)
}

fn teams_batch_title(m: &Message, items: &[Item], total: usize) -> String {
    let mut title = format!("Vulnerability digest · {} total", total);
    let extra = total.saturating_sub(items.len());
    if extra > 0 {
        title.push_str(&format!(
            " (showing the first {}, {} more in the next message)",
            items.len(),
            extra
        ));
    }
    if m.window_minutes > 0 {
        title = format!("Last {} min · {}", m.window_minutes, title);
    }
    title
}

pub fn teams_card(m: &Message) -> (Value, usize) {
    let lim = m.effective_limits();
    let mut body_entries: Vec<TeamsEntry> = Vec::new();
    let mut actions: Vec<Value> = Vec::new();
    let kept: usize;

    if m.batch {
        if !m.home_url.is_empty() {
            actions.push(teams_open_url("View all on the platform", &m.home_url));
        }
        let probe = teams_build(
            vec![teams_title(&teams_batch_title(m, &[], m.items.len()))],
            actions.clone(),
        );
        let reserve = teams_json_size(&teams_payload(probe)) + 80;
        kept = pack_item_count(
            &m.items,
            TEAMS_CARD_BUDGET as isize,
            reserve as isize,
            "",
            byte_size,
            |it, idx| {
                let block = teams_block(vec![teams_plain_run(&teams_batch_line(it, idx + 1, lim))]);
                format!("{},", serde_json::to_string(&block).unwrap_or_default())
            },
        );
        let items = &m.items[..kept];
        body_entries.push(TeamsEntry::Title(teams_batch_title(m, items, m.items.len())));
        for (i, it) in items.iter().enumerate() {
            body_entries.push(TeamsEntry::Run(teams_batch_line(it, i + 1, lim)));
        }
    } else {
        body_entries.push(TeamsEntry::Title(markdown_title(m)));
        if !m.items.is_empty() {
            kept = 1;
            let it = &m.items[0];
            if it.is_status_change() {
                body_entries.push(TeamsEntry::Field(
                    "Status change",
                    format!(
                        "{} → {}",
                        status_label(&it.from_status),
                        status_label(&it.to_status)
                    ),
                ));
            }
            let vc = one_line(&it.vulnclass, 0);
            if !vc.is_empty() && vc != one_line(it.title(), 0) {
                body_entries.push(TeamsEntry::Field("Type", vc));
            }
            let a = asset_line(&it.assets, lim.assets_shown);
            if !one_line(&a, 0).is_empty() {
                body_entries.push(TeamsEntry::Field("Assets", a));
            }
            let s = one_line(&it.summary, lim.summary_runes);
            if !s.is_empty() {
                body_entries.push(TeamsEntry::Field("Summary", s));
            }
            if !it.detail_url.is_empty() {
                actions.push(teams_open_url("View details", &it.detail_url));
            }
        } else {
            kept = 0;
        }
    }

    // Halve longest shrinkable run until serialized envelope fits TEAMS_CARD_BUDGET.
    loop {
        let blocks = body_entries.iter().map(|e| e.to_block()).collect();
        let card = teams_build(blocks, actions.clone());
        if teams_json_size(&teams_payload(card.clone())) <= TEAMS_CARD_BUDGET {
            return (card, kept);
        }
        let mut best_idx: Option<usize> = None;
        let mut best_len = 0usize;
        for (idx, e) in body_entries.iter().enumerate() {
            let l = e.shrinkable_text().chars().count();
            if l > best_len {
                best_len = l;
                best_idx = Some(idx);
            }
        }
        let Some(idx) = best_idx.filter(|_| best_len > 1) else {
            return (card, kept);
        };
        body_entries[idx].shrink_to((best_len / 2) as isize);
    }
}

enum TeamsEntry {
    Title(String),
    Run(String),
    Field(&'static str, String),
}

impl TeamsEntry {
    fn shrinkable_text(&self) -> &str {
        match self {
            TeamsEntry::Title(t) | TeamsEntry::Run(t) | TeamsEntry::Field(_, t) => t,
        }
    }

    fn shrink_to(&mut self, max_runes: isize) {
        match self {
            TeamsEntry::Title(t) | TeamsEntry::Run(t) | TeamsEntry::Field(_, t) => {
                *t = truncate_html(t, max_runes);
            }
        }
    }

    fn to_block(&self) -> Value {
        match self {
            TeamsEntry::Title(t) => teams_title(t),
            TeamsEntry::Run(t) => teams_block(vec![teams_plain_run(t)]),
            TeamsEntry::Field(label, value) => teams_block(vec![
                json!({"type": "TextRun", "text": format!("{}: ", label), "weight": "bolder"}),
                teams_plain_run(value),
            ]),
        }
    }
}

fn teams_payload(card: Value) -> Value {
    json!({
        "type": "message",
        "attachments": [{
            "contentType": "application/vnd.microsoft.card.adaptive",
            "contentUrl": Value::Null,
            "content": card,
        }],
    })
}

fn teams_build(body: Vec<Value>, actions: Vec<Value>) -> Value {
    let mut card = Map::new();
    card.insert("type".to_string(), json!("AdaptiveCard"));
    card.insert("version".to_string(), json!("1.4"));
    card.insert("msteams".to_string(), json!({"width": "Full"}));
    card.insert("body".to_string(), Value::Array(body));
    if !actions.is_empty() {
        card.insert("actions".to_string(), Value::Array(actions));
    }
    Value::Object(card)
}

fn teams_title(text: &str) -> Value {
    teams_block(vec![json!({
        "type": "TextRun",
        "text": one_line(text, 0),
        "weight": "bolder",
        "size": "medium",
    })])
}

fn teams_plain_run(text: &str) -> Value {
    json!({"type": "TextRun", "text": one_line(text, 0)})
}

fn teams_block(inlines: Vec<Value>) -> Value {
    json!({"type": "RichTextBlock", "inlines": inlines})
}

fn teams_open_url(title: &str, u: &str) -> Value {
    json!({"type": "Action.OpenUrl", "title": title, "url": u})
}

fn teams_json_size(v: &Value) -> usize {
    serde_json::to_vec(v).map(|b| b.len()).unwrap_or(0)
}
