use serde_json::json;

use crate::channel::{cfg_string, CallContext, Channel, ConfigMap, NotifyError};
use crate::event::{Item, Limits, Message};
use crate::http::{do_json, parse_url, validate_http_url};
use crate::markdown::markdown_title;
use crate::render::{asset_line, one_line, pack_item_count, rune_size, truncate_html};
use crate::{severity_label, status_label, KIND_DISCORD};

/// Discord rejects a webhook message whose content exceeds 2000 characters.
pub const DISCORD_CONTENT_LIMIT: isize = 2000;
pub const DISCORD_RESERVED_RUNES: isize = 160;

const DISCORD_WEBHOOK_PATH_PREFIX: &str = "/api/webhooks/";

#[derive(Debug, Clone, Copy, Default)]
pub struct DiscordChannel;

impl Channel for DiscordChannel {
    fn kind(&self) -> &'static str {
        KIND_DISCORD
    }

    fn default_rate_per_min(&self) -> i32 {
        30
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
            return Err("missing Webhook URL".to_string());
        }
        if hook.chars().any(|c| c.is_whitespace()) {
            return Err(
                "invalid Webhook URL: it contains whitespace, paste it again from Discord".to_string(),
            );
        }
        let Ok(u) = parse_url(&hook) else {
            return Err(
                "invalid Webhook URL: it should look like https://discord.com/api/webhooks/..."
                    .to_string(),
            );
        };
        if u.host.is_empty() || u.user.is_some() {
            return Err(
                "invalid Webhook URL: it should look like https://discord.com/api/webhooks/..."
                    .to_string(),
            );
        }
        if u.scheme != "https" {
            return Err("invalid Webhook URL: https is required".to_string());
        }
        if u.port.is_some() {
            return Err("invalid Webhook URL: a port is not allowed".to_string());
        }
        if !u.raw_query.is_empty() || u.force_query || !u.fragment.is_empty() {
            return Err("invalid Webhook URL: it should not have a query or fragment".to_string());
        }
        let host = u.hostname.to_ascii_lowercase();
        if !discord_host_allowed(&host) {
            return Err(format!(
                "invalid Webhook URL: host {:?} is not a Discord webhook host (discord.com)",
                host
            ));
        }
        if !u.path.starts_with(DISCORD_WEBHOOK_PATH_PREFIX) {
            return Err(
                "invalid Webhook URL: the path should look like /api/webhooks/<id>/<token>"
                    .to_string(),
            );
        }
        validate_http_url(&hook).map_err(|e| format!("invalid Webhook URL: {}", e))?;
        Ok(())
    }

    fn send(&self, ctx: &CallContext, cfg: &ConfigMap, m: &Message) -> Result<usize, NotifyError> {
        if let Err(e) = self.validate(cfg) {
            return Err(NotifyError::permanent(e));
        }
        let (content, kept) = discord_text(m);
        let payload = json!({
            "content": content,
            // Never let a finding title ping a role or @everyone.
            "allowed_mentions": { "parse": [] },
        });
        do_json(ctx, "POST", &cfg_string(cfg, "webhook"), None, Some(&payload))?;
        Ok(kept)
    }
}

/// Discord serves the same webhook API on a few hostnames; ptb/canary are the
/// beta clients. Anything else is a typo or an SSRF attempt.
pub fn discord_host_allowed(host: &str) -> bool {
    matches!(
        host,
        "discord.com"
            | "www.discord.com"
            | "ptb.discord.com"
            | "canary.discord.com"
            | "discordapp.com"
    )
}

pub fn discord_text(m: &Message) -> (String, usize) {
    let lim = m.effective_limits();
    if m.batch {
        let footer = if !m.home_url.is_empty() {
            format!("\n\n[View all on the platform]({})", m.home_url)
        } else {
            String::new()
        };
        let kept = pack_item_count(
            &m.items,
            DISCORD_CONTENT_LIMIT,
            DISCORD_RESERVED_RUNES,
            &footer,
            rune_size,
            |it, idx| format!("\n{}", discord_escape(&discord_batch_line(it, idx + 1, lim))),
        );
        let items = &m.items[..kept];
        let mut b = format!(
            "**{}**",
            discord_escape(&discord_batch_title(m, items, m.items.len()))
        );
        for (i, it) in items.iter().enumerate() {
            b.push('\n');
            b.push_str(&discord_escape(&discord_batch_line(it, i + 1, lim)));
        }
        return (discord_fit(&b, &footer), kept);
    }
    let mut b = format!("**{}**", discord_escape(&markdown_title(m)));
    if m.items.is_empty() {
        return (b, 0);
    }
    let it = &m.items[0];
    if it.is_status_change() {
        b.push_str(&format!(
            "\n**Status change**: {} → {}",
            discord_escape(&status_label(&it.from_status)),
            discord_escape(&status_label(&it.to_status))
        ));
    }
    if !it.vulnclass.is_empty() && it.vulnclass != it.title() {
        b.push_str(&format!(
            "\n**Type**: {}",
            discord_escape(&one_line(&it.vulnclass, 0))
        ));
    }
    let a = one_line(&asset_line(&it.assets, lim.assets_shown), 0);
    if !a.is_empty() {
        b.push_str(&format!("\n**Assets**: {}", discord_escape(&a)));
    }
    let s = one_line(&it.summary, lim.summary_runes);
    if !s.is_empty() {
        b.push_str(&format!("\n**Summary**: {}", discord_escape(&s)));
    }
    let link = if it.detail_url.is_empty() {
        String::new()
    } else {
        format!("\n\n[View details]({})", it.detail_url)
    };
    (discord_fit(&b, &link), 1)
}

pub fn discord_fit(body: &str, tail: &str) -> String {
    let budget = DISCORD_CONTENT_LIMIT - (tail.chars().count() as isize);
    let mut out = truncate_html(body, budget);
    out.push_str(tail);
    out
}

pub fn discord_batch_line(it: &Item, idx: usize, lim: Limits) -> String {
    one_line(&discord_batch_line_raw(it, idx, lim), 0)
}

fn discord_batch_line_raw(it: &Item, idx: usize, lim: Limits) -> String {
    let a = asset_line(&it.assets, lim.assets_shown);
    if !a.is_empty() {
        format!("{}. {} · {} — {}", idx, severity_label(&it.severity), it.title(), a)
    } else {
        format!("{}. {} · {}", idx, severity_label(&it.severity), it.title())
    }
}

pub fn discord_batch_title(m: &Message, items: &[Item], total: usize) -> String {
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

/// Discord reads `*_~` and backticks as formatting, so a finding title that
/// contains them would garble the message. Links are written separately.
pub fn discord_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '*' | '_' | '~' | '`' | '|' | '\\' | '>' | '[' | ']' => {
                out.push('\\');
                out.push(c);
            }
            _ => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Map;

    fn cfg(pairs: &[(&str, &str)]) -> ConfigMap {
        let mut m = Map::new();
        for (k, v) in pairs {
            m.insert((*k).to_string(), json!(v));
        }
        m
    }

    #[test]
    fn validates_discord_webhook_urls() {
        let ch = DiscordChannel;
        assert!(ch
            .validate(&cfg(&[(
                "webhook",
                "https://discord.com/api/webhooks/123456789/abcdefghijklmnop"
            )]))
            .is_ok());
        assert!(ch
            .validate(&cfg(&[(
                "webhook",
                "https://canary.discord.com/api/webhooks/1/token"
            )]))
            .is_ok());
        assert_eq!(
            ch.validate(&cfg(&[("webhook", "")])).unwrap_err(),
            "missing Webhook URL"
        );
        assert!(ch
            .validate(&cfg(&[(
                "webhook",
                "https://evil.example.com/api/webhooks/1/token"
            )]))
            .unwrap_err()
            .contains("not a Discord webhook host"));
        assert!(ch
            .validate(&cfg(&[("webhook", "http://discord.com/api/webhooks/1/t")]))
            .unwrap_err()
            .contains("https is required"));
        assert!(ch
            .validate(&cfg(&[("webhook", "https://discord.com/other/1/t")]))
            .unwrap_err()
            .contains("/api/webhooks/"));
        assert!(ch
            .validate(&cfg(&[(
                "webhook",
                "https://discord.com/api/webhooks/1/t?wait=true"
            )]))
            .unwrap_err()
            .contains("query or fragment"));
    }

    #[test]
    fn escapes_markdown_in_finding_titles() {
        assert_eq!(discord_escape("stored *XSS* in _search_"), "stored \\*XSS\\* in \\_search\\_");
        assert_eq!(discord_escape("a `b` [c]"), "a \\`b\\` \\[c\\]");
    }
}
