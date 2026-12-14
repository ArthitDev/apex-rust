use std::collections::BTreeMap;

use crate::channel::{cfg_string, CallContext, Channel, ConfigMap, NotifyError};
use crate::event::{Item, Limits, Message};
use crate::http::{parse_url, validate_http_url, GuardedHttpClient};
use crate::markdown::markdown_title;
use crate::render::{asset_line, one_line, pack_item_count, rune_size, truncate_html};
use crate::{severity_label, status_label, KIND_NTFY};

/// ntfy stores one message per request and caps it at 4096 bytes; stay inside
/// that even when a finding summary is long.
pub const NTFY_MESSAGE_LIMIT: isize = 4000;
pub const NTFY_RESERVED_RUNES: isize = 160;
pub const NTFY_DEFAULT_SERVER: &str = "https://ntfy.sh";

#[derive(Debug, Clone, Copy, Default)]
pub struct NtfyChannel;

impl Channel for NtfyChannel {
    fn kind(&self) -> &'static str {
        KIND_NTFY
    }

    fn default_rate_per_min(&self) -> i32 {
        60
    }

    fn secret_keys(&self) -> Vec<&'static str> {
        vec!["token"]
    }

    fn destination_keys(&self) -> Vec<&'static str> {
        vec!["server", "topic"]
    }

    fn validate(&self, cfg: &ConfigMap) -> Result<(), String> {
        let topic = cfg_string(cfg, "topic");
        if topic.is_empty() {
            return Err("missing Topic".to_string());
        }
        if !ntfy_topic_valid(&topic) {
            return Err(
                "invalid Topic: use letters, digits, '-' and '_' only (no slash or space)".to_string(),
            );
        }
        let server = ntfy_server(cfg);
        validate_http_url(&server).map_err(|e| format!("invalid Server URL: {}", e))?;
        let parsed = parse_url(&server).map_err(|e| format!("invalid Server URL: {}", e))?;
        if parsed.scheme != "http" && parsed.scheme != "https" {
            return Err("invalid Server URL: http or https is required".to_string());
        }
        Ok(())
    }

    fn send(&self, ctx: &CallContext, cfg: &ConfigMap, m: &Message) -> Result<usize, NotifyError> {
        if let Err(e) = self.validate(cfg) {
            return Err(NotifyError::permanent(e));
        }
        let (body, kept) = ntfy_text(m);
        let endpoint = ntfy_endpoint(cfg);
        let mut headers = BTreeMap::new();
        headers.insert(
            "Content-Type".to_string(),
            "text/plain; charset=utf-8".to_string(),
        );
        let title = ntfy_header_safe(&markdown_title(m));
        if !title.is_empty() {
            headers.insert("Title".to_string(), title);
        }
        headers.insert("Priority".to_string(), ntfy_priority(cfg).to_string());
        let tags = cfg_string(cfg, "tags");
        if !tags.is_empty() {
            headers.insert("Tags".to_string(), tags.replace(' ', ","));
        }
        let token = cfg_string(cfg, "token");
        if !token.is_empty() {
            headers.insert("Authorization".to_string(), format!("Bearer {token}"));
        }
        GuardedHttpClient::default().do_raw(
            ctx,
            "POST",
            &endpoint,
            Some(&headers),
            body.as_bytes(),
            false,
            8 << 10,
        )?;
        Ok(kept)
    }
}

pub fn ntfy_server(cfg: &ConfigMap) -> String {
    let raw = cfg_string(cfg, "server");
    let base = if raw.is_empty() {
        NTFY_DEFAULT_SERVER.to_string()
    } else {
        raw
    };
    base.trim_end_matches('/').to_string()
}

pub fn ntfy_endpoint(cfg: &ConfigMap) -> String {
    format!("{}/{}", ntfy_server(cfg), cfg_string(cfg, "topic"))
}

/// HTTP header values are single-line ASCII. A finding title can hold any
/// UTF-8 (Thai, Chinese, emoji) and could otherwise break the request line, so
/// the header keeps printable ASCII only and the full title stays in the body.
pub fn ntfy_header_safe(s: &str) -> String {
    let collapsed: String = s
        .chars()
        .map(|c| if (' '..='~').contains(&c) { c } else { ' ' })
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    one_line(&collapsed, 120)
}

/// ntfy topics are URL path segments: no separators, no query characters.
pub fn ntfy_topic_valid(topic: &str) -> bool {
    !topic.is_empty()
        && topic.chars().all(|c| {
            c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.'
        })
}

fn ntfy_priority(cfg: &ConfigMap) -> i32 {
    match cfg_string(cfg, "priority").parse::<i32>() {
        Ok(p) if (1..=5).contains(&p) => p,
        _ => 3,
    }
}

pub fn ntfy_text(m: &Message) -> (String, usize) {
    let lim = m.effective_limits();
    if m.batch {
        let footer = if !m.home_url.is_empty() {
            format!("\n\nView all on the platform: {}", m.home_url)
        } else {
            String::new()
        };
        let kept = pack_item_count(
            &m.items,
            NTFY_MESSAGE_LIMIT,
            NTFY_RESERVED_RUNES,
            &footer,
            rune_size,
            |it, idx| format!("\n{}", ntfy_batch_line(it, idx + 1, lim)),
        );
        let items = &m.items[..kept];
        let mut b = ntfy_batch_title(m, items, m.items.len());
        for (i, it) in items.iter().enumerate() {
            b.push('\n');
            b.push_str(&ntfy_batch_line(it, i + 1, lim));
        }
        return (ntfy_fit(&b, &footer), kept);
    }
    let mut b = markdown_title(m);
    if m.items.is_empty() {
        return (b, 0);
    }
    let it = &m.items[0];
    if it.is_status_change() {
        b.push_str(&format!(
            "\nStatus change: {} → {}",
            status_label(&it.from_status),
            status_label(&it.to_status)
        ));
    }
    if !it.vulnclass.is_empty() && it.vulnclass != it.title() {
        b.push_str(&format!("\nType: {}", one_line(&it.vulnclass, 0)));
    }
    let a = one_line(&asset_line(&it.assets, lim.assets_shown), 0);
    if !a.is_empty() {
        b.push_str(&format!("\nAssets: {}", a));
    }
    let s = one_line(&it.summary, lim.summary_runes);
    if !s.is_empty() {
        b.push_str(&format!("\nSummary: {}", s));
    }
    let link = if it.detail_url.is_empty() {
        String::new()
    } else {
        format!("\n\nView details: {}", it.detail_url)
    };
    (ntfy_fit(&b, &link), 1)
}

pub fn ntfy_fit(body: &str, tail: &str) -> String {
    let budget = NTFY_MESSAGE_LIMIT - (tail.chars().count() as isize);
    let mut out = truncate_html(body, budget);
    out.push_str(tail);
    out
}

pub fn ntfy_batch_line(it: &Item, idx: usize, lim: Limits) -> String {
    one_line(&ntfy_batch_line_raw(it, idx, lim), 0)
}

fn ntfy_batch_line_raw(it: &Item, idx: usize, lim: Limits) -> String {
    let a = asset_line(&it.assets, lim.assets_shown);
    if !a.is_empty() {
        format!("{}. {} · {} — {}", idx, severity_label(&it.severity), it.title(), a)
    } else {
        format!("{}. {} · {}", idx, severity_label(&it.severity), it.title())
    }
}

pub fn ntfy_batch_title(m: &Message, items: &[Item], total: usize) -> String {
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Map};

    fn cfg(pairs: &[(&str, &str)]) -> ConfigMap {
        let mut m = Map::new();
        for (k, v) in pairs {
            m.insert((*k).to_string(), json!(v));
        }
        m
    }

    #[test]
    fn builds_endpoints_from_server_and_topic() {
        assert_eq!(
            ntfy_endpoint(&cfg(&[("topic", "apex-alerts")])),
            "https://ntfy.sh/apex-alerts"
        );
        assert_eq!(
            ntfy_endpoint(&cfg(&[
                ("server", "http://ntfy.lan:8080/"),
                ("topic", "sec_ops"),
            ])),
            "http://ntfy.lan:8080/sec_ops"
        );
    }

    #[test]
    fn validates_topic_and_server() {
        let ch = NtfyChannel;
        assert!(ch.validate(&cfg(&[("topic", "apex-alerts")])).is_ok());
        assert_eq!(
            ch.validate(&cfg(&[("topic", "")])).unwrap_err(),
            "missing Topic"
        );
        assert!(ch
            .validate(&cfg(&[("topic", "bad/topic")]))
            .unwrap_err()
            .contains("invalid Topic"));
        assert!(ch
            .validate(&cfg(&[("topic", "ok"), ("server", "ftp://example.com")]))
            .unwrap_err()
            .contains("http or https"));
    }

    #[test]
    fn header_title_stays_single_line_ascii() {
        assert_eq!(ntfy_header_safe("Found *XSS*\r\nin search"), "Found *XSS* in search");
        // Non-ASCII titles would corrupt the request line; the body keeps them.
        assert_eq!(ntfy_header_safe("พบช่องโหว่ XSS"), "XSS");
        assert_eq!(ntfy_header_safe(""), "");
        assert_eq!(ntfy_header_safe("ข้อความทั้งหมด"), "");
    }

    #[test]
    fn priority_falls_back_to_normal() {
        assert_eq!(ntfy_priority(&cfg(&[("priority", "5")])), 5);
        assert_eq!(ntfy_priority(&cfg(&[("priority", "9")])), 3);
        assert_eq!(ntfy_priority(&cfg(&[])), 3);
    }
}
