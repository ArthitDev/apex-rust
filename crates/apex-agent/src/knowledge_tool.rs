use std::sync::Arc;

use serde_json::{Map, Value, json};

use crate::core::{
    int_prop, obj_schema, str_prop, ApexCoreTool, ApexSpecTool, ApexToolContext, ApexToolResult,
};

#[derive(Debug, Clone, Default)]
pub struct ApexKnowledgeEntry {
    pub id: String,
    pub source: String,
    pub name: String,
    pub category: String,
    pub description: String,
    pub url: String,
    pub truncated: bool,
}

pub fn builtin_knowledge_pack() -> Vec<ApexKnowledgeEntry> {
    vec![
        ApexKnowledgeEntry {
            id: "T1190".to_string(),
            source: "attack".to_string(),
            name: "Exploit Public-Facing Application".to_string(),
            category: "Initial Access".to_string(),
            description: "Adversaries may attempt to exploit a weakness in an Internet-facing host or system to initially access a network.".to_string(),
            url: "https://attack.mitre.org/techniques/T1190/".to_string(),
            truncated: false,
        },
        ApexKnowledgeEntry {
            id: "WSTG-ATHN-01".to_string(),
            source: "wstg".to_string(),
            name: "Testing for Credentials Transported over an Encrypted Channel".to_string(),
            category: "Authentication Testing".to_string(),
            description: "Verify that credentials are protected in transit using strong TLS.".to_string(),
            url: "https://owasp.org/www-project-web-security-testing-guide/stable/4-Web_Application_Security_Testing/04-Authentication_Testing/01-Testing_for_Credentials_Transported_over_an_Encrypted_Channel".to_string(),
            truncated: false,
        },
        ApexKnowledgeEntry {
            id: "CWE-79".to_string(),
            source: "cwe".to_string(),
            name: "Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')".to_string(),
            category: "Injection".to_string(),
            description: "The product does not neutralize or incorrectly neutralizes user-controllable input before it is placed in output that is used as a web page.".to_string(),
            url: "https://cwe.mitre.org/data/definitions/79.html".to_string(),
            truncated: false,
        },
        ApexKnowledgeEntry {
            id: "CWE-89".to_string(),
            source: "cwe".to_string(),
            name: "Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')".to_string(),
            category: "Injection".to_string(),
            description: "The product constructs all or part of an SQL command using externally-influenced input from an upstream component without neutralizing special elements.".to_string(),
            url: "https://cwe.mitre.org/data/definitions/89.html".to_string(),
            truncated: false,
        },
        ApexKnowledgeEntry {
            id: "CAPEC-66".to_string(),
            source: "capec".to_string(),
            name: "SQL Injection".to_string(),
            category: "Standard".to_string(),
            description: "This attack exploits target software that constructs SQL statements based on user input.".to_string(),
            url: "https://capec.mitre.org/data/definitions/66.html".to_string(),
            truncated: false,
        },
    ]
}

pub fn search_knowledge(
    source: &str,
    query: &str,
    limit: usize,
) -> anyhow::Result<(Vec<ApexKnowledgeEntry>, usize)> {
    let src = source.trim().to_ascii_lowercase();
    let pack = apex_support::knowledge::default_pack().map_err(|e| anyhow::anyhow!("{e}"))?;
    let (entries, total) = pack
        .search(&src, query, limit)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let matched = entries
        .into_iter()
        .map(|e| ApexKnowledgeEntry {
            id: e.id,
            source: src.clone(),
            name: e.name,
            category: e.category.join(", "),
            description: e.description,
            url: e.url,
            truncated: e.truncated,
        })
        .collect();
    Ok((matched, total))
}

pub fn knowledge_lookup_tool() -> Arc<dyn ApexCoreTool> {
    let mut props = Map::new();
    props.insert(
        "source".to_string(),
        str_prop("taxonomy to search: attack, wstg, cwe or capec"),
    );
    props.insert(
        "query".to_string(),
        str_prop("entry id (for example T1190, WSTG-ATHN-01, CWE-79, CAPEC-66) or keywords"),
    );
    props.insert(
        "limit".to_string(),
        int_prop("maximum matches, default 5, max 20"),
    );
    Arc::new(ApexSpecTool {
        name: "knowledge_lookup".to_string(),
        description: "Look up a stable security taxonomy entry by id or keyword. Sources: attack (MITRE ATT&CK technique), wstg (OWASP Web Security Testing Guide test), cwe (MITRE Common Weakness Enumeration), capec (MITRE Common Attack Pattern Enumeration and Classification). Use it to choose a test or technique while planning, or to cite an id when reporting a finding or fact. Returns id, name, category, a capped description and the canonical url; truncated=true means the full text is at the url. Read-only.".to_string(),
        input_schema: obj_schema(props, &["source", "query"]),
        read_only: true,
        concurrency_safe: true,
        accepts_raw_input: false,
        run: Arc::new(knowledge_lookup_run),
    })
}

pub fn knowledge_lookup_run(
    input: Value,
    _tc: Option<&ApexToolContext>,
) -> anyhow::Result<ApexToolResult> {
    let source = input
        .get("source")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let query = input
        .get("query")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let limit = input.get("limit").and_then(|v| v.as_i64()).unwrap_or(5).max(0) as usize;
    let (matches, total) = match search_knowledge(&source, &query, limit) {
        Ok(r) => r,
        Err(e) => return Ok(ApexToolResult::errorf(e.to_string())),
    };
    let matches_json: Vec<Value> = matches
        .into_iter()
        .map(|m| {
            json!({
                "id": m.id,
                "name": m.name,
                "category": m.category,
                "description": m.description,
                "url": m.url,
                "truncated": m.truncated,
            })
        })
        .collect();
    ApexToolResult::json(&json!({
        "source": source,
        "query": query,
        "matches": matches_json,
        "total": total,
    }))
}
