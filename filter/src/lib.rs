mod admission;

use admission::{Config as AdmissionConfig, Mode, Window};
use log::{info, warn};
use proxy_wasm::traits::*;
use proxy_wasm::types::*;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{json, value::RawValue};
use std::{cell::RefCell, rc::Rc, time::UNIX_EPOCH};

const MAX_BODY_BYTES: usize = 64 * 1024;

proxy_wasm::main! {{
    proxy_wasm::set_log_level(LogLevel::Info);
    proxy_wasm::set_root_context(|_| -> Box<dyn RootContext> {
        Box::new(FilterRoot::default())
    });
}}

#[derive(Default)]
struct FilterRoot {
    config: FilterConfig,
    window: Rc<RefCell<Window>>,
}

#[derive(Clone, Default)]
struct FilterConfig {
    rules: Vec<Rule>,
    log_only: bool,
    admission: Option<AdmissionConfig>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Rule {
    #[serde(rename = "match")]
    matcher: RuleMatch,
    action: RuleAction,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleMatch {
    operation: Option<String>,
    namespace: Option<String>,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
enum RuleAction {
    Allow,
    Block,
}

#[derive(Debug, Deserialize)]
struct JsonRpcRequest {
    jsonrpc: String,
    #[serde(default, deserialize_with = "present_raw")]
    id: Option<Box<RawValue>>,
    method: String,
    #[serde(default, deserialize_with = "present_raw")]
    params: Option<Box<RawValue>>,
}

fn present_raw<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Box<RawValue>>, D::Error> {
    Box::<RawValue>::deserialize(deserializer).map(Some)
}

#[derive(Debug)]
struct OperationContext {
    operation: String,
    namespace: Option<String>,
    id: Option<Box<RawValue>>,
}

#[derive(Debug, PartialEq)]
struct RuleVerdict {
    action: RuleAction,
    reason: String,
}

impl Context for FilterRoot {}

impl RootContext for FilterRoot {
    fn on_configure(&mut self, _config_size: usize) -> bool {
        let Some(config_bytes) = self.get_plugin_configuration() else {
            warn!("missing filter configuration");
            return false;
        };
        let Ok(raw) = std::str::from_utf8(&config_bytes) else {
            warn!("filter configuration is not UTF-8");
            return false;
        };

        match parse_config(raw) {
            Ok(config) => {
                info!(
                    "filter configured: rules={}, log_only={}",
                    config.rules.len(),
                    config.log_only
                );
                self.config = config;
                self.window = Rc::new(RefCell::new(Window::default()));
                true
            }
            Err(error) => {
                warn!("invalid filter configuration: {error}");
                false
            }
        }
    }

    fn create_http_context(&self, context_id: u32) -> Option<Box<dyn HttpContext>> {
        Some(Box::new(FilterStream {
            config: self.config.clone(),
            window: self.window.clone(),
            context_id,
            completed: None,
        }))
    }

    fn get_type(&self) -> Option<ContextType> {
        Some(ContextType::HttpContext)
    }
}

struct FilterStream {
    config: FilterConfig,
    window: Rc<RefCell<Window>>,
    context_id: u32,
    completed: Option<Action>,
}

impl Context for FilterStream {}

impl HttpContext for FilterStream {
    fn on_http_request_headers(&mut self, _num_headers: usize, end_of_stream: bool) -> Action {
        if end_of_stream {
            return self.reject_invalid(400, -32600, "request body unavailable", "invalid_request");
        }
        Action::Continue
    }

    fn on_http_request_body(&mut self, body_size: usize, end_of_stream: bool) -> Action {
        if let Some(action) = self.completed {
            return action;
        }
        if body_size > MAX_BODY_BYTES {
            return self.reject_invalid(
                413,
                -32600,
                "request body exceeds inspection limit",
                "body_limit",
            );
        }
        if !end_of_stream {
            return self.reject_invalid(
                400,
                -32600,
                "request body must be fully buffered",
                "incomplete_body",
            );
        }
        let Some(body) = self.get_http_request_body(0, body_size) else {
            return self.reject_invalid(400, -32600, "request body unavailable", "invalid_request");
        };
        let context = match parse_json_rpc(&body) {
            Ok(context) => context,
            Err((code, reason)) => {
                return self.reject_invalid(400, code, reason, "invalid_request")
            }
        };
        self.inspect(context)
    }

    fn on_http_request_trailers(&mut self, _num_trailers: usize) -> Action {
        if let Some(action) = self.completed {
            return action;
        }
        self.reject_invalid(
            400,
            -32600,
            "request trailers are unsupported",
            "incomplete_body",
        )
    }
}

impl FilterStream {
    fn inspect(&mut self, context: OperationContext) -> Action {
        let verdict = evaluate_rules(&context, &self.config.rules);
        if verdict.action == RuleAction::Block {
            if self.config.log_only {
                self.completed = Some(Action::Continue);
                self.record(Some(&context.operation), "would_deny", "static_policy");
                return Action::Continue;
            }
            self.completed = Some(Action::Pause);
            self.record(Some(&context.operation), "deny", "static_policy");
            return self.reject(403, -32601, &verdict.reason, context.id.as_deref());
        }

        if let Some(admission) = self
            .config
            .admission
            .as_ref()
            .filter(|c| c.method == context.operation)
        {
            let seconds = self
                .get_current_time()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let admitted = self.window.borrow_mut().admit(admission, seconds);
            if !admitted {
                if admission.mode == Mode::Shadow {
                    self.completed = Some(Action::Continue);
                    self.record(Some(&context.operation), "would_deny", "admission_limit");
                    return Action::Continue;
                }
                self.completed = Some(Action::Pause);
                self.record(Some(&context.operation), "deny", "admission_limit");
                return self.reject(
                    429,
                    -32001,
                    "admission limit exceeded",
                    context.id.as_deref(),
                );
            }
            self.completed = Some(Action::Continue);
            self.record(Some(&context.operation), "allow", "within_budget");
            return Action::Continue;
        }

        self.completed = Some(Action::Continue);
        self.record(Some(&context.operation), "allow", "static_policy");
        Action::Continue
    }

    fn record(&self, method: Option<&str>, decision: &str, reason: &str) {
        let truncated = method.is_some_and(|method| method.chars().count() > 128);
        let method = method.map(|method| method.chars().take(128).collect::<String>());
        info!(
            "warden_event {}",
            json!({
                "context_id": self.context_id,
                "method": method,
                "method_truncated": truncated,
                "decision": decision,
                "reason": reason,
                "identity": null
            })
        );
    }

    fn reject_invalid(&mut self, status: u32, code: i64, message: &str, reason: &str) -> Action {
        self.completed = Some(Action::Pause);
        self.record(None, "deny", reason);
        let null = RawValue::from_string("null".to_owned()).expect("null is valid JSON");
        self.reject(status, code, message, Some(&null))
    }

    fn reject(&mut self, status: u32, code: i64, message: &str, id: Option<&RawValue>) -> Action {
        self.completed = Some(Action::Pause);
        match id {
            Some(id) => {
                let body = format_json_rpc_error(code, message, id);
                self.send_http_response(
                    status,
                    vec![("content-type", "application/json")],
                    Some(&body),
                );
            }
            None => self.send_http_response(204, vec![], None),
        }
        Action::Pause
    }
}

fn parse_json_rpc(body: &[u8]) -> Result<OperationContext, (i64, &'static str)> {
    std::str::from_utf8(body).map_err(|_| (-32700, "invalid JSON"))?;
    let invalid = || {
        if serde_json::from_slice::<&RawValue>(body).is_err() {
            (-32700, "invalid JSON")
        } else {
            (-32600, "invalid JSON-RPC request")
        }
    };
    if body
        .iter()
        .copied()
        .find(|byte| !matches!(byte, b' ' | b'\n' | b'\r' | b'\t'))
        != Some(b'{')
    {
        return Err(invalid());
    }
    let request: JsonRpcRequest = serde_json::from_slice(body).map_err(|_| invalid())?;
    if request.jsonrpc != "2.0"
        || request.method.is_empty()
        || !request
            .params
            .as_ref()
            .is_none_or(|params| matches!(params.get().as_bytes()[0], b'[' | b'{'))
        || !request
            .id
            .as_ref()
            .is_none_or(|id| matches!(id.get().as_bytes()[0], b'"' | b'-' | b'0'..=b'9' | b'n'))
    {
        return Err((-32600, "invalid JSON-RPC request"));
    }
    Ok(OperationContext {
        namespace: request
            .method
            .split_once('_')
            .map(|(namespace, _)| namespace.to_owned()),
        operation: request.method,
        id: request.id,
    })
}

fn evaluate_rules(context: &OperationContext, rules: &[Rule]) -> RuleVerdict {
    for rule in rules {
        let operation_matches = rule
            .matcher
            .operation
            .as_deref()
            .is_none_or(|operation| operation == "*" || operation == context.operation);
        let namespace_matches = rule
            .matcher
            .namespace
            .as_deref()
            .is_none_or(|namespace| context.namespace.as_deref() == Some(namespace));
        if operation_matches && namespace_matches {
            return RuleVerdict {
                action: rule.action,
                reason: format!("matched policy rule for {}", context.operation),
            };
        }
    }
    RuleVerdict {
        action: RuleAction::Block,
        reason: "no policy rule matched".to_owned(),
    }
}

#[derive(Serialize)]
struct ErrorResponse<'a> {
    jsonrpc: &'static str,
    id: &'a RawValue,
    error: ErrorDetail<'a>,
}

#[derive(Serialize)]
struct ErrorDetail<'a> {
    code: i64,
    message: &'a str,
}

fn format_json_rpc_error(code: i64, message: &str, id: &RawValue) -> Vec<u8> {
    serde_json::to_vec(&ErrorResponse {
        jsonrpc: "2.0",
        id,
        error: ErrorDetail { code, message },
    })
    .expect("JSON-RPC error serialization cannot fail")
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    rules: Vec<Rule>,
    #[serde(default)]
    log_only: bool,
    #[serde(default)]
    admission: Option<AdmissionConfig>,
}

fn parse_config(raw: &str) -> Result<FilterConfig, String> {
    let config: RawConfig = serde_json::from_str(raw).map_err(|error| error.to_string())?;
    if config.rules.is_empty() {
        return Err("at least one rule is required".to_owned());
    }
    if config
        .rules
        .iter()
        .any(|rule| rule.matcher.operation.is_none() && rule.matcher.namespace.is_none())
    {
        return Err("each rule must match an operation or namespace".to_owned());
    }
    if let Some(admission) = &config.admission {
        admission.validate().map_err(str::to_owned)?;
    }
    Ok(FilterConfig {
        rules: config.rules,
        log_only: config.log_only,
        admission: config.admission,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    fn context(operation: &str) -> OperationContext {
        OperationContext {
            operation: operation.to_owned(),
            namespace: operation
                .split_once('_')
                .map(|(namespace, _)| namespace.to_owned()),
            id: Some(RawValue::from_string("1".to_owned()).unwrap()),
        }
    }

    fn rules() -> Vec<Rule> {
        vec![
            Rule {
                matcher: RuleMatch {
                    operation: None,
                    namespace: Some("debug".to_owned()),
                },
                action: RuleAction::Block,
            },
            Rule {
                matcher: RuleMatch {
                    operation: Some("*".to_owned()),
                    namespace: None,
                },
                action: RuleAction::Allow,
            },
        ]
    }

    #[test]
    fn parses_operation_context() {
        let parsed = parse_json_rpc(
            br#"{"jsonrpc":"2.0","id":7,"method":"eth_getBalance","params":["0x0"]}"#,
        )
        .unwrap();
        assert_eq!(parsed.operation, "eth_getBalance");
        assert_eq!(parsed.namespace.as_deref(), Some("eth"));
        assert_eq!(parsed.id.as_ref().unwrap().get(), "7");
    }

    #[test]
    fn distinguishes_missing_and_null_id() {
        assert!(
            parse_json_rpc(br#"{"jsonrpc":"2.0","method":"eth_chainId"}"#)
                .unwrap()
                .id
                .is_none()
        );
        assert_eq!(
            parse_json_rpc(br#"{"jsonrpc":"2.0","id":null,"method":"eth_chainId"}"#)
                .unwrap()
                .id
                .unwrap()
                .get(),
            "null"
        );
    }

    #[test]
    fn rejects_malformed_and_batch_requests() {
        assert_eq!(
            parse_json_rpc(b"not json").unwrap_err(),
            (-32700, "invalid JSON")
        );
        assert_eq!(
            parse_json_rpc(b"[{]").unwrap_err(),
            (-32700, "invalid JSON")
        );
        for body in [
            &br#"[{"jsonrpc":"2.0","method":"eth_chainId"}]"#[..],
            br#"{"jsonrpc":"2.0","id":true,"method":"eth_chainId","params":[]}"#,
            br#"{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":"bad"}"#,
            br#"{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":null}"#,
            br#"{"jsonrpc":"2.0","id":1,"method":"eth_chainId","method":"debug_traceTransaction"}"#,
        ] {
            assert_eq!(
                parse_json_rpc(body).unwrap_err(),
                (-32600, "invalid JSON-RPC request")
            );
        }
    }

    #[test]
    fn rejects_positional_requests_and_object_ids() {
        assert!(parse_json_rpc(br#"["2.0",1,"eth_getBlockReceipts",[]]"#).is_err());
        assert!(parse_json_rpc(br#"{"jsonrpc":"2.0","id":{"$serde_json::private::Number":"1"},"method":"eth_getBlockReceipts"}"#).is_err());
        assert!(parse_json_rpc(br#"{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":{"$serde_json::private::Number":"1"}}"#).is_ok());
    }

    #[test]
    fn rejects_invalid_utf8_in_ignored_values() {
        for body in [
            &b"{\"jsonrpc\":\"2.0\",\"method\":\"eth_call\",\"extra\":\"\xff\"}"[..],
            &b"{\"jsonrpc\":\"2.0\",\"method\":\"eth_call\",\"extra\":{\"nested\":\"\xff\"}}"[..],
        ] {
            assert_eq!(parse_json_rpc(body).unwrap_err(), (-32700, "invalid JSON"));
        }
    }

    #[test]
    fn preserves_large_integer_ids() {
        let request =
            parse_json_rpc(br#"{"jsonrpc":"2.0","id":18446744073709551617,"method":"debug_test"}"#)
                .unwrap();
        let response = format_json_rpc_error(-32601, "blocked", request.id.as_deref().unwrap());
        assert!(std::str::from_utf8(&response)
            .unwrap()
            .contains("18446744073709551617"));
    }

    #[test]
    fn applies_first_matching_rule() {
        assert_eq!(
            evaluate_rules(&context("debug_traceTransaction"), &rules()).action,
            RuleAction::Block
        );
        assert_eq!(
            evaluate_rules(&context("eth_chainId"), &rules()).action,
            RuleAction::Allow
        );
        assert_eq!(
            evaluate_rules(&context("eth_chainId"), &[]).action,
            RuleAction::Block
        );
    }

    #[test]
    fn rejects_invalid_configuration() {
        for config in [
            r#"{"rules":[]}"#,
            r#"{"rules":[{"match":{},"action":"allow"}]}"#,
            r#"{"rules":[{"match":{"operaton":"*"},"action":"allow"}]}"#,
            r#"{"rules":[{"match":{"operation":"*"},"action":"allow"}],"log_ony":true}"#,
            r#"{"rules":[{"match":{"operation":"*"},"action":"allow"}],"admission":{"method":"*","max_requests":1,"window_seconds":1,"mode":"enforce"}}"#,
            r#"{"rules":[{"match":{"operation":"*"},"action":"allow"}],"admission":{"method":"eth_call","max_requests":0,"window_seconds":1,"mode":"enforce"}}"#,
            r#"{"rules":[{"match":{"operation":"*"},"action":"allow"}],"admission":{"method":"eth_call","max_requests":1,"window_seconds":0,"mode":"enforce"}}"#,
            r#"{"rules":[{"match":{"operation":"*"},"action":"allow"}],"admission":{"method":"eth_call","max_requests":1,"window_seconds":1,"mode":"unknown"}}"#,
        ] {
            assert!(parse_config(config).is_err(), "{config}");
        }
        assert!(
            parse_config(r#"{"rules":[{"match":{"operation":"*"},"action":"allow"}]}"#)
                .unwrap()
                .admission
                .is_none()
        );
    }

    #[test]
    fn formats_json_rpc_error_with_request_id() {
        let id = RawValue::from_string("7".to_owned()).unwrap();
        let value: Value =
            serde_json::from_slice(&format_json_rpc_error(-32601, "blocked", &id)).unwrap();
        assert_eq!(value["id"], json!(7));
        assert_eq!(value["error"]["code"], json!(-32601));
        assert_eq!(value["error"]["message"], "blocked");
    }
}
