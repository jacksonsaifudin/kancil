//! Property tests for the core invariants: budget reservation fits,
//! cost rounding, USD parsing, jail path validation, truncation pairing.

use kancil::jail::path_components;
use kancil::{
    cost_micro, parse_usd_to_micro, reservation_fits, truncate_messages, ChatMessage, ToolCall,
};
use proptest::prelude::*;

proptest! {
    /// A reservation fits iff settled+reserved+call_started+unknown+new
    /// stays within the cap; fitting reservations never break the cap.
    #[test]
    fn budget_invariant(
        settled in 0i64..1_000_000,
        reserved in 0i64..1_000_000,
        call_started in 0i64..1_000_000,
        unknown in 0i64..1_000_000,
        add in 0i64..1_000_000,
        cap in 0i64..4_000_000,
    ) {
        let used = settled + reserved + call_started + unknown;
        let fits = reservation_fits(used, add, cap);
        prop_assert_eq!(fits, used + add <= cap);
        if fits {
            prop_assert!(used + add <= cap);
        }
    }

    /// Cost rounding is a ceiling: never understates, overstates by
    /// less than one micro-unit per 1k-token block.
    #[test]
    fn cost_micro_is_ceiling(price in 0i64..10_000_000, tokens in 0i64..100_000) {
        let cost = cost_micro(price, tokens);
        if price == 0 || tokens == 0 {
            prop_assert_eq!(cost, 0);
        } else {
            prop_assert!(cost * 1000 >= price * tokens);
            prop_assert!((cost - 1) * 1000 < price * tokens);
        }
    }

    /// USD decimal parsing round-trips through micro formatting.
    #[test]
    fn usd_parse_roundtrip(micro in 0i64..100_000_000) {
        let text = format!("{}.{:06}", micro / 1_000_000, micro % 1_000_000);
        prop_assert_eq!(parse_usd_to_micro(&text).unwrap(), micro);
    }

    /// Jail paths: any accepted path has no .., no empty, no absolute
    /// component; traversal forms are always rejected.
    #[test]
    fn jail_path_validation(
        parts in prop::collection::vec("[a-zA-Z0-9._-]{1,12}", 0..5),
        prefix in prop::sample::select(vec!["", "/", "../", "a/../../", "./"]),
    ) {
        let path = format!("{}{}", prefix, parts.join("/"));
        if let Ok(components) = path_components(&path) {
            prop_assert!(!path.starts_with('/'));
            for comp in &components {
                prop_assert!(comp != ".." && comp != "." && !comp.is_empty());
            }
        }
        if prefix == "/" || prefix.contains("..") {
            prop_assert!(path_components(&path).is_err());
        }
    }

    /// Truncation never orphans a tool result or dangles a tool call,
    /// and always keeps the system prompt + task statement.
    #[test]
    fn truncation_pairing(pairs in 0usize..12, max_tokens in 50u64..5000) {
        let mut messages = vec![
            ChatMessage::new("system", "sys"),
            ChatMessage::new("user", "task statement"),
        ];
        for i in 0..pairs {
            let mut assistant = ChatMessage::new("assistant", &"x".repeat(120));
            assistant.tool_calls = vec![ToolCall {
                id: format!("call-{i}"),
                name: "file_read".to_string(),
                arguments: serde_json::json!({"path": "a.txt"}),
            }];
            messages.push(assistant);
            messages.push(ChatMessage::tool_result(
                &format!("call-{i}"),
                &"y".repeat(120),
            ));
        }
        let (out, _before, _after) = truncate_messages(&messages, max_tokens);
        prop_assert_eq!(&out[0].role, "system");
        prop_assert_eq!(&out[1].content, "task statement");
        for (i, m) in out.iter().enumerate() {
            if m.role == "tool" {
                prop_assert!(i > 0 && !out[i - 1].tool_calls.is_empty());
            }
            if !m.tool_calls.is_empty() {
                prop_assert!(i + 1 < out.len() && out[i + 1].role == "tool");
            }
        }
    }
}
