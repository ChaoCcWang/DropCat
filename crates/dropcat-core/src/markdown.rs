use pulldown_cmark::{Event, Parser, Tag};
use serde::Serialize;
use url::Url;

use crate::wire::MAX_MESSAGE_TEXT_BYTES;

const MAX_NODES: usize = 2048;
const MAX_DEPTH: usize = 24;
const MAX_LINK_BYTES: usize = 2048;
const MAX_OUTPUT_TEXT: usize = 2 * MAX_MESSAGE_TEXT_BYTES;

/// Only absolute, unambiguous HTTP(S) URLs cross the browser-opening boundary.
pub fn chat_link(raw: &str) -> Option<Url> {
    if raw.len() > MAX_LINK_BYTES
        || raw
            .chars()
            .any(|ch| ch.is_control() || ch.is_whitespace() || ch == '\\')
    {
        return None;
    }
    let (scheme, rest) = raw.split_once("://")?;
    if !(scheme.eq_ignore_ascii_case("https") || scheme.eq_ignore_ascii_case("http"))
        || rest.starts_with('/')
    {
        return None;
    }
    let url = Url::parse(raw).ok()?;
    (url.has_host()
        && url.username().is_empty()
        && url.password().is_none()
        && url.as_str().len() <= MAX_LINK_BYTES)
        .then_some(url)
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Node {
    Paragraph {
        children: Vec<Node>,
    },
    Heading {
        level: u8,
        children: Vec<Node>,
    },
    Quote {
        children: Vec<Node>,
    },
    CodeBlock {
        children: Vec<Node>,
    },
    List {
        start: Option<u64>,
        children: Vec<Node>,
    },
    Item {
        children: Vec<Node>,
    },
    Emphasis {
        children: Vec<Node>,
    },
    Strong {
        children: Vec<Node>,
    },
    Link {
        url: String,
        children: Vec<Node>,
    },
    Group {
        children: Vec<Node>,
    },
    Text {
        text: String,
    },
    Code {
        text: String,
    },
    Break,
}

enum Container {
    Paragraph,
    Heading(u8),
    Quote,
    CodeBlock,
    List(Option<u64>),
    Item,
    Emphasis,
    Strong,
    Link(String),
    Group,
}

impl Container {
    fn node(self, children: Vec<Node>) -> Node {
        match self {
            Self::Paragraph => Node::Paragraph { children },
            Self::Heading(level) => Node::Heading { level, children },
            Self::Quote => Node::Quote { children },
            Self::CodeBlock => Node::CodeBlock { children },
            Self::List(start) => Node::List { start, children },
            Self::Item => Node::Item { children },
            Self::Emphasis => Node::Emphasis { children },
            Self::Strong => Node::Strong { children },
            Self::Link(url) => Node::Link { url, children },
            Self::Group => Node::Group { children },
        }
    }
}

/// `None` means render the original source as plain text. No HTML or external
/// resources are emitted; raw HTML is represented by the same node as text.
pub fn parse(source: &str) -> Option<Vec<Node>> {
    if source.len() > MAX_MESSAGE_TEXT_BYTES {
        return None;
    }
    let mut stack = vec![(Container::Group, Vec::new())];
    let mut image_depth = 0usize;
    let mut bytes_left = MAX_OUTPUT_TEXT;
    for (count, (event, range)) in Parser::new(source).into_offset_iter().enumerate() {
        if count == MAX_NODES {
            return None;
        }
        let node = match event {
            Event::Start(tag) => {
                if stack.len() > MAX_DEPTH {
                    return None;
                }
                let is_image = matches!(&tag, Tag::Image { .. });
                let container = match tag {
                    _ if image_depth > 0 => Container::Group,
                    Tag::Paragraph => Container::Paragraph,
                    Tag::Heading { level, .. } => Container::Heading(level as u8),
                    Tag::BlockQuote(_) => Container::Quote,
                    Tag::CodeBlock(_) => Container::CodeBlock,
                    Tag::List(start) => Container::List(start),
                    Tag::Item => Container::Item,
                    Tag::Emphasis => Container::Emphasis,
                    Tag::Strong => Container::Strong,
                    Tag::Link { dest_url, .. } => match chat_link(&dest_url) {
                        Some(url) => {
                            bytes_left = bytes_left.checked_sub(url.as_str().len())?;
                            Container::Link(url.into())
                        }
                        None => Container::Group,
                    },
                    Tag::Image { .. } | Tag::HtmlBlock => Container::Group,
                    _ => return None,
                };
                if is_image {
                    image_depth += 1;
                }
                stack.push((container, Vec::new()));
                continue;
            }
            Event::End(tag) => {
                if matches!(tag, pulldown_cmark::TagEnd::Image) {
                    image_depth -= 1;
                }
                let (container, children) = stack.pop()?;
                container.node(children)
            }
            Event::Text(text) | Event::Html(text) | Event::InlineHtml(text) => {
                bytes_left = bytes_left.checked_sub(text.len())?;
                Node::Text {
                    text: text.into_string(),
                }
            }
            Event::Code(text) => {
                bytes_left = bytes_left.checked_sub(text.len())?;
                Node::Code {
                    text: text.into_string(),
                }
            }
            Event::HardBreak | Event::SoftBreak => Node::Break,
            Event::Rule => {
                let text = source.get(range)?;
                bytes_left = bytes_left.checked_sub(text.len())?;
                Node::Text {
                    text: text.to_owned(),
                }
            }
            _ => return None,
        };
        stack.last_mut()?.1.push(node);
    }
    let (_, nodes) = stack.pop()?;
    (!nodes.is_empty()).then_some(nodes)
}

const CACHE_CAPACITY: usize = 64;
type Parsed = Option<std::sync::Arc<[Node]>>;

#[derive(Default)]
pub(crate) struct Cache(std::collections::VecDeque<Entry>);

struct Entry {
    sender: String,
    id: String,
    source: String,
    parsed: Parsed,
}

impl Cache {
    pub(crate) fn get(&mut self, message: &dropcat_storage::Message) -> Parsed {
        let existing = self
            .0
            .iter()
            .position(|entry| entry.sender == message.sender_id && entry.id == message.id);
        if message.format != dropcat_storage::MessageFormat::Markdown
            || message.recalled_at.is_some()
        {
            if let Some(index) = existing {
                self.0.remove(index);
            }
            return None;
        }
        if message.text.len() > MAX_MESSAGE_TEXT_BYTES {
            return None;
        }
        if let Some(mut entry) = existing.and_then(|index| self.0.remove(index)) {
            if entry.source != message.text {
                entry.source.clone_from(&message.text);
                entry.parsed = parse(&message.text).map(Into::into);
            }
            let parsed = entry.parsed.clone();
            self.0.push_back(entry);
            return parsed;
        }
        let parsed = parse(&message.text).map(Into::into);
        if self.0.len() == CACHE_CAPACITY {
            self.0.pop_front();
        }
        self.0.push_back(Entry {
            sender: message.sender_id.clone(),
            id: message.id.clone(),
            source: message.text.clone(),
            parsed: parsed.clone(),
        });
        parsed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commonmark_blocks_and_inline_nodes() {
        let nodes = parse("# Title\n\n> **bold** and *italic* with `x`\n> next\n\n3. list\n\n    code?\n\n```rs\n  code\n```\n").unwrap();
        assert!(matches!(&nodes[0], Node::Heading { level: 1, .. }));
        let Node::Quote { children } = &nodes[1] else {
            panic!()
        };
        let Node::Paragraph { children } = &children[0] else {
            panic!()
        };
        assert!(children
            .iter()
            .any(|node| matches!(node, Node::Strong { .. })));
        assert!(children
            .iter()
            .any(|node| matches!(node, Node::Emphasis { .. })));
        assert!(children
            .iter()
            .any(|node| matches!(node, Node::Code { text } if text == "x")));
        assert!(children.contains(&Node::Break));
        assert!(
            matches!(&nodes[2], Node::List { start: Some(3), children } if matches!(children[0], Node::Item { .. }))
        );
        assert!(
            matches!(nodes.last(), Some(Node::CodeBlock { children }) if children == &[Node::Text { text: "  code\n".into() }])
        );
        assert_eq!(
            parse("    indented\n").unwrap(),
            [Node::CodeBlock {
                children: vec![Node::Text {
                    text: "indented\n".into()
                }]
            }]
        );
    }

    #[test]
    fn only_http_links_are_active_and_image_destinations_are_omitted() {
        let nodes = parse("<b>text</b> ![alt](https://example.org/image) [local](file:///tmp/a) [web](https://example.org/a)").unwrap();
        let json = serde_json::to_string(&nodes).unwrap();
        assert!(json.contains("<b>"));
        assert!(json.contains("alt"));
        assert!(!json.contains("example.org/image"));
        assert!(!json.contains("file:///"));
        assert_eq!(json.matches("\"kind\":\"link\"").count(), 1);
        for url in [
            "file:///tmp/a",
            "mailto:a@example.org",
            "//example.org",
            "https:example.org",
            "https:///example.org",
            "https://me@example.org/",
            "https://example.org/\n",
        ] {
            assert!(chat_link(url).is_none(), "{url}");
        }
        assert_eq!(
            chat_link("HTTPS://example.org").unwrap().as_str(),
            "https://example.org/"
        );
    }

    #[test]
    fn cache_reuses_exact_source_only_and_evicts_old_entries() {
        use dropcat_storage::{Direction, Message, MessageFormat, MessageStatus};
        use std::sync::Arc;
        let mut cache = Cache::default();
        let mut message = Message {
            sender_id: "sender".into(),
            id: "first".into(),
            conversation_id: "chat".into(),
            direction: Direction::Incoming,
            text: "**one**".into(),
            format: MessageFormat::Markdown,
            status: MessageStatus::Received,
            created_at: 0,
            recalled_at: None,
            read_at: None,
            sticker: None,
        };
        let first = cache.get(&message).unwrap();
        assert!(Arc::ptr_eq(&first, &cache.get(&message).unwrap()));
        message.text = "*two*".into();
        assert_ne!(first, cache.get(&message).unwrap());
        message.format = MessageFormat::Plain;
        assert!(cache.get(&message).is_none());
        message.format = MessageFormat::Markdown;
        message.text = "*x* ".repeat(MAX_NODES);
        assert!(cache.get(&message).is_none());
        message.text = "**one**".into();
        assert_eq!(first, cache.get(&message).unwrap());
        message.recalled_at = Some(1);
        assert!(cache.get(&message).is_none());
        message.recalled_at = None;
        for n in 0..=CACHE_CAPACITY {
            message.id = n.to_string();
            assert!(cache.get(&message).is_some());
        }
        assert_eq!(cache.0.len(), CACHE_CAPACITY);
        assert_eq!(cache.0.front().unwrap().id, "1");
    }

    #[test]
    fn size_depth_and_event_count_fall_back_to_source() {
        assert!(parse(&"x".repeat(MAX_MESSAGE_TEXT_BYTES + 1)).is_none());
        assert!(parse(&format!("{}x", "> ".repeat(MAX_DEPTH + 1))).is_none());
        assert!(parse(&"*x* ".repeat(MAX_NODES)).is_none());
        assert!(parse("\n").is_none());
    }
}
