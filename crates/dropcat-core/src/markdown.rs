use pulldown_cmark::{Alignment, Event, Options, Parser, Tag, TagEnd};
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TableAlignment {
    None,
    Left,
    Center,
    Right,
}

impl From<Alignment> for TableAlignment {
    fn from(value: Alignment) -> Self {
        match value {
            Alignment::None => Self::None,
            Alignment::Left => Self::Left,
            Alignment::Center => Self::Center,
            Alignment::Right => Self::Right,
        }
    }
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
        #[serde(skip_serializing_if = "Option::is_none")]
        checked: Option<bool>,
        children: Vec<Node>,
    },
    Table {
        alignments: Vec<TableAlignment>,
        children: Vec<Node>,
    },
    TableHead {
        children: Vec<Node>,
    },
    TableRow {
        children: Vec<Node>,
    },
    TableCell {
        children: Vec<Node>,
    },
    Emphasis {
        children: Vec<Node>,
    },
    Strong {
        children: Vec<Node>,
    },
    Strikethrough {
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
    Item(Option<bool>),
    Table(Vec<TableAlignment>),
    TableHead,
    TableRow,
    TableCell,
    Emphasis,
    Strong,
    Strikethrough,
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
            Self::Item(checked) => Node::Item { checked, children },
            Self::Table(alignments) => Node::Table {
                alignments,
                children,
            },
            Self::TableHead => Node::TableHead { children },
            Self::TableRow => Node::TableRow { children },
            Self::TableCell => Node::TableCell { children },
            Self::Emphasis => Node::Emphasis { children },
            Self::Strong => Node::Strong { children },
            Self::Strikethrough => Node::Strikethrough { children },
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
    let options = Options::ENABLE_TABLES | Options::ENABLE_STRIKETHROUGH | Options::ENABLE_TASKLISTS;
    for (count, (event, range)) in Parser::new_ext(source, options)
        .into_offset_iter()
        .enumerate()
    {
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
                    Tag::Item => Container::Item(None),
                    Tag::Table(alignments) => {
                        if alignments.len() > MAX_NODES {
                            return None;
                        }
                        Container::Table(alignments.into_iter().map(TableAlignment::from).collect())
                    }
                    Tag::TableHead => Container::TableHead,
                    Tag::TableRow => Container::TableRow,
                    Tag::TableCell => Container::TableCell,
                    Tag::Emphasis => Container::Emphasis,
                    Tag::Strong => Container::Strong,
                    Tag::Strikethrough => Container::Strikethrough,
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
                if matches!(tag, TagEnd::Image) {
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
            Event::TaskListMarker(checked) => {
                let slot = match stack.as_mut_slice() {
                    [.., (Container::Item(slot), _)] => Some(slot),
                    [.., (Container::Item(slot), _), (Container::Paragraph, _)] => Some(slot),
                    _ => None,
                };
                if let Some(slot) = slot {
                    if slot.is_none() {
                        *slot = Some(checked);
                    }
                }
                continue;
            }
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
    fn gfm_tables_parse_alignments_rows_and_inline_cells() {
        let source = concat!(
            "| 名称 | 状态 | 大小 | 备注 |\n",
            "| :--- | :---: | ---: | --- |\n",
            "| **doc** | `ok` | 12 KB | [web](https://example.org/doc) |\n",
            "| empty | | ![pic](https://example.org/p.png) | [bad](file:///tmp/x) |\n",
        );
        let nodes = parse(source).unwrap();
        assert_eq!(nodes.len(), 1);
        let Node::Table {
            alignments,
            children,
        } = &nodes[0]
        else {
            panic!("expected table node, got {:?}", nodes[0]);
        };
        assert_eq!(
            alignments,
            &[
                TableAlignment::Left,
                TableAlignment::Center,
                TableAlignment::Right,
                TableAlignment::None,
            ]
        );
        assert_eq!(children.len(), 3);
        let Node::TableHead { children: head } = &children[0] else {
            panic!("expected table_head");
        };
        assert_eq!(head.len(), 4);
        let Node::TableRow { children: row1 } = &children[1] else {
            panic!("expected first table_row");
        };
        assert_eq!(row1.len(), 4);
        assert!(matches!(
            &row1[0],
            Node::TableCell { children } if matches!(&children[0], Node::Strong { .. })
        ));
        assert!(matches!(
            &row1[1],
            Node::TableCell { children } if matches!(&children[0], Node::Code { text } if text == "ok")
        ));
        assert!(matches!(
            &row1[3],
            Node::TableCell { children } if matches!(&children[0], Node::Link { url, .. } if url == "https://example.org/doc")
        ));
        let Node::TableRow { children: row2 } = &children[2] else {
            panic!("expected second table_row");
        };
        assert!(matches!(&row2[1], Node::TableCell { children } if children.is_empty()));
        let json = serde_json::to_string(&nodes).unwrap();
        assert!(json.contains("\"kind\":\"table\""));
        assert!(json.contains("\"alignments\":[\"left\",\"center\",\"right\",\"none\"]"));
        assert!(json.contains("\"kind\":\"table_head\""));
        assert!(json.contains("\"kind\":\"table_row\""));
        assert!(json.contains("\"kind\":\"table_cell\""));
        assert!(!json.contains("example.org/p.png"));
        assert!(!json.contains("file:///"));
    }

    #[test]
    fn gfm_header_only_table_parses() {
        let nodes = parse("| A | B |\n|---|---|\n").unwrap();
        assert_eq!(
            nodes,
            vec![Node::Table {
                alignments: vec![TableAlignment::None, TableAlignment::None],
                children: vec![Node::TableHead {
                    children: vec![
                        Node::TableCell {
                            children: vec![Node::Text { text: "A".into() }],
                        },
                        Node::TableCell {
                            children: vec![Node::Text { text: "B".into() }],
                        },
                    ],
                }],
            }]
        );
    }

    #[test]
    fn gfm_strikethrough_and_task_lists_parse() {
        let nodes = parse("~~旧文案~~\n\n- [x] 已完成\n- [ ] 待处理\n- 普通项\n").unwrap();
        assert_eq!(
            nodes[0],
            Node::Paragraph {
                children: vec![Node::Strikethrough {
                    children: vec![Node::Text {
                        text: "旧文案".into()
                    }],
                }],
            }
        );
        let Node::List { start: None, children } = &nodes[1] else {
            panic!("expected list, got {:?}", nodes[1]);
        };
        assert_eq!(children.len(), 3);
        assert!(matches!(&children[0], Node::Item { checked: Some(true), .. }));
        assert!(matches!(&children[1], Node::Item { checked: Some(false), .. }));
        assert!(matches!(&children[2], Node::Item { checked: None, .. }));

        let plain_item_json = serde_json::to_string(&children[2]).unwrap();
        assert!(!plain_item_json.contains("checked"));
        let checked_json = serde_json::to_string(&children[0]).unwrap();
        assert!(checked_json.contains("\"checked\":true"));

        // Loose task list wraps item contents in paragraphs while keeping checked on the item.
        let loose = parse("- [x] 第一项\n\n- [ ] 第二项\n").unwrap();
        let Node::List { children: loose_items, .. } = &loose[0] else {
            panic!("expected loose list");
        };
        assert!(matches!(
            &loose_items[0],
            Node::Item { checked: Some(true), children } if matches!(&children[0], Node::Paragraph { .. })
        ));
        assert!(matches!(
            &loose_items[1],
            Node::Item { checked: Some(false), children } if matches!(&children[0], Node::Paragraph { .. })
        ));
    }

    #[test]
    fn size_depth_and_event_count_fall_back_to_source() {
        assert!(parse(&"x".repeat(MAX_MESSAGE_TEXT_BYTES + 1)).is_none());
        assert!(parse(&format!("{}x", "> ".repeat(MAX_DEPTH + 1))).is_none());
        assert!(parse(&"*x* ".repeat(MAX_NODES)).is_none());
        assert!(parse("\n").is_none());
    }
}
