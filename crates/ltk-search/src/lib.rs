//! File indexing, search, desktop launcher, and local stdio MCP server for LinuxToolKit.

pub mod desktop;
pub mod error;
pub mod index;
pub mod mcp;
pub mod policy;
pub mod query;

pub use desktop::{
    parse_desktop_entry, scan_desktop_entries, search_desktop_entries, BookmarkItem, CommandItem,
    DesktopEntry,
};
pub use error::{Result, SearchError};
pub use index::{FileIndex, IndexStats, IndexedEntry, WatchDelta, INDEX_SCHEMA_VERSION};
pub use mcp::{handle_jsonrpc_line, preview_file, run_stdio_server, PreviewResult};
pub use policy::{detect_network_mounts, SearchPolicy};
pub use query::{execute_query, fuzzy_score, SearchHit, SearchMode, SearchQuery, SearchResult};
