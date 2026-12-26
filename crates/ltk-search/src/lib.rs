//! File indexing, persistent Tantivy full-text search, XDG launcher, `openat2` confinement,
//! and local stdio MCP server for LinuxToolKit.

pub mod desktop;
pub mod error;
pub mod fulltext;
pub mod index;
pub mod mcp;
pub mod policy;
pub mod query;
pub mod safe_open;

pub use desktop::{
    launch_desktop_entry, open_bookmark, parse_desktop_entry, run_command_item,
    scan_desktop_entries, search_desktop_entries, xdg_application_dirs, BookmarkItem,
    BookmarkStore, CommandItem, CommandStore, DesktopEntry,
};
pub use error::{Result, SearchError};
pub use fulltext::{FullTextIndex, WRITER_HEAP_BYTES};
pub use index::{
    CompactRecord, FileIndex, IndexStats, IndexedEntry, LiveSearchService, WatchDelta,
    INDEX_SCHEMA_VERSION,
};
pub use mcp::{handle_jsonrpc_line, preview_file, run_stdio_server, PreviewResult, MAX_MCP_LINE_BYTES};
pub use policy::{detect_network_mounts, SearchPolicy};
pub use query::{
    execute_query, execute_query_with_fulltext, fuzzy_score, fuzzy_score_bytes, SearchHit,
    SearchMode, SearchQuery, SearchResult,
};
pub use safe_open::{open_regular_confined, read_confined_bytes, SafeOpenedFile};
