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
pub use fulltext::{
    FullTextBatchStats, FullTextIndex, FULLTEXT_MARKER_FILE, FULLTEXT_SCHEMA_VERSION,
    WRITER_HEAP_BYTES,
};
pub use index::{
    CompactRecord, FileIndex, IndexHealthState, IndexHealthStatus, IndexStats, IndexWriterLock,
    IndexedEntry, LiveSearchService, ReconcileDelta, WatchDelta, INDEX_SCHEMA_VERSION,
};
pub use mcp::{
    handle_jsonrpc_line, preview_file, run_stdio_server, run_stdio_server_ipc, PreviewResult,
    MAX_CONCURRENT_CALLS, MAX_MCP_LINE_BYTES,
};
pub use policy::{
    detect_mount_snapshot, detect_network_mounts, parse_mount_snapshot, validate_fulltext_query,
    MountSnapshot, RootMountState, SearchPolicy, MAX_FULLTEXT_CANDIDATES, MAX_QUERY_LEN,
    MAX_QUERY_TERMS, MAX_SEARCH_LIMIT, MAX_SEARCH_OFFSET,
};
pub use query::{
    execute_query, execute_query_with_fulltext, fuzzy_score, fuzzy_score_bytes,
    is_legacy_search_result_json, SearchHit, SearchMode, SearchQuery, SearchResult,
};
pub use safe_open::{open_regular_confined, read_confined_bytes, SafeOpenedFile};
