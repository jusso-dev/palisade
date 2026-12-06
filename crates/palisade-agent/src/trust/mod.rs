//! Agent-side trust runtime: installer sessions (#114), location ACL/archive
//! crawl (#116), and trusted-principal group evaluation (#118).

#![forbid(unsafe_code)]

pub mod crawl;
pub mod installer_session;
pub mod principal;
