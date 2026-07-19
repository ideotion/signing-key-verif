//! EasyKeyzy core library: hashing, checksum parsing, signature verification,
//! and everything else that does not touch the GUI. See the module docs for
//! each area of functionality.

pub mod batch;
pub mod codesign;
pub mod compare;
pub mod discover;
pub mod hashing;
pub mod i18n;
pub mod jobs;
pub mod pgpsig;
pub mod publish;
pub mod settings;
pub mod sums;
pub mod verdict;
pub mod verify;
