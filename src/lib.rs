//! abigate core library.
//!
//! Phase 1 intentionally exposes the frozen contracts and target model. Later
//! phases plug ELF/archive/image analysis into the same report model.

pub mod analyze;
pub mod cli;
pub mod cpu;
pub mod ehframe;
pub mod elf;
pub mod error;
pub mod evaluate;
pub mod input;
pub mod model;
pub mod report;
pub mod scan;
pub mod targets;
