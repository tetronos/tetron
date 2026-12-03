//! The real `src/packet.rs`, compiled alone so `cargo kani` can check its
//! proof harnesses (FORMAL-007) without building the rest of tetron.

#[path = "../../../src/packet.rs"]
pub mod packet;
