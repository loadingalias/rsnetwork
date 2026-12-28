//! What the root tests share. The suites that the bindings include take `base` and `tls` by path,
//! because a binding has no `os-entropy` feature.

mod base;
#[cfg(feature = "os-entropy")]
pub(crate) mod tls;

pub(crate) use base::*;
