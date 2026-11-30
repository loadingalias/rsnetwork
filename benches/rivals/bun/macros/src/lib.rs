//! The string-map macros of Bun's `bun_core_macros`, with the two entry points of its `lib.rs`.
#![allow(warnings, clippy::all)]

use proc_macro::TokenStream;

#[path = "../../../target/src/bun/src/bun_core_macros/comptime_string_map.rs"]
mod comptime_string_map;

#[proc_macro]
pub fn comptime_string_map_impl(input: TokenStream) -> TokenStream {
    comptime_string_map::expand_map(input.into())
        .unwrap_or_else(|e| e.to_compile_error())
        .into()
}

#[proc_macro]
pub fn comptime_string_set_impl(input: TokenStream) -> TokenStream {
    comptime_string_map::expand_set(input.into())
        .unwrap_or_else(|e| e.to_compile_error())
        .into()
}
