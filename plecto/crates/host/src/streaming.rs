//! Experimental streaming body-filter runtime (direction_0003 gates 1+2), behind the
//! `streaming-body` feature (OFF by default). It drives an async `stream<u8>` body filter on
//! wasmtime's component-model-async: the host feeds the request body as a stream, the guest pulls it
//! lazily (no whole-body buffer on either side) and returns continue / short-circuit.
//!
//! This deliberately stays OUT of the shipped `plecto:filter@0.1.0` path. It carries the same
//! sandbox discipline as the sync host — epoch deadline + per-instance memory cap (ADR 000006) — and
//! lends a MINIMAL WASI slice: the `wasi:http/proxy` interfaces plus the rest of `wasi:cli` the std
//! guest's runtime imports (io / clocks / random / cli), each inert under an empty `WasiCtx`. It
//! deliberately adds NO filesystem and NO sockets, so those stay denied (security audit F-002; aligns
//! with the `wasi:http/middleware` convergence, ADR 000020). Server-side body-path wiring is a later
//! increment (it is coupled to the spawn_blocking removal, ADR 000021 §4).

use anyhow::Result;
use wasmtime::component::{Component, Linker, ResourceTable, StreamReader};
use wasmtime::{Config, Engine, Store, StoreLimits, StoreLimitsBuilder};
use wasmtime_wasi::{WasiCtx, WasiCtxBuilder, WasiCtxView, WasiView};

use crate::engine::EpochTicker;

mod bindings {
    // Vendored copy of `plecto/wit-streaming/` — see `crate::bindings`'s comment in lib.rs.
    wasmtime::component::bindgen!({
        path: "wit-streaming",
        world: "streaming-filter",
        exports: { default: async },
    });
}

use bindings::exports::plecto::filter_streaming::body_filter::RequestBodyDecision;

/// The host-visible outcome of a streaming body filter (the guest's decision, lowered to owned data).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamingDecision {
    /// Forward the body to the upstream unchanged.
    Continue,
    /// Stop the chain and synthesise this response (the filter inspected the body and rejected it).
    ShortCircuit { status: u16, body: Vec<u8> },
}

/// Sandbox bounds for one streaming run (ADR 000006).
pub struct StreamingLimits {
    /// Per-instance linear-memory cap (bytes). Bounds the guest's own buffering — the streaming
    /// property is that this stays flat in body size, unlike a buffered `list<u8>` filter.
    pub memory_cap: usize,
    /// Epoch deadline (ms): a CPU-spinning filter traps fail-closed. NOTE: epoch interruption bounds
    /// running wasm, not a cooperatively-idle guest that awaits forever without consuming the stream
    /// — bounding that needs a wall-clock timeout, which the (deferred) server wiring adds around the
    /// whole run. Per-chunk deadline semantics for very large bodies are likewise a follow-on.
    pub deadline_ms: u64,
}

struct Ctx {
    limits: StoreLimits,
    table: ResourceTable,
    wasi: WasiCtx,
}

impl WasiView for Ctx {
    fn ctx(&mut self) -> WasiCtxView<'_> {
        WasiCtxView {
            ctx: &mut self.wasi,
            table: &mut self.table,
        }
    }
}

fn build_engine() -> Result<Engine> {
    let mut config = Config::new();
    config.wasm_component_model(true);
    config.wasm_component_model_async(true);
    // Same deny-by-default stance as the sync host (engine.rs): GC / exception-handling are
    // default-on since wasmtime 47 but never lent to filters. wasmtime 49 audit: 49 makes
    // wide-arithmetic default-on; explicitly disabled to keep the engine's wasm feature surface
    // deny-by-default. wasmtime 50 audit: nothing newly default-on on Cranelift (compact-imports,
    // component-model canonical-names, and component-model accessors ship opt-in and stay off).
    // wasmtime 51 audit: nothing newly default-on on Cranelift (`WASM3 | WIDE_ARITHMETIC` unchanged).
    config.wasm_gc(false);
    config.wasm_exceptions(false);
    config.wasm_wide_arithmetic(false);
    // Same metering as the sync host (ADR 000006): a background ticker advances the epoch so the
    // per-instance deadline can trap a runaway guest fail-closed.
    config.epoch_interruption(true);
    Ok(Engine::new(&config)?)
}

/// A streaming body filter loaded once and runnable per request — the Engine, epoch ticker,
/// Linker, and compiled `Component` are init-time work (Tenet 4 / wasmtime-host: never rebuild
/// an Engine or recompile a Component per request); each [`run`](Self::run) pays only a fresh
/// Store + instantiation.
pub struct StreamingFilterRuntime {
    engine: Engine,
    // Owned so the ticker thread lives (and keeps metering) for the runtime's lifetime; dropping
    // the runtime stops and joins it.
    _ticker: EpochTicker,
    linker: Linker<Ctx>,
    component: Component,
}

impl StreamingFilterRuntime {
    /// Compile `component` and build the engine / linker once. A link-level failure (e.g. a guest
    /// importing filesystem/sockets) surfaces at first instantiation, not here — wasmtime resolves
    /// imports per instantiation for this experimental path.
    pub fn load(component: &[u8]) -> Result<Self> {
        let engine = build_engine()?;
        let ticker = EpochTicker::spawn(vec![engine.clone()]);
        let component = Component::from_binary(&engine, component)?;

        // deny-by-default WASI (security audit F-002): the wasi:http/proxy interfaces (io / clocks /
        // random / stdio) PLUS the rest of the wasi:cli set the std guest's runtime imports
        // (environment / exit / terminal-*), every one inert under an empty `WasiCtx` (environment
        // returns `[]`, exit traps, the terminals are not TTYs). Filesystem and sockets are
        // deliberately NOT added, so a guest importing them fails to link — the capability boundary
        // that matters. Aligns with the `wasi:http/middleware` convergence (ADR 000020).
        let mut linker: Linker<Ctx> = Linker::new(&engine);
        wasmtime_wasi::p2::add_to_linker_proxy_interfaces_async(&mut linker)?;
        crate::state::add_cli_runtime::<Ctx>(&mut linker)?;
        crate::state::add_wasi_base_p3::<Ctx>(&mut linker)?;

        Ok(Self {
            engine,
            _ticker: ticker,
            linker,
            component,
        })
    }

    /// Run the filter over `body`: feed the bytes as a `stream<u8>`, drive `process-body` on
    /// component-model-async with the sandbox bounds in `limits`, and return the decision. A
    /// trap / deadline / link failure is an `Err` the caller maps fail-closed (never fail-open).
    pub fn run(&self, body: Vec<u8>, limits: &StreamingLimits) -> Result<StreamingDecision> {
        let store_limits = StoreLimitsBuilder::new()
            .memory_size(limits.memory_cap)
            // Same table/resource ceiling as the sync host (`state::MAX_TABLE_ELEMENTS`): memory
            // alone does not bound Component resource-table growth.
            .table_elements(crate::state::MAX_TABLE_ELEMENTS)
            .build();
        let mut store = Store::new(
            &self.engine,
            Ctx {
                limits: store_limits,
                table: ResourceTable::new(),
                wasi: WasiCtxBuilder::new().build(),
            },
        );
        store.limiter(|c| &mut c.limits);
        store.set_epoch_deadline(limits.deadline_ms);

        // The ambient WASI runtime drives P3 clock timers even from synchronous callers.
        let instance = crate::util::block_on_wasi(bindings::StreamingFilter::instantiate_async(
            &mut store,
            &self.component,
            &self.linker,
        ))?;

        let reader = StreamReader::new(&mut store, body)?;
        let decision = crate::util::block_on_wasi(store.run_concurrent(async move |accessor| {
            instance
                .plecto_filter_streaming_body_filter()
                .call_process_body(accessor, reader)
                .await
        }))??;

        Ok(map_decision(decision))
    }
}

/// One-shot convenience over [`StreamingFilterRuntime`]: load + run once. Callers running MORE
/// than one body through the same component should hold a `StreamingFilterRuntime` instead —
/// this pays the whole Engine/compile cost per call.
pub fn run_streaming_body(
    component: &[u8],
    body: Vec<u8>,
    limits: &StreamingLimits,
) -> Result<StreamingDecision> {
    StreamingFilterRuntime::load(component)?.run(body, limits)
}

/// Lower the guest's typed decision to the host-visible `StreamingDecision` (pure — no wasmtime
/// involvement, so it is unit-testable without an engine, component, or Store).
fn map_decision(decision: RequestBodyDecision) -> StreamingDecision {
    match decision {
        RequestBodyDecision::Continue => StreamingDecision::Continue,
        RequestBodyDecision::ShortCircuit(resp) => StreamingDecision::ShortCircuit {
            status: resp.status,
            body: resp.body,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bindings::plecto::filter_streaming::types::HttpResponse as GuestResponse;

    #[test]
    fn streaming_p3_clock_waits_have_a_timer_driver_without_a_caller_runtime() {
        use wasmtime_wasi::clocks::{WasiClocks, WasiClocksView};
        use wasmtime_wasi::p3::bindings::clocks::monotonic_clock::HostWithStore;

        let mut store = Store::new(
            &build_engine().unwrap(),
            Ctx {
                limits: StoreLimitsBuilder::new().build(),
                table: ResourceTable::new(),
                wasi: WasiCtxBuilder::new().build(),
            },
        );
        crate::util::block_on_wasi(store.run_concurrent(async |accessor| {
            let accessor = accessor.with_getter::<WasiClocks>(Ctx::clocks);
            <WasiClocks as HostWithStore<Ctx>>::wait_for(&accessor, 1_000_000).await
        }))
        .unwrap()
        .unwrap();
    }

    #[test]
    fn map_decision_lowers_guest_variants() {
        struct Case {
            name: &'static str,
            guest: RequestBodyDecision,
            want: StreamingDecision,
        }
        let cases = vec![
            Case {
                name: "continue",
                guest: RequestBodyDecision::Continue,
                want: StreamingDecision::Continue,
            },
            Case {
                name: "short-circuit",
                guest: RequestBodyDecision::ShortCircuit(GuestResponse {
                    status: 403,
                    headers: Vec::new(),
                    body: b"denied".to_vec(),
                }),
                want: StreamingDecision::ShortCircuit {
                    status: 403,
                    body: b"denied".to_vec(),
                },
            },
        ];
        for case in cases {
            let got = map_decision(case.guest);
            assert_eq!(got, case.want, "case: {}", case.name);
        }
    }

    #[test]
    fn streaming_engine_rejects_wide_arithmetic() {
        let engine = build_engine().expect("streaming engine builds");
        let wat_component = r#"
            (component
              (core module $m
                (func (export "f") (param i64 i64 i64 i64) (result i64 i64)
                  local.get 0
                  local.get 1
                  local.get 2
                  local.get 3
                  i64.add128
                )
              )
            )
        "#;
        let wasm_component = wat::parse_str(wat_component).expect("wat parses component");
        let component_err = wasmtime::component::Component::new(&engine, &wasm_component)
            .expect_err("streaming component with wide arithmetic must be rejected");
        let component_msg = format!("{component_err:#}");
        assert!(
            component_msg.contains("wide-arithmetic") || component_msg.contains("wide arithmetic"),
            "expected error to mention wide arithmetic, got: {component_msg}"
        );
    }

    #[test]
    fn streaming_linker_lends_wasip3_base_and_denies_filesystem_sockets_and_http() {
        let base_wat = wat::parse_str(
            r#"(component
                 (import "wasi:cli/environment@0.3.0" (instance
                   (export "get-environment" (func (result (list (tuple string string)))))
                 ))
                 (import "wasi:clocks/monotonic-clock@0.3.0" (instance
                   (export "now" (func (result u64)))
                 ))
                 (import "wasi:random/random@0.3.0" (instance
                   (export "get-random-u64" (func (result u64)))
                 ))
               )"#,
        )
        .expect("parse base p3 WAT");
        let rt = StreamingFilterRuntime::load(&base_wat).expect("load streaming runtime");
        assert!(
            rt.linker.instantiate_pre(&rt.component).is_ok(),
            "streaming linker must satisfy wasi:cli/clocks/random@0.3.0"
        );

        for unlent in [
            r#"(component (import "wasi:filesystem/types@0.3.0" (instance (export "descriptor" (type (sub resource))))))"#,
            r#"(component (import "wasi:sockets/types@0.3.0" (instance (export "tcp-socket" (type (sub resource))))))"#,
            r#"(component (import "wasi:http/types@0.3.0" (instance (export "fields" (type (sub resource))))))"#,
        ] {
            let bytes = wat::parse_str(unlent).expect("parse unlent p3 WAT");
            let comp = Component::from_binary(&rt.engine, &bytes).expect("compile component");
            assert!(
                rt.linker.instantiate_pre(&comp).is_err(),
                "streaming linker must deny unlent @0.3.0 capability: {unlent}"
            );
        }
    }
}
