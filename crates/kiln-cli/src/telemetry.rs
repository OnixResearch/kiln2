use std::collections::VecDeque;
use std::sync::{
    Arc, OnceLock,
    atomic::{AtomicU64, Ordering::Relaxed},
};

use serde::Serialize;
use serde_json::{Map, Value, json};
use tokio::sync::{mpsc, watch};

use crate::commands::def_fns;

def_fns! {
    pub const MAX_RETAINED_SPANS: usize = 256;
    pub const SPAN_ACTOR_CAPACITY: usize = 512;
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)] #[serde(rename_all = "snake_case")] #[repr(usize)] pub enum ComponentStage { HttpParse, AuthCheck, ActorQueue, StateApply, ProllySync, RedbCommit, IrohReplicate, FollowerRedbCommit, QuicRtt, CasLocalIo, MantleCasHttp, TotalRequest }
    impl ComponentStage {
        pub const ALL: [Self; 12] = [Self::HttpParse, Self::AuthCheck, Self::ActorQueue, Self::StateApply, Self::ProllySync, Self::RedbCommit, Self::IrohReplicate, Self::FollowerRedbCommit, Self::QuicRtt, Self::CasLocalIo, Self::MantleCasHttp, Self::TotalRequest];
        pub const fn index(self) -> usize { self as usize }
        pub const fn as_str(self) -> &'static str { match self { Self::HttpParse => "http_parse", Self::AuthCheck => "auth_check", Self::ActorQueue => "actor_queue", Self::StateApply => "state_apply", Self::ProllySync => "prolly_sync", Self::RedbCommit => "redb_commit", Self::IrohReplicate => "iroh_replicate", Self::FollowerRedbCommit => "follower_redb_commit", Self::QuicRtt => "quic_rtt", Self::CasLocalIo => "cas_local_io", Self::MantleCasHttp => "mantle_cas_http", Self::TotalRequest => "total_request" } }
    }
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)] pub struct StageLatencySummary { pub count: u64, pub avg_us: u64, pub p50_us: u64, pub p95_us: u64, pub p99_us: u64, pub max_us: u64 }
    #[derive(Default)] pub struct StageHistogram { buckets: [AtomicU64; 24], count: AtomicU64, sum: AtomicU64, max: AtomicU64 }
    impl StageHistogram {
        pub fn record_us(&self, us: u64) { if let Some(b) = self.buckets.get((64 - us.leading_zeros()).min(23) as usize) { b.fetch_add(1, Relaxed); } self.count.fetch_add(1, Relaxed); let _ = self.sum.fetch_update(Relaxed, Relaxed, |v| Some(v.saturating_add(us))); self.max.fetch_max(us, Relaxed); }
        pub fn snapshot(&self) -> StageLatencySummary { let (c, m) = (self.count.load(Relaxed), self.max.load(Relaxed)); if c == 0 { return StageLatencySummary::default(); } let p = |q: u128| { let (t, mut a) = ((u128::from(c) * q).div_ceil(100), 0u128); for (i, b) in self.buckets.iter().enumerate() { a += u128::from(b.load(Relaxed)); if a >= t { let lim = if i < 23 { (1u64 << i).min(m) } else { m }; return u64::from(i > 0) * lim; } } m }; StageLatencySummary { count: c, avg_us: self.sum.load(Relaxed) / c, p50_us: p(50), p95_us: p(95), p99_us: p(99), max_us: m } }
    }
    #[derive(Debug, Clone, PartialEq, Eq, Serialize)] pub struct OtelSpan { pub trace_id: String, pub span_id: String, pub parent_span_id: Option<String>, pub name: String, pub stage: ComponentStage, pub start_unix_ns: u64, pub duration_us: u64, pub status_code: String, pub attributes: Value }
    fn push_span_to_watch(tx: &watch::Sender<Arc<VecDeque<OtelSpan>>>, span: OtelSpan) { tx.send_modify(|arc| { let ring = Arc::make_mut(arc); while ring.len() >= MAX_RETAINED_SPANS { let _ = ring.pop_front(); } ring.push_back(span); }); }
    pub struct TelemetryRegistry { stages: [StageHistogram; 12], spans_tx: Arc<watch::Sender<Arc<VecDeque<OtelSpan>>>>, span_actor_tx: OnceLock<mpsc::Sender<OtelSpan>>, seq: AtomicU64 }
    impl Default for TelemetryRegistry { fn default() -> Self { let (spans_tx, _) = watch::channel(Arc::new(VecDeque::with_capacity(MAX_RETAINED_SPANS))); let reg = Self { stages: std::array::from_fn(|_| StageHistogram::default()), spans_tx: Arc::new(spans_tx), span_actor_tx: OnceLock::new(), seq: AtomicU64::new(0) }; let _ = reg.spawn_span_actor(); reg } }
    impl TelemetryRegistry {
        pub fn spawn_span_actor(&self) -> bool { let Ok(handle) = tokio::runtime::Handle::try_current() else { return false; }; let mut started = false; let _ = self.span_actor_tx.get_or_init(|| { let (tx, mut rx) = mpsc::channel::<OtelSpan>(SPAN_ACTOR_CAPACITY); let wtx = Arc::clone(&self.spans_tx); handle.spawn(async move { while let Some(span) = rx.recv().await { push_span_to_watch(&wtx, span); } }); started = true; tx }); started }
        pub fn record_stage(&self, stage: ComponentStage, duration_us: u64) { if let Some(h) = self.stages.get(stage.index()) { h.record_us(duration_us); } }
        pub fn record_span(&self, span: OtelSpan) { if let Some(tx) = self.span_actor_tx.get() { if let Err(mpsc::error::TrySendError::Full(s) | mpsc::error::TrySendError::Closed(s)) = tx.try_send(span) { push_span_to_watch(&self.spans_tx, s); } } else { push_span_to_watch(&self.spans_tx, span); } }
        pub fn parse_or_new_traceparent(&self, hdr: Option<&str>) -> (String, String, Option<String>, String) { let id = || self.seq.fetch_add(1, Relaxed).wrapping_add(1).wrapping_mul(0x9e37_79b9_7f4a_7c15).max(1); let ok = |s: &str, l: usize, nz: bool| s.len() == l && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) && (!nz || s.bytes().any(|b| b != b'0')); let (sid, p): (String, Vec<_>) = (format!("{:016x}", id()), hdr.unwrap_or("").trim().split('-').collect()); let (tid, pid, fl) = match p.as_slice() { ["00", t, s, f] if ok(t, 32, true) && ok(s, 16, true) && ok(f, 2, false) => ((*t).to_owned(), Some((*s).to_owned()), *f), _ => (format!("{:016x}{:016x}", id(), id()), None, "01") }; let tp = format!("00-{tid}-{sid}-{fl}"); (tid, sid, pid, tp) }
        fn bottleneck_summary_with_stages(&self, mut stages_out: Option<&mut Map<String, Value>>) -> Value { let mut ranked_raw: Vec<(&str, StageLatencySummary)> = Vec::with_capacity(ComponentStage::ALL.len()); for (stage, h) in ComponentStage::ALL.iter().zip(&self.stages) { if stages_out.is_none() && *stage == ComponentStage::TotalRequest { continue; } let (k, s) = (stage.as_str(), h.snapshot()); if let Some(m) = stages_out.as_deref_mut() { m.insert(k.to_owned(), json!(s)); } let include = *stage != ComponentStage::TotalRequest && s.count > 0; if include { ranked_raw.push((k, s)); } } ranked_raw.sort_by(|(ka, a), (kb, b)| b.p95_us.cmp(&a.p95_us).then_with(|| b.avg_us.cmp(&a.avg_us)).then_with(|| ka.cmp(kb))); let (top_stage, top_p95_us, top_avg_us) = ranked_raw.first().map_or((None, 0, 0), |(k, s)| (Some((*k).to_owned()), s.p95_us, s.avg_us)); let ranked: Vec<Value> = ranked_raw.into_iter().map(|(k, s)| json!({"stage": k, "p95_us": s.p95_us, "avg_us": s.avg_us, "count": s.count})).collect(); json!({"top_stage": top_stage, "top_p95_us": top_p95_us, "top_avg_us": top_avg_us, "ranked": ranked}) }
        pub fn snapshot_json(&self) -> Value { let mut m = Map::new(); let bs = self.bottleneck_summary_with_stages(Some(&mut m)); let n = self.spans_tx.borrow().len(); json!({"schema": "kiln2.telemetry.v1", "max_retained_spans": MAX_RETAINED_SPANS, "retained_spans": n, "stages": m, "bottleneck_summary": bs}) }
        pub fn otel_spans_json(&self) -> Value { let snap = Arc::clone(&self.spans_tx.borrow()); let error_span_count = snap.iter().filter(|s| s.status_code != "OK").count(); let bs = self.bottleneck_summary_with_stages(None); json!({"schema": "kiln2.otel.spans.v1", "max_retained_spans": MAX_RETAINED_SPANS, "count": snap.len(), "error_span_count": error_span_count, "bottleneck_summary": bs, "spans": snap.as_ref()}) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn histogram_empty_and_percentiles_are_accurate() {
        let hist = StageHistogram::default();
        assert_eq!(hist.snapshot(), StageLatencySummary::default());

        for us in 1..=100u64 {
            hist.record_us(us);
        }
        let snap = hist.snapshot();
        assert_eq!(snap.count, 100);
        assert_eq!(snap.avg_us, 50);
        assert_eq!(snap.max_us, 100);
        assert!(
            snap.p50_us >= 32 && snap.p50_us <= 64,
            "p50={}",
            snap.p50_us
        );
        assert!(
            snap.p95_us >= 64 && snap.p95_us <= 100,
            "p95={}",
            snap.p95_us
        );
        assert!(
            snap.p99_us >= 64 && snap.p99_us <= 100,
            "p99={}",
            snap.p99_us
        );
        assert!(snap.p50_us <= snap.p95_us && snap.p95_us <= snap.p99_us);
        assert!(snap.p99_us <= snap.max_us);
    }

    #[test]
    fn histogram_zero_and_saturation_overflow_clamp() {
        let zero_hist = StageHistogram::default();
        zero_hist.record_us(0);
        let z = zero_hist.snapshot();
        assert_eq!(z.count, 1);
        assert_eq!(z.p50_us, 0);
        assert_eq!(z.max_us, 0);

        let sat_hist = StageHistogram::default();
        sat_hist.record_us(u64::MAX);
        sat_hist.record_us(u64::MAX);
        let s = sat_hist.snapshot();
        assert_eq!(s.count, 2);
        assert_eq!(s.max_us, u64::MAX);
        assert_eq!(s.avg_us, u64::MAX / 2);
        assert_eq!(s.p50_us, u64::MAX);
        assert_eq!(s.p99_us, u64::MAX);
    }

    #[test]
    fn traceparent_round_trip_and_negative_deny_fallback() {
        let reg = TelemetryRegistry::default();
        let valid = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
        let (trace_id, span_id, parent_id, tp) = reg.parse_or_new_traceparent(Some(valid));
        assert_eq!(trace_id, "4bf92f3577b34da6a3ce929d0e0e4736");
        assert_eq!(parent_id.as_deref(), Some("00f067aa0ba902b7"));
        assert_eq!(span_id.len(), 16);
        assert_ne!(span_id, "00f067aa0ba902b7");
        assert_eq!(tp, format!("00-{trace_id}-{span_id}-01"));

        let (child_trace, child_span, child_parent, child_tp) =
            reg.parse_or_new_traceparent(Some(&tp));
        assert_eq!(child_trace, trace_id);
        assert_eq!(child_parent.as_deref(), Some(span_id.as_str()));
        assert_ne!(child_span, span_id);
        assert!(child_tp.starts_with(&format!("00-{trace_id}-{child_span}-01")));

        for bad in [
            None,
            Some(""),
            Some("01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"),
            Some("00-00000000000000000000000000000000-00f067aa0ba902b7-01"),
            Some("00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01"),
            Some("00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01"),
            Some("00-short-00f067aa0ba902b7-01"),
            Some("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-extra"),
        ] {
            let (fresh_trace, fresh_span, maybe_parent, formatted) =
                reg.parse_or_new_traceparent(bad);
            assert_eq!(fresh_trace.len(), 32);
            assert_eq!(fresh_span.len(), 16);
            assert!(
                maybe_parent.is_none(),
                "bad header {bad:?} must not set parent"
            );
            assert_eq!(formatted, format!("00-{fresh_trace}-{fresh_span}-01"));
        }
    }

    #[test]
    fn registry_stages_and_bounded_ring_eviction() {
        let reg = TelemetryRegistry::default();
        let all = [
            (ComponentStage::HttpParse, "http_parse"),
            (ComponentStage::AuthCheck, "auth_check"),
            (ComponentStage::ActorQueue, "actor_queue"),
            (ComponentStage::StateApply, "state_apply"),
            (ComponentStage::ProllySync, "prolly_sync"),
            (ComponentStage::RedbCommit, "redb_commit"),
            (ComponentStage::IrohReplicate, "iroh_replicate"),
            (ComponentStage::FollowerRedbCommit, "follower_redb_commit"),
            (ComponentStage::QuicRtt, "quic_rtt"),
            (ComponentStage::CasLocalIo, "cas_local_io"),
            (ComponentStage::MantleCasHttp, "mantle_cas_http"),
            (ComponentStage::TotalRequest, "total_request"),
        ];
        assert_eq!(all.len(), 12);
        assert_eq!(all.len(), ComponentStage::ALL.len());
        for (idx, (stage, expected_name)) in all.iter().enumerate() {
            assert_eq!(stage.index(), idx);
            assert_eq!(ComponentStage::ALL.get(idx).copied(), Some(*stage));
            assert_eq!(stage.as_str(), *expected_name);
            assert_eq!(json!(stage).as_str(), Some(*expected_name));
            reg.record_stage(*stage, (idx as u64 + 1) * 10);
        }

        let total_pushed = MAX_RETAINED_SPANS + 44;
        for i in 0..total_pushed {
            reg.record_span(OtelSpan {
                trace_id: format!("{i:032x}"),
                span_id: format!("{i:016x}"),
                parent_span_id: None,
                name: format!("span-{i}"),
                stage: ComponentStage::TotalRequest,
                start_unix_ns: i as u64,
                duration_us: i as u64,
                status_code: "OK".to_owned(),
                attributes: json!({"seq": i}),
            });
        }

        let snap = reg.snapshot_json();
        assert_eq!(
            snap.get("retained_spans").and_then(Value::as_u64),
            Some(MAX_RETAINED_SPANS as u64)
        );
        for (idx, (_, name)) in all.iter().enumerate() {
            assert_eq!(
                snap.get("stages")
                    .and_then(|s| s.get(*name))
                    .and_then(|h| h.get("count"))
                    .and_then(Value::as_u64),
                Some(1),
                "missing or wrong count for stage {name}"
            );
            assert_eq!(
                snap.get("stages")
                    .and_then(|s| s.get(*name))
                    .and_then(|h| h.get("max_us"))
                    .and_then(Value::as_u64),
                Some((idx as u64 + 1) * 10),
                "wrong max_us for stage {name}"
            );
        }

        let spans_doc = reg.otel_spans_json();
        assert_eq!(
            spans_doc.get("count").and_then(Value::as_u64),
            Some(MAX_RETAINED_SPANS as u64)
        );
        let spans = spans_doc.get("spans").and_then(Value::as_array);
        assert!(spans.is_some());
        if let Some(arr) = spans {
            assert_eq!(arr.len(), MAX_RETAINED_SPANS);
            assert_eq!(
                arr.first()
                    .and_then(|v| v.get("name"))
                    .and_then(Value::as_str),
                Some("span-44")
            );
            assert_eq!(
                arr.last()
                    .and_then(|v| v.get("name"))
                    .and_then(Value::as_str),
                Some(format!("span-{}", total_pushed - 1).as_str())
            );
        }
    }

    #[test]
    fn bottleneck_summary_ranks_non_total_stages_by_p95_then_avg() {
        let reg = TelemetryRegistry::default();

        // Empty and total_request-only snapshots must yield empty bottleneck ranking.
        let empty_bs = reg.snapshot_json();
        assert_eq!(
            empty_bs
                .get("bottleneck_summary")
                .and_then(|b| b.get("top_stage")),
            Some(&Value::Null)
        );
        assert_eq!(
            empty_bs
                .get("bottleneck_summary")
                .and_then(|b| b.get("ranked"))
                .and_then(Value::as_array)
                .map(Vec::len),
            Some(0)
        );

        reg.record_stage(ComponentStage::TotalRequest, 50_000);
        let total_only = reg.snapshot_json();
        assert_eq!(
            total_only
                .get("bottleneck_summary")
                .and_then(|b| b.get("top_stage")),
            Some(&Value::Null)
        );
        assert_eq!(
            total_only
                .get("bottleneck_summary")
                .and_then(|b| b.get("ranked"))
                .and_then(Value::as_array)
                .map(Vec::len),
            Some(0)
        );

        // MantleCasHttp has highest p95 (512us bucket, max 600).
        reg.record_stage(ComponentStage::MantleCasHttp, 600);
        // ProllySync and RedbCommit tie on p95 (both bucket 256 -> p95_us = 256),
        // but RedbCommit has higher avg_us (240 vs 190).
        reg.record_stage(ComponentStage::ProllySync, 256);
        reg.record_stage(ComponentStage::ProllySync, 124);
        reg.record_stage(ComponentStage::RedbCommit, 256);
        reg.record_stage(ComponentStage::RedbCommit, 224);
        // CasLocalIo is lowest non-zero stage.
        reg.record_stage(ComponentStage::CasLocalIo, 40);

        let snap = reg.snapshot_json();
        let bs = snap.get("bottleneck_summary");
        assert!(bs.is_some());
        if let Some(bs) = bs {
            assert_eq!(
                bs.get("top_stage").and_then(Value::as_str),
                Some("mantle_cas_http")
            );
            assert_eq!(bs.get("top_p95_us").and_then(Value::as_u64), Some(600));
            assert_eq!(bs.get("top_avg_us").and_then(Value::as_u64), Some(600));
            let ranked = bs.get("ranked").and_then(Value::as_array);
            assert!(ranked.is_some());
            if let Some(ranked) = ranked {
                let order: Vec<&str> = ranked
                    .iter()
                    .filter_map(|row| row.get("stage").and_then(Value::as_str))
                    .collect();
                assert_eq!(
                    order,
                    vec![
                        "mantle_cas_http",
                        "redb_commit",
                        "prolly_sync",
                        "cas_local_io"
                    ]
                );
                assert_eq!(
                    ranked
                        .get(1)
                        .and_then(|r| r.get("avg_us"))
                        .and_then(Value::as_u64),
                    Some(240)
                );
                assert_eq!(
                    ranked
                        .get(2)
                        .and_then(|r| r.get("avg_us"))
                        .and_then(Value::as_u64),
                    Some(190)
                );
                assert_eq!(
                    ranked
                        .get(2)
                        .and_then(|r| r.get("count"))
                        .and_then(Value::as_u64),
                    Some(2)
                );
            }
        }
    }

    #[test]
    fn lockfree_concurrent_span_recording_and_actor_reads() -> Result<(), Box<dyn std::error::Error>>
    {
        // 1. Multi-threaded sync-mode concurrent writes + reads without Tokio runtime.
        let sync_reg = Arc::new(TelemetryRegistry::default());
        assert!(!sync_reg.spawn_span_actor());
        let mut threads = Vec::new();
        for t in 0..4usize {
            let r = Arc::clone(&sync_reg);
            threads.push(std::thread::spawn(move || {
                for i in 0..80usize {
                    let seq = t * 100 + i;
                    r.record_stage(ComponentStage::ProllySync, (seq as u64) + 1);
                    r.record_span(OtelSpan {
                        trace_id: format!("{seq:032x}"),
                        span_id: format!("{seq:016x}"),
                        parent_span_id: None,
                        name: format!("sync-{seq}"),
                        stage: ComponentStage::ProllySync,
                        start_unix_ns: seq as u64,
                        duration_us: 12,
                        status_code: "OK".to_owned(),
                        attributes: json!({"thread": t, "i": i}),
                    });
                    if i % 10 == 0 {
                        let doc = r.otel_spans_json();
                        let count = doc.get("count").and_then(Value::as_u64).unwrap_or(0);
                        assert!(count <= MAX_RETAINED_SPANS as u64);
                    }
                }
            }));
        }
        for th in threads {
            if th.join().is_err() {
                return Err("sync telemetry worker panicked".into());
            }
        }
        let sync_doc = sync_reg.otel_spans_json();
        assert_eq!(
            sync_doc.get("count").and_then(Value::as_u64),
            Some(MAX_RETAINED_SPANS as u64)
        );

        // 2. Tokio async span-actor mode: bounded mpsc -> watch snapshot reads.
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()?;
        let actor_reg = rt.block_on(async {
            let reg = Arc::new(TelemetryRegistry::default());
            assert!(!reg.spawn_span_actor());
            let mut set = tokio::task::JoinSet::new();
            for task_id in 0..4usize {
                let r = Arc::clone(&reg);
                set.spawn(async move {
                    for i in 0..40usize {
                        let seq = task_id * 100 + i;
                        r.record_span(OtelSpan {
                            trace_id: format!("{seq:032x}"),
                            span_id: format!("{seq:016x}"),
                            parent_span_id: None,
                            name: format!("actor-{seq}"),
                            stage: ComponentStage::CasLocalIo,
                            start_unix_ns: seq as u64,
                            duration_us: 25,
                            status_code: "OK".to_owned(),
                            attributes: json!({"task": task_id}),
                        });
                    }
                });
            }
            while let Some(res) = set.join_next().await {
                res?;
            }
            for _ in 0..50 {
                let doc = reg.otel_spans_json();
                if doc.get("count").and_then(Value::as_u64) == Some(160) {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
            let final_doc = reg.otel_spans_json();
            assert_eq!(final_doc.get("count").and_then(Value::as_u64), Some(160));
            let snap = reg.snapshot_json();
            assert_eq!(
                snap.get("retained_spans").and_then(Value::as_u64),
                Some(160)
            );
            Ok::<Arc<TelemetryRegistry>, Box<dyn std::error::Error>>(reg)
        })?;
        drop(actor_reg);
        rt.shutdown_background();
        Ok(())
    }

    #[test]
    fn bottleneck_summary_includes_follower_redb_and_quic_rtt() {
        let reg = TelemetryRegistry::default();
        reg.record_stage(ComponentStage::TotalRequest, 99_999);
        // QuicRtt leads on p95 (bucket 1024, clamped to max 900).
        reg.record_stage(ComponentStage::QuicRtt, 900);
        // FollowerRedbCommit and IrohReplicate tie on p95 (bucket 512 -> 512),
        // with FollowerRedbCommit having higher avg_us (450 vs 380).
        reg.record_stage(ComponentStage::FollowerRedbCommit, 512);
        reg.record_stage(ComponentStage::FollowerRedbCommit, 388);
        reg.record_stage(ComponentStage::IrohReplicate, 512);
        reg.record_stage(ComponentStage::IrohReplicate, 248);

        let snap = reg.snapshot_json();
        assert_eq!(
            snap.get("stages").and_then(Value::as_object).map(Map::len),
            Some(12)
        );
        let bs = snap.get("bottleneck_summary");
        assert!(bs.is_some());
        if let Some(bs) = bs {
            assert_eq!(
                bs.get("top_stage").and_then(Value::as_str),
                Some("quic_rtt")
            );
            assert_eq!(bs.get("top_p95_us").and_then(Value::as_u64), Some(900));
            assert_eq!(bs.get("top_avg_us").and_then(Value::as_u64), Some(900));
            let ranked = bs.get("ranked").and_then(Value::as_array);
            assert!(ranked.is_some());
            if let Some(ranked) = ranked {
                let order: Vec<&str> = ranked
                    .iter()
                    .filter_map(|row| row.get("stage").and_then(Value::as_str))
                    .collect();
                assert_eq!(
                    order,
                    vec!["quic_rtt", "follower_redb_commit", "iroh_replicate"]
                );
                assert_eq!(
                    ranked
                        .get(1)
                        .and_then(|r| r.get("avg_us"))
                        .and_then(Value::as_u64),
                    Some(450)
                );
                assert_eq!(
                    ranked
                        .get(2)
                        .and_then(|r| r.get("avg_us"))
                        .and_then(Value::as_u64),
                    Some(380)
                );
            }
        }
    }

    fn make_test_span(seq: usize, stage: ComponentStage, status_code: &str) -> OtelSpan {
        OtelSpan {
            trace_id: format!("{seq:032x}"),
            span_id: format!("{seq:016x}"),
            parent_span_id: None,
            name: format!("span-{seq}"),
            stage,
            start_unix_ns: seq as u64,
            duration_us: 10,
            status_code: status_code.to_owned(),
            attributes: json!({"seq": seq}),
        }
    }

    #[test]
    fn otel_spans_json_reports_error_span_count_and_bottleneck_parity() {
        let reg = TelemetryRegistry::default();

        // TotalRequest must never appear in bottleneck_summary rankings.
        reg.record_stage(ComponentStage::TotalRequest, 99_999);
        // Highest p95 (bucket 1024 clamped to max 600).
        reg.record_stage(ComponentStage::MantleCasHttp, 600);
        // Tie on p95 (256), broken by avg_us descending (RedbCommit 240 > ProllySync 190).
        reg.record_stage(ComponentStage::ProllySync, 256);
        reg.record_stage(ComponentStage::ProllySync, 124);
        reg.record_stage(ComponentStage::RedbCommit, 256);
        reg.record_stage(ComponentStage::RedbCommit, 224);
        // Exact tie on both p95 (100) and avg (100), broken by stage name ascending
        // ("auth_check" < "cas_local_io").
        reg.record_stage(ComponentStage::CasLocalIo, 100);
        reg.record_stage(ComponentStage::AuthCheck, 100);

        let statuses = ["OK", "ERROR", "OK", "UNSET", "ERROR", "", "OK"];
        for (idx, status) in statuses.iter().enumerate() {
            reg.record_span(make_test_span(idx, ComponentStage::RedbCommit, status));
        }

        let snap = reg.snapshot_json();
        let spans_doc = reg.otel_spans_json();

        assert_eq!(
            spans_doc.get("schema").and_then(Value::as_str),
            Some("kiln2.otel.spans.v1")
        );
        assert_eq!(
            spans_doc.get("max_retained_spans").and_then(Value::as_u64),
            Some(MAX_RETAINED_SPANS as u64)
        );
        assert_eq!(
            spans_doc.get("count").and_then(Value::as_u64),
            Some(statuses.len() as u64)
        );
        assert_eq!(
            spans_doc.get("error_span_count").and_then(Value::as_u64),
            Some(4)
        );
        assert_eq!(
            spans_doc
                .get("spans")
                .and_then(Value::as_array)
                .map(Vec::len),
            Some(statuses.len())
        );

        let expected_bs = snap.get("bottleneck_summary");
        let actual_bs = spans_doc.get("bottleneck_summary");
        assert!(expected_bs.is_some());
        assert_eq!(actual_bs, expected_bs);

        if let Some(bs) = actual_bs {
            assert_eq!(
                bs.get("top_stage").and_then(Value::as_str),
                Some("mantle_cas_http")
            );
            assert_eq!(bs.get("top_p95_us").and_then(Value::as_u64), Some(600));
            assert_eq!(bs.get("top_avg_us").and_then(Value::as_u64), Some(600));
            let order: Vec<&str> = bs
                .get("ranked")
                .and_then(Value::as_array)
                .map(|rows| {
                    rows.iter()
                        .filter_map(|row| row.get("stage").and_then(Value::as_str))
                        .collect()
                })
                .unwrap_or_default();
            assert_eq!(
                order,
                vec![
                    "mantle_cas_http",
                    "redb_commit",
                    "prolly_sync",
                    "auth_check",
                    "cas_local_io",
                ]
            );
        }
    }

    #[test]
    fn otel_spans_json_empty_total_only_and_error_eviction_boundaries() {
        let reg = TelemetryRegistry::default();

        // 1. Empty registry yields zero spans, zero errors, and empty bottleneck summary.
        let empty_doc = reg.otel_spans_json();
        assert_eq!(
            empty_doc.get("schema").and_then(Value::as_str),
            Some("kiln2.otel.spans.v1")
        );
        assert_eq!(
            empty_doc.get("max_retained_spans").and_then(Value::as_u64),
            Some(MAX_RETAINED_SPANS as u64)
        );
        assert_eq!(empty_doc.get("count").and_then(Value::as_u64), Some(0));
        assert_eq!(
            empty_doc.get("error_span_count").and_then(Value::as_u64),
            Some(0)
        );
        assert_eq!(
            empty_doc
                .get("spans")
                .and_then(Value::as_array)
                .map(Vec::len),
            Some(0)
        );
        assert_eq!(
            empty_doc.get("bottleneck_summary"),
            Some(&json!({
                "top_stage": null,
                "top_p95_us": 0,
                "top_avg_us": 0,
                "ranked": []
            }))
        );
        assert_eq!(
            empty_doc.get("bottleneck_summary"),
            reg.snapshot_json().get("bottleneck_summary")
        );

        // 2. TotalRequest-only samples still yield top_stage: null and empty ranked array.
        reg.record_stage(ComponentStage::TotalRequest, 25_000);
        reg.record_stage(ComponentStage::TotalRequest, 75_000);
        let total_only_doc = reg.otel_spans_json();
        assert_eq!(
            total_only_doc
                .get("bottleneck_summary")
                .and_then(|b| b.get("top_stage")),
            Some(&Value::Null)
        );
        assert_eq!(
            total_only_doc
                .get("bottleneck_summary")
                .and_then(|b| b.get("ranked"))
                .and_then(Value::as_array)
                .map(Vec::len),
            Some(0)
        );
        assert_eq!(
            total_only_doc.get("bottleneck_summary"),
            reg.snapshot_json().get("bottleneck_summary")
        );

        // 3. Push initial non-"OK" spans (including lowercase "ok", "ERROR", "UNSET").
        let initial_errors = ["ERROR", "UNSET", "ok", "DEADLINE_EXCEEDED", "ERROR"];
        for (i, status) in initial_errors.iter().enumerate() {
            reg.record_span(make_test_span(i, ComponentStage::HttpParse, status));
        }
        let with_errors = reg.otel_spans_json();
        assert_eq!(with_errors.get("count").and_then(Value::as_u64), Some(5));
        assert_eq!(
            with_errors.get("error_span_count").and_then(Value::as_u64),
            Some(5)
        );

        // 4. Push MAX_RETAINED_SPANS - 2 "OK" spans: 3 oldest errors evicted, 2 remain.
        let partial_ok = MAX_RETAINED_SPANS - 2;
        for i in 0..partial_ok {
            reg.record_span(make_test_span(1000 + i, ComponentStage::HttpParse, "OK"));
        }
        let partially_evicted = reg.otel_spans_json();
        assert_eq!(
            partially_evicted.get("count").and_then(Value::as_u64),
            Some(MAX_RETAINED_SPANS as u64)
        );
        assert_eq!(
            partially_evicted
                .get("error_span_count")
                .and_then(Value::as_u64),
            Some(2)
        );

        // 5. Push 2 more "OK" spans: all earlier error spans are evicted -> error_span_count == 0.
        for i in 0..2usize {
            reg.record_span(make_test_span(2000 + i, ComponentStage::HttpParse, "OK"));
        }
        let fully_evicted = reg.otel_spans_json();
        assert_eq!(
            fully_evicted.get("count").and_then(Value::as_u64),
            Some(MAX_RETAINED_SPANS as u64)
        );
        assert_eq!(
            fully_evicted
                .get("error_span_count")
                .and_then(Value::as_u64),
            Some(0)
        );

        // 6. Recording a new error span after eviction increments error_span_count back to 1.
        reg.record_span(make_test_span(3000, ComponentStage::HttpParse, "ERROR"));
        let post_eviction_err = reg.otel_spans_json();
        assert_eq!(
            post_eviction_err.get("count").and_then(Value::as_u64),
            Some(MAX_RETAINED_SPANS as u64)
        );
        assert_eq!(
            post_eviction_err
                .get("error_span_count")
                .and_then(Value::as_u64),
            Some(1)
        );
    }

    #[test]
    fn otel_spans_json_differential_matches_reference_ring_model() {
        let reg = TelemetryRegistry::default();
        let mut model: VecDeque<String> = VecDeque::with_capacity(MAX_RETAINED_SPANS);
        let statuses = ["OK", "OK", "ERROR", "OK", "UNSET", "OK", "CANCELLED"];

        for step in 0..(MAX_RETAINED_SPANS + 37) {
            let status = statuses.get(step % statuses.len()).copied().unwrap_or("OK");
            let stage = ComponentStage::ALL
                .get(step % ComponentStage::ALL.len())
                .copied()
                .unwrap_or(ComponentStage::TotalRequest);
            reg.record_stage(stage, ((step % 17) as u64 + 1) * 35);
            reg.record_span(make_test_span(step, stage, status));

            while model.len() >= MAX_RETAINED_SPANS {
                let _ = model.pop_front();
            }
            model.push_back(status.to_owned());

            if step % 13 == 0 || step + 1 == MAX_RETAINED_SPANS + 37 {
                let expected_count = model.len() as u64;
                let expected_errors = model.iter().filter(|s| s.as_str() != "OK").count() as u64;
                let spans_doc = reg.otel_spans_json();
                let snap_doc = reg.snapshot_json();
                assert_eq!(
                    spans_doc.get("count").and_then(Value::as_u64),
                    Some(expected_count)
                );
                assert_eq!(
                    spans_doc.get("error_span_count").and_then(Value::as_u64),
                    Some(expected_errors)
                );
                assert_eq!(
                    spans_doc.get("bottleneck_summary"),
                    snap_doc.get("bottleneck_summary")
                );
            }
        }
    }
}
