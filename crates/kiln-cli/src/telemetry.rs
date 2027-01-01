use std::sync::{
    Mutex,
    atomic::{AtomicU64, Ordering::Relaxed},
};

use serde::Serialize;
use serde_json::{Map, Value, json};

use crate::commands::def_fns;

def_fns! {
    pub const MAX_RETAINED_SPANS: usize = 256;
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)] #[serde(rename_all = "snake_case")] #[repr(usize)] pub enum ComponentStage { HttpParse, AuthCheck, ActorQueue, StateApply, RedbCommit, IrohReplicate, TotalRequest }
    impl ComponentStage { pub const fn index(self) -> usize { self as usize } }
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)] pub struct StageLatencySummary { pub count: u64, pub avg_us: u64, pub p50_us: u64, pub p95_us: u64, pub p99_us: u64, pub max_us: u64 }
    #[derive(Default)] pub struct StageHistogram { buckets: [AtomicU64; 24], count: AtomicU64, sum: AtomicU64, max: AtomicU64 }
    impl StageHistogram {
        pub fn record_us(&self, us: u64) { if let Some(b) = self.buckets.get((64 - us.leading_zeros()).min(23) as usize) { b.fetch_add(1, Relaxed); } self.count.fetch_add(1, Relaxed); let _ = self.sum.fetch_update(Relaxed, Relaxed, |v| Some(v.saturating_add(us))); self.max.fetch_max(us, Relaxed); }
        pub fn snapshot(&self) -> StageLatencySummary { let (c, m) = (self.count.load(Relaxed), self.max.load(Relaxed)); if c == 0 { return StageLatencySummary::default(); } let p = |q: u128| { let (t, mut a) = ((u128::from(c) * q).div_ceil(100), 0u128); for (i, b) in self.buckets.iter().enumerate() { a += u128::from(b.load(Relaxed)); if a >= t { let lim = if i < 23 { (1u64 << i).min(m) } else { m }; return u64::from(i > 0) * lim; } } m }; StageLatencySummary { count: c, avg_us: self.sum.load(Relaxed) / c, p50_us: p(50), p95_us: p(95), p99_us: p(99), max_us: m } }
    }
    #[derive(Debug, Clone, PartialEq, Eq, Serialize)] pub struct OtelSpan { pub trace_id: String, pub span_id: String, pub parent_span_id: Option<String>, pub name: String, pub stage: ComponentStage, pub start_unix_ns: u64, pub duration_us: u64, pub status_code: String, pub attributes: Value }
    pub struct TelemetryRegistry { stages: [StageHistogram; 7], spans: [Mutex<Option<OtelSpan>>; MAX_RETAINED_SPANS], span_cursor: AtomicU64, seq: AtomicU64 }
    impl Default for TelemetryRegistry { fn default() -> Self { Self { stages: std::array::from_fn(|_| StageHistogram::default()), spans: std::array::from_fn(|_| Mutex::new(None)), span_cursor: AtomicU64::new(0), seq: AtomicU64::new(0) } } }
    impl TelemetryRegistry {
        pub fn record_stage(&self, stage: ComponentStage, duration_us: u64) { if let Some(h) = self.stages.get(stage.index()) { h.record_us(duration_us); } }
        pub fn record_span(&self, span: OtelSpan) { let idx = usize::try_from(self.span_cursor.fetch_add(1, Relaxed) % (MAX_RETAINED_SPANS as u64)).unwrap_or(0); if let Some(slot) = self.spans.get(idx) && let Ok(mut g) = slot.try_lock() { *g = Some(span); } }
        pub fn parse_or_new_traceparent(&self, hdr: Option<&str>) -> (String, String, Option<String>, String) { let id = || self.seq.fetch_add(1, Relaxed).wrapping_add(1).wrapping_mul(0x9e37_79b9_7f4a_7c15).max(1); let ok = |s: &str, l: usize, nz: bool| s.len() == l && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) && (!nz || s.bytes().any(|b| b != b'0')); let (sid, p): (String, Vec<_>) = (format!("{:016x}", id()), hdr.unwrap_or("").trim().split('-').collect()); let (tid, pid, fl) = match p.as_slice() { ["00", t, s, f] if ok(t, 32, true) && ok(s, 16, true) && ok(f, 2, false) => ((*t).to_owned(), Some((*s).to_owned()), *f), _ => (format!("{:016x}{:016x}", id(), id()), None, "01") }; let tp = format!("00-{tid}-{sid}-{fl}"); (tid, sid, pid, tp) }
        pub fn snapshot_json(&self) -> Value { let m: Map<String, Value> = "http_parse,auth_check,actor_queue,state_apply,redb_commit,iroh_replicate,total_request".split(',').zip(&self.stages).map(|(k, h)| (k.into(), json!(h.snapshot()))).collect(); let n = usize::try_from(self.span_cursor.load(Relaxed)).unwrap_or(MAX_RETAINED_SPANS).min(MAX_RETAINED_SPANS); json!({"schema": "kiln2.telemetry.v1", "max_retained_spans": MAX_RETAINED_SPANS, "retained_spans": n, "stages": m}) }
        pub fn otel_spans_json(&self) -> Value { let cur = self.span_cursor.load(Relaxed); let (len, start) = (usize::try_from(cur).unwrap_or(MAX_RETAINED_SPANS).min(MAX_RETAINED_SPANS), if cur >= MAX_RETAINED_SPANS as u64 { usize::try_from(cur % (MAX_RETAINED_SPANS as u64)).unwrap_or(0) } else { 0 }); let mut s = Vec::with_capacity(len); for o in 0..len { let i = (start + o) % MAX_RETAINED_SPANS; if let Some(slot) = self.spans.get(i) && let Ok(g) = slot.try_lock() && let Some(sp) = g.as_ref() { s.push(sp.clone()); } } json!({"schema": "kiln2.otel.spans.v1", "max_retained_spans": MAX_RETAINED_SPANS, "count": s.len(), "spans": s}) }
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
            ComponentStage::HttpParse,
            ComponentStage::AuthCheck,
            ComponentStage::ActorQueue,
            ComponentStage::StateApply,
            ComponentStage::RedbCommit,
            ComponentStage::IrohReplicate,
            ComponentStage::TotalRequest,
        ];
        for (idx, stage) in all.iter().enumerate() {
            assert_eq!(stage.index(), idx);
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
        assert_eq!(
            snap.get("stages")
                .and_then(|s| s.get("http_parse"))
                .and_then(|h| h.get("count"))
                .and_then(Value::as_u64),
            Some(1)
        );
        assert_eq!(
            snap.get("stages")
                .and_then(|s| s.get("total_request"))
                .and_then(|h| h.get("max_us"))
                .and_then(Value::as_u64),
            Some(70)
        );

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
}
