//! `/metrics` (#203): the Prometheus text, its escaping, and the handler.
//! The counters are process-global, so each test uses names no other test
//! touches and reads only its own series.

use sluis_core::http::request::RequestHead;
use sluis_core::metrics::{Gauge, handle, inc, observe_upstream, render};

fn head(method: &str, path: &str) -> RequestHead {
    RequestHead {
        method: method.to_string(),
        path: path.to_string(),
        ..RequestHead::get(path)
    }
}

fn gauge(name: &'static str, value: f64) -> Gauge {
    Gauge {
        name,
        help: "a test gauge",
        labels: vec![("registry", "npm".to_string())],
        value,
    }
}

#[test]
fn counters_render_with_type_and_labels() {
    inc("test_events_total", &[("layer", "3"), ("registry", "a")]);
    inc("test_events_total", &[("layer", "3"), ("registry", "a")]);
    let text = render(&[]);
    assert!(
        text.contains("# TYPE test_events_total counter\n"),
        "{text}"
    );
    assert!(
        text.contains("test_events_total{layer=\"3\",registry=\"a\"} 2\n"),
        "{text}"
    );
}

#[test]
fn label_values_are_escaped() {
    inc("test_escape_total", &[("v", "a\"b\\c\nd")]);
    let text = render(&[]);
    assert!(
        text.contains("test_escape_total{v=\"a\\\"b\\\\c\\nd\"} 1\n"),
        "{text}"
    );
}

#[test]
fn upstream_latency_is_a_histogram_and_failures_are_counted() {
    observe_upstream("testreg", 0.2, true);
    observe_upstream("testreg", 3.0, false);
    let text = render(&[]);
    // 0.2 s is in the 0.25 bucket and up; 3 s only from 5 up.
    assert!(
        text.contains("sluis_upstream_request_seconds_bucket{registry=\"testreg\",le=\"0.1\"} 0\n"),
        "{text}"
    );
    assert!(
        text.contains(
            "sluis_upstream_request_seconds_bucket{registry=\"testreg\",le=\"0.25\"} 1\n"
        ),
        "{text}"
    );
    assert!(
        text.contains("sluis_upstream_request_seconds_bucket{registry=\"testreg\",le=\"5\"} 2\n"),
        "{text}"
    );
    assert!(
        text.contains(
            "sluis_upstream_request_seconds_bucket{registry=\"testreg\",le=\"+Inf\"} 2\n"
        ),
        "{text}"
    );
    assert!(
        text.contains("sluis_upstream_request_seconds_count{registry=\"testreg\"} 2\n"),
        "{text}"
    );
    assert!(
        text.contains("sluis_upstream_errors_total{registry=\"testreg\"} 1\n"),
        "{text}"
    );
}

#[test]
fn gauges_are_read_at_scrape_time() {
    let text = render(&[gauge("test_age_seconds", 42.0)]);
    assert!(
        text.contains("# HELP test_age_seconds a test gauge\n# TYPE test_age_seconds gauge\n"),
        "{text}"
    );
    assert!(
        text.contains("test_age_seconds{registry=\"npm\"} 42\n"),
        "{text}"
    );
}

#[test]
fn get_answers_in_the_text_format_and_head_has_no_body() {
    let get = handle(&head("GET", "/metrics"), || {
        vec![gauge("test_get_gauge", 1.0)]
    });
    assert_eq!(get.status, 200);
    assert_eq!(
        get.header("Content-Type"),
        Some("text/plain; version=0.0.4; charset=utf-8")
    );
    assert!(String::from_utf8_lossy(&get.body).contains("test_get_gauge{registry=\"npm\"} 1"));
    let head_only = handle(&head("HEAD", "/metrics"), Vec::new);
    assert_eq!(head_only.status, 200);
    assert!(head_only.body.is_empty());
}

#[test]
fn other_methods_and_paths_are_refused() {
    let post = handle(&head("POST", "/metrics"), Vec::new);
    assert_eq!(post.status, 405);
    assert_eq!(post.header("Allow"), Some("GET, HEAD"));
    assert_eq!(handle(&head("GET", "/"), Vec::new).status, 404);
    assert_eq!(handle(&head("GET", "/metrics/x"), Vec::new).status, 404);
}

#[test]
fn a_query_string_does_not_change_the_route() {
    assert_eq!(handle(&head("GET", "/metrics?x=1"), Vec::new).status, 200);
}

#[test]
fn the_advisory_failure_counter_renders_per_registry() {
    inc(
        "sluis_advisory_update_failures_total",
        &[("registry", "npm")],
    );
    let text = render(&[]);
    assert!(
        text.contains("sluis_advisory_update_failures_total{registry=\"npm\"} 1\n"),
        "{text}"
    );
}
