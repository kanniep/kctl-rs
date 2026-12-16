//! Time-range selection (chart interval + alignment), including the 30d range.

use kctl_resources::observability::Range;

#[test]
fn range_d30_properties() {
    assert_eq!(Range::D30.seconds(), 2_592_000);
    assert_eq!(Range::D30.alignment(), "86400s");
    assert_eq!(Range::D30.label(), "30d");
    assert_eq!(Range::parse("30d").unwrap(), Range::D30);
    assert_eq!(Range::parse("d30").unwrap(), Range::D30);
}

#[test]
fn range_cycle_includes_d30() {
    // next: H1 -> H6 -> D1 -> D7 -> D30 -> H1
    assert_eq!(Range::D7.next(), Range::D30);
    assert_eq!(Range::D30.next(), Range::H1);
    // prev: H1 -> D30 -> D7 -> D1 -> H6 -> H1
    assert_eq!(Range::H1.prev(), Range::D30);
    assert_eq!(Range::D30.prev(), Range::D7);
}

#[test]
fn range_parse_rejects_unknown() {
    assert!(Range::parse("99d").is_err());
    let err = Range::parse("bogus").unwrap_err();
    assert!(err.contains("30d"), "error lists valid ranges: {err}");
}
