//! Semantic coloring bands (pure): map a metric value to Ok / Warn / Critical.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Band {
    Ok,
    Warn,
    Critical,
}

/// Higher-is-worse band (error rate, latency, utilization).
pub fn higher_is_worse(value: f64, warn: f64, critical: f64) -> Band {
    if value >= critical {
        Band::Critical
    } else if value >= warn {
        Band::Warn
    } else {
        Band::Ok
    }
}

/// Lower-is-worse band (ready replicas, min instances, free capacity).
pub fn lower_is_worse(value: f64, warn: f64, critical: f64) -> Band {
    if value <= critical {
        Band::Critical
    } else if value <= warn {
        Band::Warn
    } else {
        Band::Ok
    }
}

/// Cloud Run min-instances band: 0 (scale-to-zero) warns about cold starts.
pub fn min_instances_band(min: Option<i64>) -> Band {
    match min {
        Some(n) if n >= 1 => Band::Ok,
        _ => Band::Warn,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn higher_is_worse_bands() {
        assert_eq!(higher_is_worse(0.0, 1.0, 5.0), Band::Ok);
        assert_eq!(higher_is_worse(1.0, 1.0, 5.0), Band::Warn);
        assert_eq!(higher_is_worse(5.0, 1.0, 5.0), Band::Critical);
        assert_eq!(higher_is_worse(9.0, 1.0, 5.0), Band::Critical);
    }

    #[test]
    fn lower_is_worse_bands() {
        assert_eq!(lower_is_worse(10.0, 5.0, 1.0), Band::Ok);
        assert_eq!(lower_is_worse(5.0, 5.0, 1.0), Band::Warn);
        assert_eq!(lower_is_worse(1.0, 5.0, 1.0), Band::Critical);
    }

    #[test]
    fn min_instances() {
        assert_eq!(min_instances_band(Some(1)), Band::Ok);
        assert_eq!(min_instances_band(Some(0)), Band::Warn);
        assert_eq!(min_instances_band(None), Band::Warn);
    }
}
