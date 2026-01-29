//! Constant-Time Verification using dudect methodology
//!
//! This benchmark implements the dudect statistical test for detecting
//! timing side-channels in cryptographic code.
//!
//! # References
//!
//! - dudect paper: https://eprint.iacr.org/2016/1123.pdf
//! - dudect-bencher crate: https://crates.io/crates/dudect-bencher
//!
//! # Usage
//!
//! ```bash
//! cargo bench --bench constant_time_verify
//! ```
//!
//! # Methodology
//!
//! The dudect test works by:
//! 1. Running the function with two classes of inputs (fixed vs random)
//! 2. Measuring execution time for each class
//! 3. Applying Welch's t-test to detect statistical differences
//! 4. If |t| > threshold (typically 4.5), timing leak detected
//!
//! # Interpreting Results
//!
//! - `t < 4.5`: No timing leak detected (pass)
//! - `t >= 4.5`: Potential timing leak (investigate)
//! - Higher sample count = more confidence

use criterion::{black_box, criterion_group, criterion_main, Criterion};
use qnsqy_core::security::{constant_time_compare, constant_time_is_zero};
use rand::RngCore;
use std::time::Instant;

/// Number of measurements per test
const MEASUREMENTS: usize = 100_000;

/// Threshold for Welch's t-test (99.999% confidence)
const T_THRESHOLD: f64 = 4.5;

/// Timing measurement for dudect analysis
struct TimingMeasurement {
    /// Execution times for class A (fixed input)
    class_a: Vec<f64>,
    /// Execution times for class B (random input)
    class_b: Vec<f64>,
}

impl TimingMeasurement {
    fn new() -> Self {
        Self {
            class_a: Vec::with_capacity(MEASUREMENTS),
            class_b: Vec::with_capacity(MEASUREMENTS),
        }
    }

    /// Add a measurement to the appropriate class
    fn add(&mut self, is_class_a: bool, time_ns: f64) {
        if is_class_a {
            self.class_a.push(time_ns);
        } else {
            self.class_b.push(time_ns);
        }
    }

    /// Calculate Welch's t-statistic
    fn welch_t(&self) -> f64 {
        let n_a = self.class_a.len() as f64;
        let n_b = self.class_b.len() as f64;

        if n_a < 2.0 || n_b < 2.0 {
            return 0.0;
        }

        // Calculate means
        let mean_a: f64 = self.class_a.iter().sum::<f64>() / n_a;
        let mean_b: f64 = self.class_b.iter().sum::<f64>() / n_b;

        // Calculate variances
        let var_a: f64 = self
            .class_a
            .iter()
            .map(|x| (x - mean_a).powi(2))
            .sum::<f64>()
            / (n_a - 1.0);
        let var_b: f64 = self
            .class_b
            .iter()
            .map(|x| (x - mean_b).powi(2))
            .sum::<f64>()
            / (n_b - 1.0);

        // Welch's t-statistic
        let se = (var_a / n_a + var_b / n_b).sqrt();
        if se == 0.0 {
            return 0.0;
        }

        (mean_a - mean_b) / se
    }

    /// Check if timing leak detected
    fn has_leak(&self) -> bool {
        self.welch_t().abs() > T_THRESHOLD
    }
}

/// Test constant_time_compare for timing leaks
fn dudect_constant_time_compare() -> (f64, bool) {
    let mut measurements = TimingMeasurement::new();
    let mut rng = rand::thread_rng();

    // Fixed inputs (class A): always compare equal arrays
    let fixed_a = [0x42u8; 32];
    let fixed_b = [0x42u8; 32];

    // Warmup
    for _ in 0..10_000 {
        black_box(constant_time_compare(&fixed_a, &fixed_b));
    }

    for i in 0..MEASUREMENTS {
        let is_class_a = i % 2 == 0;

        if is_class_a {
            // Class A: Compare equal arrays
            let start = Instant::now();
            black_box(constant_time_compare(&fixed_a, &fixed_b));
            let elapsed = start.elapsed().as_nanos() as f64;
            measurements.add(true, elapsed);
        } else {
            // Class B: Compare arrays with random difference position
            let mut random_b = fixed_a;
            let pos = (rng.next_u32() as usize) % 32;
            random_b[pos] ^= 0xFF;

            let start = Instant::now();
            black_box(constant_time_compare(&fixed_a, &random_b));
            let elapsed = start.elapsed().as_nanos() as f64;
            measurements.add(false, elapsed);
        }
    }

    let t = measurements.welch_t();
    (t, measurements.has_leak())
}

/// Test constant_time_is_zero for timing leaks
fn dudect_constant_time_is_zero() -> (f64, bool) {
    let mut measurements = TimingMeasurement::new();
    let mut rng = rand::thread_rng();

    // Fixed input (class A): all zeros
    let zeros = [0u8; 32];

    // Warmup
    for _ in 0..10_000 {
        black_box(constant_time_is_zero(&zeros));
    }

    for i in 0..MEASUREMENTS {
        let is_class_a = i % 2 == 0;

        if is_class_a {
            // Class A: Check all zeros
            let start = Instant::now();
            black_box(constant_time_is_zero(&zeros));
            let elapsed = start.elapsed().as_nanos() as f64;
            measurements.add(true, elapsed);
        } else {
            // Class B: Check array with random non-zero byte
            let mut non_zeros = zeros;
            let pos = (rng.next_u32() as usize) % 32;
            non_zeros[pos] = (rng.next_u32() as u8) | 0x01; // Ensure non-zero

            let start = Instant::now();
            black_box(constant_time_is_zero(&non_zeros));
            let elapsed = start.elapsed().as_nanos() as f64;
            measurements.add(false, elapsed);
        }
    }

    let t = measurements.welch_t();
    (t, measurements.has_leak())
}

/// Criterion benchmark that reports dudect results
fn dudect_benchmarks(c: &mut Criterion) {
    let mut group = c.benchmark_group("dudect_constant_time");

    group.bench_function("constant_time_compare", |b| {
        b.iter(|| {
            let (t, leak) = dudect_constant_time_compare();
            println!(
                "\n  constant_time_compare: t={:.3}, leak={}",
                t,
                if leak { "DETECTED!" } else { "none" }
            );
            assert!(!leak, "Timing leak detected in constant_time_compare!");
        })
    });

    group.bench_function("constant_time_is_zero", |b| {
        b.iter(|| {
            let (t, leak) = dudect_constant_time_is_zero();
            println!(
                "\n  constant_time_is_zero: t={:.3}, leak={}",
                t,
                if leak { "DETECTED!" } else { "none" }
            );
            assert!(!leak, "Timing leak detected in constant_time_is_zero!");
        })
    });

    group.finish();
}

criterion_group!(benches, dudect_benchmarks);
criterion_main!(benches);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_constant_time_compare_no_leak() {
        let (t, leak) = dudect_constant_time_compare();
        println!("constant_time_compare: t={:.3}", t);
        assert!(
            !leak,
            "Timing leak detected! t={:.3} exceeds threshold {}",
            t, T_THRESHOLD
        );
    }

    #[test]
    fn test_constant_time_is_zero_no_leak() {
        let (t, leak) = dudect_constant_time_is_zero();
        println!("constant_time_is_zero: t={:.3}", t);
        assert!(
            !leak,
            "Timing leak detected! t={:.3} exceeds threshold {}",
            t, T_THRESHOLD
        );
    }
}
