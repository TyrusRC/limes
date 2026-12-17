//! The category subscore curve `S = 100 * exp(-raw / tau)` in pure integer arithmetic.
//!
//! The exponential is evaluated as `1 / exp(x)` with a fixed-point Taylor series, so the result is identical on every
//! platform (no libm, no floating point) and, because every step is a monotone integer operation, exactly monotone
//! in the penalty.

/// The decay constant of the curve, in penalty points.
const TAU: u128 = 160;
/// Penalties are carried in half points so that the 0.5 confidence factor stays an integer.
const HALF_POINTS_PER_POINT: u128 = 2;
/// Fixed-point scale of the series: 40 fractional bits.
const FIXED_ONE: u128 = 1 << 40;
/// Enough terms for the series to converge to zero well before `MAX_EXPONENT`.
const TAYLOR_TERMS: u128 = 64;
/// Beyond this exponent `100000 * exp(-x)` is below one milli-point, so the subscore is 0.
const MAX_EXPONENT: u128 = 16;

/// A subscore of 100 points, in milli-points.
pub const SUBSCORE_MAX_MILLI: u32 = 100_000;

/// The subscore in milli-points for a category penalty given in half points.
pub fn subscore_milli(penalty_half_points: u64) -> u32 {
    let exponent = u128::from(penalty_half_points) * FIXED_ONE / (TAU * HALF_POINTS_PER_POINT);
    if exponent >= MAX_EXPONENT * FIXED_ONE {
        return 0;
    }
    let mut term = FIXED_ONE;
    let mut exp_of_exponent = FIXED_ONE;
    for index in 1..=TAYLOR_TERMS {
        term = term * exponent / FIXED_ONE / index;
        exp_of_exponent += term;
    }
    let subscore = u128::from(SUBSCORE_MAX_MILLI) * FIXED_ONE / exp_of_exponent;
    u32::try_from(subscore).expect("the subscore never exceeds SUBSCORE_MAX_MILLI")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_penalty_is_a_full_subscore() {
        assert_eq!(subscore_milli(0), SUBSCORE_MAX_MILLI);
    }

    #[test]
    fn matches_the_plan_examples_to_the_point() {
        // Penalty points in the plan: low 5, medium 25, high 80, critical 200, ten lows 50.
        let rounded = |points: u64| (subscore_milli(points * 2) + 500) / 1000;
        assert_eq!(rounded(5), 97);
        assert_eq!(rounded(25), 86);
        assert_eq!(rounded(80), 61);
        assert_eq!(rounded(200), 29);
        assert_eq!(rounded(50), 73);
    }

    #[test]
    fn huge_penalties_bottom_out_at_zero() {
        assert_eq!(subscore_milli(u64::MAX), 0);
    }

    #[test]
    fn never_increases_with_the_penalty() {
        let mut previous = SUBSCORE_MAX_MILLI;
        for penalty in 0..6_000 {
            let current = subscore_milli(penalty);
            assert!(current <= previous, "penalty {penalty}");
            previous = current;
        }
    }
}
