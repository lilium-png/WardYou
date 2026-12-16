//! Shannon entropy helpers used by the executable heuristics.
//!
//! A high byte-entropy in a PE file is a cheap, local signal of packing or
//! encryption. It is deliberately only a *signal* — never a verdict on its own.

/// Shannon entropy in bits per byte of `data`. Range: `0.0 ..= 8.0`.
pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }

    let mut counts = [0u64; 256];
    for &byte in data {
        counts[byte as usize] += 1;
    }

    let total = data.len() as f64;
    counts
        .iter()
        .filter(|&&count| count != 0)
        .map(|&count| {
            let p = count as f64 / total;
            -p * p.log2()
        })
        .sum()
}

/// Entropy of the first `max_bytes` of a file, streamed from disk.
#[allow(dead_code)]
pub fn entropy_of_file(path: &std::path::Path, max_bytes: usize) -> std::io::Result<f64> {
    use std::io::Read;

    let mut file = std::fs::File::open(path)?;
    let mut buffer = vec![0u8; max_bytes.min(1024 * 1024)];
    let read = file.read(&mut buffer)?;
    Ok(shannon_entropy(&buffer[..read]))
}

/// Human-readable banding used in the UI.
pub fn band(entropy: f64) -> &'static str {
    match entropy {
        e if e >= 7.6 => "highly packed / encrypted",
        e if e >= 7.0 => "high",
        e if e >= 6.0 => "elevated",
        e if e >= 4.5 => "typical executable",
        _ => "low / structured",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_is_zero() {
        assert_eq!(shannon_entropy(&[]), 0.0);
    }

    #[test]
    fn constant_is_zero() {
        assert_eq!(shannon_entropy(&[7; 4096]), 0.0);
    }

    #[test]
    fn uniform_is_eight() {
        let data: Vec<u8> = (0..=255).cycle().take(4096).collect();
        assert!((shannon_entropy(&data) - 8.0).abs() < 1e-9);
    }
}
