// SPDX-License-Identifier: Apache-2.0
//! What reads the bytes of an agent, of a server or of a policy, each with what
//! has to be true of it for any input: a panic is a bug.  `make fuzz` gives it
//! new inputs, and a unit test changes the seeds of fuzz/corpus.
use crate::{broker, policy, push};

pub type Target = (&'static str, fn(&[u8]));

pub const TARGETS: [Target; 4] = [
    ("push", push::fuzz_push),
    ("answer", push::fuzz_answer),
    ("secret", broker::fuzz_secret),
    ("policy", policy::fuzz),
];

pub fn run(target: &str, data: &[u8]) {
    let (_, f) = TARGETS.iter().find(|(name, _)| *name == target).unwrap();
    f(data);
}

/// The first byte says where `data` is cut: it comes in pieces.
pub(crate) fn pieces(data: &[u8]) -> impl Iterator<Item = &[u8]> {
    let (size, data) = data.split_first().unwrap_or((&1, &[]));
    data.chunks(usize::from(*size).max(1))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn changed_seeds_break_nothing() {
        // (xorshift: the same inputs each time)
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        let mut random = |below: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state % below.max(1) as u64) as usize
        };
        for (target, f) in TARGETS {
            let dir = format!("{}/fuzz/corpus/{target}", env!("CARGO_MANIFEST_DIR"));
            let mut seeds: Vec<_> = std::fs::read_dir(dir)
                .unwrap()
                .map(|e| std::fs::read(e.unwrap().path()).unwrap())
                .collect();
            seeds.sort();
            assert!(!seeds.is_empty(), "{target}");
            for seed in &seeds {
                f(seed);
                for _ in 0..3000 {
                    let mut data = seed.clone();
                    for _ in 0..=random(4) {
                        let at = random(data.len());
                        match random(4) {
                            0 if at < data.len() => data[at] = random(256) as u8,
                            1 => data.insert(at, random(256) as u8),
                            2 => data.truncate(at),
                            _ => {
                                let end = at + random(data.len() - at);
                                let part = data[at..end].to_vec();
                                let to = random(data.len());
                                data.splice(to..to, part);
                            }
                        }
                    }
                    f(&data);
                }
            }
        }
    }
}
