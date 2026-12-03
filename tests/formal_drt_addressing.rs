//! Differential test of IPv4 derivation and assignment against the Lean model
//! in `formal/lean` (SUBNET-016..019).
//!
//! Generates random cases, runs each through the real `derive_ip_with_index`
//! and `assign_ip`, and through the Lean model's `tetron_drt` executable, and
//! requires identical results. Ignored by default because it needs a Lean
//! toolchain:
//!
//! ```sh
//! (cd formal/lean && lake build tetron_drt)
//! TETRON_DRT_LEAN=$PWD/formal/lean/.lake/build/bin/tetron_drt \
//!   cargo -q test --test formal_drt_addressing -- --ignored --nocapture
//! ```
//!
//! `TETRON_DRT_CASES` (default 1000000) and `TETRON_DRT_SEED` (default 1)
//! control the run; a failure prints the seed and the differing cases.

use std::collections::BTreeMap;
use std::io::Write;
use std::net::Ipv4Addr;
use std::process::{Command, Stdio};

use iroh::{EndpointId, SecretKey};
use tetron::addressing::{assign_ip, derive_ip_with_index, subnet_host_mask};
use tetron::membership::{Member, MemberList};

const BATCH: usize = 20_000;
const POOL: usize = 2_000;

/// xorshift64*, enough for test-case generation without a new dependency.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    fn chance(&mut self, percent: u64) -> bool {
        self.below(100) < percent
    }
}

fn env_num(key: &str, default: u64) -> u64 {
    std::env::var(key)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

/// Prefix choice biased toward the small subnets where collisions, the
/// broadcast skip and the full check happen.
fn pick_prefix(rng: &mut Rng) -> u8 {
    if rng.chance(60) {
        24 + rng.below(9) as u8
    } else {
        rng.below(33) as u8
    }
}

fn member(identity: EndpointId, ip: Ipv4Addr) -> Member {
    Member {
        identity,
        ip,
        is_coordinator: false,
        hostname: None,
        collision_index: 0,
        last_seen: None,
        veilid_node_id: None,
    }
}

struct Case {
    line: String,
    expected: String,
}

fn derive_case(rng: &mut Rng, pool: &[(EndpointId, String)]) -> Case {
    let (id, id_str) = &pool[rng.below(POOL as u64) as usize];
    let index = match rng.below(10) {
        0..=6 => 0,
        7..=8 => 1 + rng.below(10) as u32,
        _ => rng.next() as u32,
    };
    let base = rng.next() as u32;
    let prefix = pick_prefix(rng);
    let ip = derive_ip_with_index(id, index, (Ipv4Addr::from(base), prefix));
    Case {
        line: format!("D {id_str} {index} {base} {prefix}"),
        expected: u32::from(ip).to_string(),
    }
}

fn assign_case(rng: &mut Rng, pool: &[(EndpointId, String)]) -> Case {
    let prefix = pick_prefix(rng);
    let base = rng.next() as u32;
    let subnet = (Ipv4Addr::from(base), prefix);
    let mask = subnet_host_mask(prefix);
    let usable = u64::from(mask).saturating_sub(2);
    // Up to a few past the usable count, so full subnets occur.
    let k = rng.below(usable.min(250) + 4) as usize;

    let mut list = MemberList::new();
    let mut ids: BTreeMap<EndpointId, usize> = BTreeMap::new();
    for _ in 0..k {
        let slot = rng.below(POOL as u64) as usize;
        let id = pool[slot].0;
        let ip = match rng.below(10) {
            0..=5 => match assign_ip(&list, &id, subnet) {
                Ok((ip, _)) => ip,
                Err(_) => continue,
            },
            6..=8 => Ipv4Addr::from((base & !mask) | (rng.next() as u32 & mask)),
            _ => Ipv4Addr::from(rng.next() as u32),
        };
        if list.add(member(id, ip)).is_ok() {
            ids.insert(id, slot + 1);
        }
    }

    // The identity being placed: sometimes already a member.
    let me_slot = rng.below(POOL as u64) as usize;
    let (me, me_str) = &pool[me_slot];
    let me_id = if list.is_member(me) { me_slot + 1 } else { 0 };

    let mut line = format!("A {me_str} {base} {prefix} {me_id} {}", list.all().len());
    for m in list.all() {
        line.push_str(&format!(" {} {}", ids[&m.identity], u32::from(m.ip)));
    }
    let expected = match assign_ip(&list, me, subnet) {
        Ok((ip, idx)) => format!("{} {idx}", u32::from(ip)),
        Err(_) => "ERR".to_string(),
    };
    Case { line, expected }
}

fn run_lean(lean: &str, cases: &[Case]) -> Vec<String> {
    let mut child = Command::new(lean)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("start the Lean tetron_drt executable");
    let mut input = String::new();
    for c in cases {
        input.push_str(&c.line);
        input.push('\n');
    }
    let mut stdin = child.stdin.take().unwrap();
    let writer = std::thread::spawn(move || stdin.write_all(input.as_bytes()));
    let out = child.wait_with_output().expect("Lean tetron_drt output");
    writer.join().unwrap().expect("write cases to Lean");
    assert!(
        out.status.success(),
        "Lean tetron_drt exited with {}",
        out.status
    );
    String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect()
}

#[test]
#[ignore = "needs the Lean model executable, see the module docs"]
fn rust_matches_lean_model() {
    let lean = std::env::var("TETRON_DRT_LEAN")
        .expect("set TETRON_DRT_LEAN to formal/lean/.lake/build/bin/tetron_drt");
    let total = env_num("TETRON_DRT_CASES", 1_000_000) as usize;
    let seed = env_num("TETRON_DRT_SEED", 1);
    let mut rng = Rng(seed.max(1));

    let pool: Vec<(EndpointId, String)> = (0..POOL)
        .map(|_| {
            let mut bytes = [0u8; 32];
            for chunk in bytes.chunks_mut(8) {
                chunk.copy_from_slice(&rng.next().to_le_bytes());
            }
            let id = SecretKey::from(bytes).public();
            (id, id.to_string())
        })
        .collect();

    let (mut done, mut derive, mut assign, mut errs, mut rotated) = (0, 0, 0, 0, 0);
    let mut mismatches = Vec::new();
    while done < total {
        let n = BATCH.min(total - done);
        let cases: Vec<Case> = (0..n)
            .map(|_| {
                if rng.chance(50) {
                    derive += 1;
                    derive_case(&mut rng, &pool)
                } else {
                    assign += 1;
                    assign_case(&mut rng, &pool)
                }
            })
            .collect();
        let got = run_lean(&lean, &cases);
        assert_eq!(
            got.len(),
            cases.len(),
            "Lean returned a different number of lines"
        );
        for (c, g) in cases.iter().zip(&got) {
            if c.expected == "ERR" {
                errs += 1;
            } else if c.line.starts_with('A') && !c.expected.ends_with(" 0") {
                rotated += 1;
            }
            if *g != c.expected && mismatches.len() < 10 {
                mismatches.push(format!("{}\n  rust: {}\n  lean: {g}", c.line, c.expected));
            }
        }
        done += n;
    }
    println!(
        "seed {seed}: {total} cases ({derive} derive, {assign} assign; \
         {errs} assign errors, {rotated} assigned at index > 0)"
    );
    assert!(
        mismatches.is_empty(),
        "seed {seed}: Rust and the Lean model differ:\n{}",
        mismatches.join("\n")
    );
}
