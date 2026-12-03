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
use tetron::membership::{Member, MemberList, resolve_ip_tiebreak, validate_no_duplicate_ips};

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

fn make_pool(rng: &mut Rng) -> Vec<(EndpointId, String)> {
    (0..POOL)
        .map(|_| {
            let mut bytes = [0u8; 32];
            for chunk in bytes.chunks_mut(8) {
                chunk.copy_from_slice(&rng.next().to_le_bytes());
            }
            let id = SecretKey::from(bytes).public();
            (id, id.to_string())
        })
        .collect()
}

fn shuffle<T>(rng: &mut Rng, v: &mut [T]) {
    for i in (1..v.len()).rev() {
        v.swap(i, rng.below(i as u64 + 1) as usize);
    }
}

/// `rank:ip:idx` for every member, sorted, the form `tetron_drt` prints.
fn normalize(members: &[Member], rank: &BTreeMap<EndpointId, usize>) -> String {
    let mut keys: Vec<(usize, u32, u32)> = members
        .iter()
        .map(|m| (rank[&m.identity], u32::from(m.ip), m.collision_index))
        .collect();
    keys.sort();
    keys.iter()
        .map(|(r, ip, idx)| format!("{r}:{ip}:{idx}"))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Rust-only properties checked alongside the Lean comparison.
#[derive(Default)]
struct TiebreakStats {
    admitted: usize,
    admitted_moved: usize,
    order_dependent: Vec<String>,
    not_idempotent: Vec<String>,
}

fn tiebreak_case(rng: &mut Rng, pool: &[(EndpointId, String)], stats: &mut TiebreakStats) -> Case {
    let prefix = if rng.chance(70) {
        24 + rng.below(8) as u8
    } else {
        1 + rng.below(23) as u8
    };
    let base = rng.next() as u32;
    let subnet = (Ipv4Addr::from(base), prefix);
    let mask = subnet_host_mask(prefix);
    let usable = u64::from(mask).saturating_sub(2);
    let want = 1 + rng.below(usable.min(60) + 3) as usize;

    let mut chosen: Vec<EndpointId> = Vec::new();
    for _ in 0..want * 2 {
        let id = pool[rng.below(POOL as u64) as usize].0;
        if !chosen.contains(&id) {
            chosen.push(id);
        }
        if chosen.len() == want {
            break;
        }
    }

    // Roster: built by real admissions in random order, or arbitrary.
    let admitted = rng.chance(50);
    let mut roster: Vec<Member> = Vec::new();
    if admitted {
        let mut list = MemberList::new();
        for id in &chosen {
            if let Ok((ip, idx)) = assign_ip(&list, id, subnet) {
                let mut m = member(*id, ip);
                m.collision_index = idx;
                list.add(m.clone()).unwrap();
                roster.push(m);
            }
        }
    } else {
        for id in &chosen {
            let ip = if !roster.is_empty() && rng.chance(20) {
                roster[rng.below(roster.len() as u64) as usize].ip
            } else if rng.chance(80) {
                Ipv4Addr::from((base & !mask) | (rng.next() as u32 & mask))
            } else {
                Ipv4Addr::from(rng.next() as u32)
            };
            let mut m = member(*id, ip);
            m.collision_index = rng.below(4) as u32;
            roster.push(m);
        }
    }

    let mut by_bytes: Vec<EndpointId> = roster.iter().map(|m| m.identity).collect();
    by_bytes.sort_by_key(|id| *id.as_bytes());
    let rank: BTreeMap<EndpointId, usize> = by_bytes
        .iter()
        .enumerate()
        .map(|(i, id)| (*id, i + 1))
        .collect();

    shuffle(rng, &mut roster);
    let out = resolve_ip_tiebreak(roster.clone(), subnet);
    let expected = normalize(&out, &rank);

    let mut reshuffled = roster.clone();
    shuffle(rng, &mut reshuffled);
    if normalize(&resolve_ip_tiebreak(reshuffled, subnet), &rank) != expected
        && stats.order_dependent.len() < 5
    {
        stats.order_dependent.push(normalize(&roster, &rank));
    }
    if validate_no_duplicate_ips(&out).is_ok()
        && normalize(&resolve_ip_tiebreak(out.clone(), subnet), &rank) != expected
        && stats.not_idempotent.len() < 5
    {
        stats.not_idempotent.push(normalize(&roster, &rank));
    }
    if admitted {
        stats.admitted += 1;
        if normalize(&roster, &rank) != expected {
            stats.admitted_moved += 1;
        }
    }

    let mut line = format!("T {base} {prefix} {}", roster.len());
    for m in &roster {
        let ident = pool.iter().find(|(id, _)| *id == m.identity).unwrap();
        line.push_str(&format!(
            " {} {} {} {}",
            rank[&m.identity],
            ident.1,
            u32::from(m.ip),
            m.collision_index
        ));
    }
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

    let pool = make_pool(&mut rng);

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

#[test]
#[ignore = "needs the Lean model executable, see the module docs"]
fn tiebreak_matches_lean_model() {
    let lean = std::env::var("TETRON_DRT_LEAN")
        .expect("set TETRON_DRT_LEAN to formal/lean/.lake/build/bin/tetron_drt");
    let total = env_num("TETRON_DRT_TIEBREAK_CASES", 200_000) as usize;
    let seed = env_num("TETRON_DRT_SEED", 1);
    let mut rng = Rng(seed.max(1));
    let pool = make_pool(&mut rng);

    let mut stats = TiebreakStats::default();
    let (mut done, mut mismatches) = (0, Vec::new());
    while done < total {
        let n = BATCH.min(total - done);
        let cases: Vec<Case> = (0..n)
            .map(|_| tiebreak_case(&mut rng, &pool, &mut stats))
            .collect();
        let got = run_lean(&lean, &cases);
        assert_eq!(
            got.len(),
            cases.len(),
            "Lean returned a different number of lines"
        );
        for (c, g) in cases.iter().zip(&got) {
            if *g != c.expected && mismatches.len() < 5 {
                mismatches.push(format!("{}\n  rust: {}\n  lean: {g}", c.line, c.expected));
            }
        }
        done += n;
    }
    println!(
        "seed {seed}: {total} tiebreak cases; {} rosters built by real admissions, \
         {} of them changed by the tiebreak",
        stats.admitted, stats.admitted_moved
    );
    assert!(
        mismatches.is_empty(),
        "seed {seed}: Rust and the Lean model differ:\n{}",
        mismatches.join("\n")
    );
    assert!(
        stats.order_dependent.is_empty(),
        "seed {seed}: result depends on input order:\n{}",
        stats.order_dependent.join("\n")
    );
    assert!(
        stats.not_idempotent.is_empty(),
        "seed {seed}: tiebreak is not idempotent:\n{}",
        stats.not_idempotent.join("\n")
    );
}
