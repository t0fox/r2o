use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::PathBuf;

const FLAG_EXACT: u64 = 1;
const FLAG_WILDCARD: u64 = 2;
const FLAG_EXCEPTION: u64 = 4;

fn main() {
    // option_env! не отслеживается Cargo: release ID должен попадать в
    // диагностику даже при инкрементальной пересборке.
    println!("cargo:rerun-if-env-changed=R2O_RELEASE_ID");
    println!("cargo:rerun-if-changed=data/psl_rules.txt");
    println!("cargo:rerun-if-changed=build.rs");

    let manifest = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let source = fs::read_to_string(manifest.join("data/psl_rules.txt"))
        .expect("не удалось прочитать data/psl_rules.txt");
    let mut rules: BTreeMap<Vec<u8>, u64> = BTreeMap::new();
    for line in source.lines() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (key, flag) = if let Some(rule) = line.strip_prefix('!') {
            (rule, FLAG_EXCEPTION)
        } else if let Some(rule) = line.strip_prefix("*.") {
            (rule, FLAG_WILDCARD)
        } else {
            (line, FLAG_EXACT)
        };
        if key.is_empty() {
            continue;
        }
        *rules.entry(key.as_bytes().to_vec()).or_default() |= flag;
    }

    let mut builder = fst::MapBuilder::memory();
    for (key, flags) in &rules {
        builder
            .insert(key, *flags)
            .expect("не удалось добавить правило PSL в индекс");
    }
    let bytes = builder
        .into_inner()
        .expect("не удалось завершить построение индекса PSL");
    let out_dir = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR"));
    fs::write(out_dir.join("psl_rules.fst"), bytes).expect("не удалось записать индекс PSL");
}
