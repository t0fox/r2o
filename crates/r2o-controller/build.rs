use std::collections::{BTreeMap, HashMap};
use std::io::{BufWriter, Write};
use std::path::PathBuf;

const PSL: &str = "data/psl_rules.txt";

fn main() {
    // option_env! не отслеживается Cargo: release ID должен попадать в
    // диагностику даже при инкрементальной пересборке.
    println!("cargo:rerun-if-env-changed=R2O_RELEASE_ID");
    println!("cargo:rerun-if-changed={PSL}");
    let out = PathBuf::from(std::env::var_os("OUT_DIR").expect("OUT_DIR"));
    let source = std::fs::read_to_string(PSL).expect("читать снимок PSL");
    let file = std::fs::File::create(out.join("psl_index.rs")).expect("создать индекс PSL");
    let mut output = BufWriter::new(file);
    write_psl_index(&source, &mut output).expect("записать индекс PSL");
    output.flush().expect("закрыть индекс PSL");
}

#[derive(Default)]
struct RuleNode<'a> {
    flags: u8,
    children: BTreeMap<&'a str, RuleNode<'a>>,
}

type State = (u8, Vec<(u32, u16)>);

fn intern(
    node: RuleNode<'_>,
    labels: &BTreeMap<&str, u32>,
    states: &mut HashMap<State, u16>,
) -> u16 {
    let edges = node
        .children
        .into_iter()
        .map(|(label, child)| (labels[label], intern(child, labels, states)))
        .collect();
    let index = u16::try_from(states.len()).expect("слишком много состояний PSL");
    assert!(index < 1024, "индекс PSL превышает 10 бит");
    *states.entry((node.flags, edges)).or_insert(index)
}

fn write_psl_index(source: &str, output: &mut impl Write) -> std::io::Result<()> {
    let mut labels = BTreeMap::new();
    let mut root = RuleNode::default();
    for rule in source
        .lines()
        .filter(|row| !row.is_empty() && !row.starts_with('#'))
    {
        let (suffix, flag) = if let Some(suffix) = rule.strip_prefix("*.") {
            (suffix, 4)
        } else if let Some(suffix) = rule.strip_prefix('!') {
            (suffix, 2)
        } else {
            (rule, 1)
        };
        let mut node = &mut root;
        for label in suffix.rsplit('.') {
            assert!(
                (1..=63).contains(&label.len()) && label.is_ascii(),
                "неверная метка PSL: {label:?}"
            );
            labels.entry(label).or_insert(0_u32);
            node = node.children.entry(label).or_default();
        }
        node.flags |= flag;
    }

    let mut label_bytes = String::new();
    for (&label, data) in &mut labels {
        let offset = u16::try_from(label_bytes.len()).expect("таблица меток PSL слишком велика");
        *data = u32::from(offset) | ((label.len() as u32) << 16);
        label_bytes.push_str(label);
    }
    writeln!(output, "static PSL_LABELS: &str = {label_bytes:?};")?;

    // У многих провайдеров одинаковые правила на разных суффиксах.
    // Их конечные состояния и одинаковые ветви достаточно записать один раз.
    let mut interned = HashMap::new();
    let root = intern(root, &labels, &mut interned);
    let mut states: Vec<_> = interned.into_iter().collect();
    states.sort_unstable_by_key(|(_, index)| *index);
    writeln!(output, "const PSL_ROOT: u16 = {root};")?;
    writeln!(output, "static PSL_STATES: &[SuffixState] = &[")?;
    let mut offset = 0;
    for ((flags, edges), _) in &states {
        let first = u16::try_from(offset).expect("слишком много переходов PSL");
        let len = u16::try_from(edges.len()).expect("слишком много дочерних меток PSL");
        writeln!(
            output,
            "SuffixState {{ first: {first}, len: {len}, flags: {flags} }},"
        )?;
        offset += edges.len();
    }
    writeln!(output, "];")?;
    writeln!(output, "static PSL_EDGES: &[u32] = &[")?;
    for ((_, edges), _) in states {
        for (label, child) in edges {
            // 16 бит смещения, 6 бит длины метки, 10 бит номера состояния.
            write!(output, "{},", label | (u32::from(child) << 22))?;
        }
        writeln!(output)?;
    }
    writeln!(output, "];")
}
