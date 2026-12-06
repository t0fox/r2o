use super::{MARK, TUN, checked, command, nft};
use serde_json::Value;
use std::fmt::Write as _;
use std::io;

const OUT: &str = "r2o-warp-forward-out";
const IN: &str = "r2o-warp-forward-reply";

fn chain() -> io::Result<Vec<Value>> {
    let output = command(
        "nft",
        &["-j", "-a", "-n", "list", "chain", "inet", "fw4", "forward"],
        None,
    )?;
    if !output.status.success()
        && String::from_utf8_lossy(&output.stderr).contains("No such file or directory")
    {
        return Ok(Vec::new());
    }
    let text = checked("nft", output)?;
    let document: Value = serde_json::from_str(&text).map_err(io::Error::other)?;
    document
        .get("nftables")
        .and_then(Value::as_array)
        .cloned()
        .ok_or_else(|| io::Error::other("не удалось разобрать цепочку forward fw4"))
}

fn owned(values: &[Value]) -> impl Iterator<Item = (u64, &str)> {
    values.iter().filter_map(|value| {
        let rule = value.get("rule")?;
        let label = rule.get("comment")?.as_str()?;
        let handle = rule.get("handle")?.as_u64()?;
        (handle > 0 && matches!(label, OUT | IN)).then_some((handle, label))
    })
}

pub(super) fn allow() -> io::Result<()> {
    let values = chain()?;
    if values.is_empty() {
        return Ok(());
    }
    let existing = owned(&values).map(|(_, label)| label).collect::<Vec<_>>();
    let terminal_reject = values
        .iter()
        .filter_map(|value| value.get("rule"))
        .find_map(|rule| {
            let conditions = rule.get("expr")?.as_array()?;
            if conditions.len() == 1 && conditions[0]["jump"]["target"] == "handle_reject" {
                rule.get("handle")?.as_u64()
            } else {
                None
            }
        });
    let position = terminal_reject.map_or_else(
        || "add rule inet fw4 forward".into(),
        |handle| format!("insert rule inet fw4 forward position {handle}"),
    );
    let mut batch = String::new();
    if !existing.contains(&OUT) {
        writeln!(
            batch,
            "{position} meta mark {MARK} oifname \"{TUN}\" accept comment \"{OUT}\""
        )
        .unwrap();
    }
    if !existing.contains(&IN) {
        writeln!(
            batch,
            "{position} iifname \"{TUN}\" ct state established,related accept comment \"{IN}\""
        )
        .unwrap();
    }
    if !batch.is_empty() {
        nft(&batch)?;
    }
    Ok(())
}

pub(super) fn remove() -> io::Result<()> {
    let mut batch = String::new();
    for (handle, _) in owned(&chain()?) {
        writeln!(batch, "delete rule inet fw4 forward handle {handle}").unwrap();
    }
    if !batch.is_empty() {
        nft(&batch)?;
    }
    Ok(())
}
