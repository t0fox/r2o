//! Кандидаты HTTP-поиска, их идентификаторы и названия исходов.

use r2o_controller::http_search::{
    R2oHsAnswer, answer_name, candidate_count, candidate_key_at, candidate_text, http_plan_id,
};

fn hex(id: &[u8; 16]) -> String {
    id.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn main() {
    println!("count={}", candidate_count());
    for index in 0..candidate_count() {
        println!(
            "candidate {index}={}",
            candidate_key_at(index).unwrap_or_default()
        );
    }
    println!(
        "candidate out_of_range={}",
        if candidate_key_at(candidate_count()).is_some() {
            "some"
        } else {
            "null"
        }
    );

    println!("stable split={}", hex(&http_plan_id("split")));
    println!("stable disorder={}", hex(&http_plan_id("disorder")));
    println!("stable fake-badsum={}", hex(&http_plan_id("fake-badsum")));
    println!(
        "stable fake-spec={}",
        hex(&http_plan_id("fake:ttl=5+badsum"))
    );

    let plan_id: [u8; 16] = std::array::from_fn(|index| index as u8);
    for key in [
        "split",
        "disorder",
        "fake-badsum",
        "fake-badsum-whole",
        "fake-seqshift",
        "fake:ttl=5+badsum",
        "nope",
    ] {
        match candidate_text(key, Some(&plan_id)) {
            Some(text) => {
                println!("plan {key} rc=0");
                print!("{text}");
            }
            None => println!("plan {key} rc=-1"),
        }
    }

    let answers = [
        R2oHsAnswer::None,
        R2oHsAnswer::Real,
        R2oHsAnswer::Injected,
        R2oHsAnswer::Early,
        R2oHsAnswer::Garbage,
        R2oHsAnswer::Silent,
        R2oHsAnswer::Reset,
        R2oHsAnswer::Closed,
        R2oHsAnswer::ConnectFail,
        R2oHsAnswer::Decoy,
        R2oHsAnswer::Cut,
        R2oHsAnswer::Unknown,
    ];
    for (index, answer) in answers.iter().enumerate() {
        println!("answer {index}={}", answer_name(*answer));
    }
}
