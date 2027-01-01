use serde_json::Value;
use std::env;
use std::fs;
use std::process;

fn validate_risk_filter(input: &str) -> Result<String, String> {
    let filter = input.trim().to_uppercase();

    match filter.as_str() {
        "HIGH" | "MEDIUM" | "LOW" | "ALL" => Ok(filter),

        _ => Err("Invalid risk filter. Use HIGH, MEDIUM, LOW or ALL.".to_string()),
    }
}

fn load_report(path: &str) -> Result<Value, String> {
    let content = fs::read_to_string(path)
        .map_err(|error| format!("Unable to read JSON report: {}", error))?;

    let report: Value = serde_json::from_str(&content)
        .map_err(|error| format!("Invalid JSON report: {}", error))?;

    if !report["files"].is_array() {
        return Err("Report does not contain a valid files array.".to_string());
    }

    Ok(report)
}

fn matches_filter(risk: &str, filter: &str) -> bool {
    filter == "ALL" || risk.eq_ignore_ascii_case(filter)
}

fn display_filtered_report(report: &Value, filter: &str) -> Result<(), String> {
    let files = report["files"].as_array().ok_or("Missing files array")?;

    let mut total_findings = 0;
    let mut matched_findings = 0;
    let mut matched_files = 0;

    println!("========================================");
    println!("       CryptoBOM-Guard");
    println!("       Risk-Based Report Filter");
    println!("========================================");

    println!("Selected risk filter: {}", filter);

    println!(
        "Project: {}",
        report["project"].as_str().unwrap_or("Unknown")
    );

    println!("----------------------------------------");

    for file in files {
        let file_path = file["file_path"].as_str().unwrap_or("Unknown");

        let language = file["language"].as_str().unwrap_or("Unknown");

        let algorithms = file["algorithms"]
            .as_array()
            .ok_or_else(|| format!("Invalid algorithm data in {}", file_path))?;

        let mut file_displayed = false;

        for finding in algorithms {
            total_findings += 1;

            let risk = finding["risk"]
                .as_str()
                .ok_or("Finding has no valid risk level")?;

            if !matches_filter(risk, filter) {
                continue;
            }

            if !file_displayed {
                println!("\nFile: {}", file_path);
                println!("Language: {}", language);
                println!("----------------------------------------");

                matched_files += 1;
                file_displayed = true;
            }

            let algorithm = finding["algorithm"].as_str().unwrap_or("Unknown");

            let recommendation = finding["recommendation"]
                .as_str()
                .unwrap_or("Review required");

            println!("Algorithm: {}", algorithm);
            println!("Risk level: {}", risk);

            if let Some(offset) = finding["byte_offset"].as_u64() {
                println!("Byte offset: {}", offset);
            } else if let Some(line) = finding["line"].as_u64() {
                println!("Line number: {}", line);
            }

            println!("Recommendation: {}", recommendation);
            println!("----------------------------------------");

            matched_findings += 1;
        }
    }

    println!("\n========================================");
    println!("         FILTERED REPORT SUMMARY");
    println!("========================================");

    println!("Selected risk: {}", filter);
    println!("Total findings: {}", total_findings);
    println!("Matching findings: {}", matched_findings);
    println!("Matching files: {}", matched_files);

    println!("Excluded findings: {}", total_findings - matched_findings);

    if matched_findings == 0 {
        println!("No matching findings available.");
    }

    println!("========================================");
    println!("Report filtering completed.");
    println!("Original JSON report preserved.");

    Ok(())
}

fn main() {
    let args: Vec<String> = env::args().collect();

    if args.len() != 2 {
        eprintln!("Usage: cargo run --example filter_report -- HIGH");

        process::exit(1);
    }

    let filter = match validate_risk_filter(&args[1]) {
        Ok(value) => value,

        Err(error) => {
            eprintln!("[ERROR] {}", error);
            process::exit(1);
        }
    };

    let report = match load_report("crypto-report.json") {
        Ok(value) => value,

        Err(error) => {
            eprintln!("[ERROR] {}", error);
            process::exit(1);
        }
    };

    if let Err(error) = display_filtered_report(&report, &filter) {
        eprintln!("[ERROR] {}", error);
        process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accept_high_filter() {
        assert_eq!(validate_risk_filter("HIGH").unwrap(), "HIGH");
    }

    #[test]
    fn accept_lowercase_filter() {
        assert_eq!(validate_risk_filter("medium").unwrap(), "MEDIUM");
    }

    #[test]
    fn reject_invalid_filter() {
        assert!(validate_risk_filter("INVALID").is_err());
    }

    #[test]
    fn accept_all_risks() {
        assert!(matches_filter("HIGH", "ALL"));
        assert!(matches_filter("MEDIUM", "ALL"));
        assert!(matches_filter("LOW", "ALL"));
    }

    #[test]
    fn exclude_non_matching_risk() {
        assert!(!matches_filter("LOW", "HIGH"));
    }

    #[test]
    fn accept_matching_risk() {
        assert!(matches_filter("MEDIUM", "MEDIUM"));
    }

    #[test]
    fn reject_empty_filter() {
        assert!(validate_risk_filter("").is_err());
    }
}
