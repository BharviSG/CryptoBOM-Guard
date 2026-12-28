use std::env;
use std::fs;
use std::process;

const MAX_FILE_SIZE: u64 = 1024 * 1024;

fn display_banner() {
    println!("========================================");
    println!("       CryptoBOM-Guard v0.1.0");
    println!("========================================");
    println!("Module: TLS Fingerprinter");
    println!("Mode: Offline Analysis");
    println!("========================================");
}

fn validate_hex_input(input: &str) -> Result<Vec<u8>, String> {
    let cleaned: String = input.chars().filter(|c| !c.is_whitespace()).collect();

    if cleaned.is_empty() {
        return Err("Input data is empty.".to_string());
    }

    if cleaned.len() % 2 != 0 {
        return Err("Hexadecimal input must contain an even number of characters.".to_string());
    }

    if !cleaned.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("Invalid hexadecimal characters detected.".to_string());
    }

    let mut bytes = Vec::new();

    for index in (0..cleaned.len()).step_by(2) {
        let byte = u8::from_str_radix(&cleaned[index..index + 2], 16)
            .map_err(|_| "Unable to decode input.".to_string())?;

        bytes.push(byte);
    }

    Ok(bytes)
}

fn read_input_file(path: &str) -> Result<String, String> {
    let metadata = fs::metadata(path).map_err(|error| format!("Cannot access file: {}", error))?;

    if !metadata.is_file() {
        return Err("The supplied path is not a file.".to_string());
    }

    if metadata.len() > MAX_FILE_SIZE {
        return Err("Input file exceeds the 1 MB limit.".to_string());
    }

    fs::read_to_string(path).map_err(|error| format!("Cannot read file: {}", error))
}

fn display_summary(data: &[u8], source: &str) {
    println!("\nINPUT VALIDATION SUMMARY");
    println!("----------------------------------------");
    println!("Input source: {}", source);
    println!("Input format: Hexadecimal");
    println!("Total bytes: {}", data.len());
    println!("Hexadecimal validation: PASSED");
    println!("Analysis mode: Offline");
    println!("----------------------------------------");
    println!("Input ready for TLS parsing.");
}

fn main() {
    display_banner();

    let args: Vec<String> = env::args().collect();

    if args.len() > 2 {
        eprintln!("Usage: tls-fingerprinter [input-file]");
        process::exit(1);
    }

    let (input, source) = if args.len() == 2 {
        match read_input_file(&args[1]) {
            Ok(content) => (content, args[1].clone()),
            Err(error) => {
                eprintln!("[ERROR] {}", error);
                process::exit(1);
            }
        }
    } else {
        println!("\nUsing built-in demonstration data.");

        (
            "16 03 03 00 04 01 00 00 00".to_string(),
            "Built-in sample".to_string(),
        )
    };

    println!("\nValidating input data...");

    match validate_hex_input(&input) {
        Ok(data) => {
            display_summary(&data, &source);
        }

        Err(error) => {
            eprintln!("[ERROR] {}", error);
            process::exit(1);
        }
    }

    println!("\nTLS input initialization completed.");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_hex_input() {
        let result = validate_hex_input("16 03 03");

        assert_eq!(result.unwrap(), vec![0x16, 0x03, 0x03]);
    }

    #[test]
    fn invalid_hex_input() {
        assert!(validate_hex_input("ZZ 12").is_err());
    }

    #[test]
    fn empty_input() {
        assert!(validate_hex_input("").is_err());
    }

    #[test]
    fn odd_length_input() {
        assert!(validate_hex_input("ABC").is_err());
    }

    #[test]
    fn whitespace_input() {
        let result = validate_hex_input("16\n03\t03");

        assert_eq!(result.unwrap(), vec![0x16, 0x03, 0x03]);
    }
}
