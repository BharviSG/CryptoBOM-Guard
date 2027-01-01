use std::env;
use std::fs;
use std::process;

const MAX_FILE_SIZE: u64 = 1024 * 1024;
const TLS_HEADER_SIZE: usize = 5;

#[derive(Debug, PartialEq)]
struct TlsRecordHeader {
    content_type: u8,
    version_major: u8,
    version_minor: u8,
    length: u16,
}

#[derive(Debug, PartialEq)]
struct TlsRecord {
    header: TlsRecordHeader,
    payload: Vec<u8>,
}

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

fn parse_tls_header(data: &[u8]) -> Result<TlsRecordHeader, String> {
    if data.len() < TLS_HEADER_SIZE {
        return Err("Incomplete TLS record header.".to_string());
    }

    let header = TlsRecordHeader {
        content_type: data[0],
        version_major: data[1],
        version_minor: data[2],
        length: u16::from_be_bytes([data[3], data[4]]),
    };

    Ok(header)
}

fn parse_tls_record(data: &[u8]) -> Result<TlsRecord, String> {
    let header = parse_tls_header(data)?;

    let expected_length = TLS_HEADER_SIZE + usize::from(header.length);

    if data.len() < expected_length {
        return Err(format!(
            "Incomplete record: expected {} bytes, received {} bytes.",
            expected_length,
            data.len()
        ));
    }

    if data.len() > expected_length {
        return Err("Additional bytes detected. Only one record is supported.".to_string());
    }

    let payload = data[TLS_HEADER_SIZE..expected_length].to_vec();

    Ok(TlsRecord { header, payload })
}

fn content_type_name(content_type: u8) -> &'static str {
    match content_type {
        20 => "Change Cipher Spec",
        21 => "Alert",
        22 => "Handshake",
        23 => "Application Data",
        24 => "Heartbeat",
        _ => "Unknown",
    }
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
}

#[derive(Debug, PartialEq)]
struct HandshakeHeader {
    handshake_type: u8,
    length: usize,
}

fn handshake_type_name(value: u8) -> &'static str {
    match value {
        1 => "Client Hello",
        2 => "Server Hello",
        4 => "New Session Ticket",
        8 => "Encrypted Extensions",
        11 => "Certificate",
        12 => "Server Key Exchange",
        13 => "Certificate Request",
        14 => "Server Hello Done",
        15 => "Certificate Verify",
        16 => "Client Key Exchange",
        20 => "Finished",
        _ => "Unknown",
    }
}

fn parse_handshake_header(payload: &[u8]) -> Result<HandshakeHeader, String> {
    if payload.len() < 4 {
        return Err("Incomplete handshake header.".to_string());
    }

    let handshake_type = payload[0];

    let length =
        ((payload[1] as usize) << 16) | ((payload[2] as usize) << 8) | (payload[3] as usize);

    Ok(HandshakeHeader {
        handshake_type,
        length,
    })
}

fn validate_handshake_length(payload: &[u8]) -> Result<HandshakeHeader, String> {
    let header = parse_handshake_header(payload)?;

    let actual_length = payload.len() - 4;

    if actual_length < header.length {
        return Err(format!(
            "Incomplete or fragmented handshake: expected {} bytes, found {}.",
            header.length, actual_length
        ));
    }

    if actual_length > header.length {
        return Err("Additional handshake data detected. \
             Only one message is supported."
            .to_string());
    }

    Ok(header)
}

fn display_handshake_analysis(payload: &[u8]) {
    println!("\nTLS HANDSHAKE ANALYSIS");
    println!("========================================");

    match validate_handshake_length(payload) {
        Ok(header) => {
            println!(
                "Handshake type: {}",
                handshake_type_name(header.handshake_type)
            );

            println!("Handshake type value: {}", header.handshake_type);

            println!("Handshake header length: 4 bytes");

            println!("Declared body length: {} bytes", header.length);

            println!("Actual body length: {} bytes", payload.len() - 4);

            println!("Handshake length validation: PASSED");

            if header.length == 0 {
                println!("[NOTICE] Empty handshake body.");

                println!("Full handshake validation unavailable.");
            }
        }

        Err(error) => {
            println!("[WARNING] {}", error);
            println!("Handshake length validation: FAILED");
        }
    }

    println!("========================================");
}

fn identify_record_version(major: u8, minor: u8) -> &'static str {
    match (major, minor) {
        (3, 0) => "SSL 3.0 record value",
        (3, 1) => "TLS 1.0 record value",
        (3, 2) => "TLS 1.1 record value",
        (3, 3) => "TLS 1.2 / TLS 1.3 compatibility value",
        _ => "Unknown record version",
    }
}

fn record_version_status(major: u8, minor: u8) -> &'static str {
    match (major, minor) {
        (3, 0) => "Legacy record value",
        (3, 1) => "Legacy or compatibility value",
        (3, 2) => "Legacy record value",
        (3, 3) => "Handshake inspection required",
        _ => "Unrecognized version",
    }
}

fn display_version_analysis(header: &TlsRecordHeader) {
    let major = header.version_major;
    let minor = header.version_minor;

    println!("\nTLS VERSION ANALYSIS");
    println!("========================================");

    println!("Major version byte: {}", major);

    println!("Minor version byte: {}", minor);

    println!("Hexadecimal version: 0x{:02X}{:02X}", major, minor);

    println!("Record version: {}", identify_record_version(major, minor));

    println!("Version status: {}", record_version_status(major, minor));

    println!("Negotiated version: NOT DETERMINED");

    println!(
        "[NOTICE] Record version alone cannot establish \
         the negotiated TLS version."
    );

    println!("========================================");
}

fn display_tls_record(record: &TlsRecord) {
    println!("\nTLS RECORD ANALYSIS");
    println!("========================================");

    println!(
        "Content type: {}",
        content_type_name(record.header.content_type)
    );

    println!("Content type value: {}", record.header.content_type);

    println!(
        "Record version bytes: 0x{:02X}{:02X}",
        record.header.version_major, record.header.version_minor
    );

    println!("Header length: {} bytes", TLS_HEADER_SIZE);

    println!("Declared payload length: {} bytes", record.header.length);

    println!("Actual payload length: {} bytes", record.payload.len());

    println!(
        "Total record length: {} bytes",
        TLS_HEADER_SIZE + record.payload.len()
    );

    println!("Record length validation: PASSED");
    println!("========================================");

    display_version_analysis(&record.header);

    if record.header.content_type == 22 {
        display_handshake_analysis(&record.payload);
        display_cipher_suites(&record.payload);
    } else {
        println!("\nHandshake analysis skipped for this record type.");
    }
}

#[cfg(test)]
mod version_tests {
    use super::*;

    #[test]
    fn identify_ssl3_record() {
        assert_eq!(identify_record_version(3, 0), "SSL 3.0 record value");
    }

    #[test]
    fn identify_tls10_record() {
        assert_eq!(identify_record_version(3, 1), "TLS 1.0 record value");
    }

    #[test]
    fn identify_tls11_record() {
        assert_eq!(identify_record_version(3, 2), "TLS 1.1 record value");
    }

    #[test]
    fn identify_compatibility_version() {
        assert_eq!(
            identify_record_version(3, 3),
            "TLS 1.2 / TLS 1.3 compatibility value"
        );
    }

    #[test]
    fn identify_unknown_version() {
        assert_eq!(identify_record_version(99, 99), "Unknown record version");
    }

    #[test]
    fn verify_version_status() {
        assert_eq!(record_version_status(3, 3), "Handshake inspection required");
    }

    #[test]
    fn avoid_incorrect_tls13_detection() {
        assert_eq!(identify_record_version(3, 4), "Unknown record version");
    }
}

#[cfg(test)]
mod handshake_tests {
    use super::*;

    #[test]
    fn parse_client_hello_header() {
        let data = [1, 0, 0, 0];

        let header = parse_handshake_header(&data).unwrap();

        assert_eq!(header.handshake_type, 1);
        assert_eq!(header.length, 0);
    }

    #[test]
    fn parse_server_hello_header() {
        let data = [2, 0, 0, 4];

        let header = parse_handshake_header(&data).unwrap();

        assert_eq!(header.handshake_type, 2);
        assert_eq!(header.length, 4);
    }

    #[test]
    fn reject_incomplete_header() {
        let data = [1, 0, 0];

        assert!(parse_handshake_header(&data).is_err());
    }

    #[test]
    fn reject_incomplete_handshake() {
        let data = [1, 0, 0, 5, 10, 20];

        assert!(validate_handshake_length(&data).is_err());
    }

    #[test]
    fn accept_matching_body_length() {
        let data = [1, 0, 0, 2, 10, 20];

        assert!(validate_handshake_length(&data).is_ok());
    }

    #[test]
    fn reject_additional_handshake_data() {
        let data = [1, 0, 0, 1, 10, 20];

        assert!(validate_handshake_length(&data).is_err());
    }

    #[test]
    fn identify_handshake_types() {
        assert_eq!(handshake_type_name(1), "Client Hello");

        assert_eq!(handshake_type_name(2), "Server Hello");

        assert_eq!(handshake_type_name(99), "Unknown");
    }

    #[test]
    fn decode_three_byte_length() {
        let data = [1, 0, 1, 0];

        let header = parse_handshake_header(&data).unwrap();

        assert_eq!(header.length, 256);
    }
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

    let data = match validate_hex_input(&input) {
        Ok(bytes) => bytes,

        Err(error) => {
            eprintln!("[ERROR] {}", error);
            process::exit(1);
        }
    };

    display_summary(&data, &source);

    println!("\nParsing TLS record...");

    match parse_tls_record(&data) {
        Ok(record) => {
            display_tls_record(&record);

            println!("\nTLS record processing completed.");
        }

        Err(error) => {
            eprintln!("[ERROR] {}", error);
            process::exit(1);
        }
    }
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

    #[test]
    fn valid_tls_header() {
        let data = [0x16, 0x03, 0x03, 0x00, 0x04];

        let header = parse_tls_header(&data).unwrap();

        assert_eq!(header.content_type, 22);
        assert_eq!(header.version_major, 3);
        assert_eq!(header.version_minor, 3);
        assert_eq!(header.length, 4);
    }

    #[test]
    fn incomplete_tls_header() {
        let data = [0x16, 0x03];

        assert!(parse_tls_header(&data).is_err());
    }

    #[test]
    fn valid_record_length() {
        let data = [0x16, 0x03, 0x03, 0x00, 0x04, 0x01, 0x00, 0x00, 0x00];

        let record = parse_tls_record(&data).unwrap();

        assert_eq!(record.payload.len(), 4);
        assert_eq!(record.header.length, 4);
    }

    #[test]
    fn incomplete_payload() {
        let data = [0x16, 0x03, 0x03, 0x00, 0x04, 0x01];

        assert!(parse_tls_record(&data).is_err());
    }

    #[test]
    fn unexpected_extra_bytes() {
        let data = [0x16, 0x03, 0x03, 0x00, 0x01, 0x01, 0x02];

        assert!(parse_tls_record(&data).is_err());
    }

    #[test]
    fn content_type_detection() {
        assert_eq!(content_type_name(22), "Handshake");
        assert_eq!(content_type_name(21), "Alert");
        assert_eq!(content_type_name(23), "Application Data");
        assert_eq!(content_type_name(99), "Unknown");
    }
}

fn cipher_suite_name(id: u16) -> &'static str {
    match id {
        0x1301 => "TLS_AES_128_GCM_SHA256",
        0x1302 => "TLS_AES_256_GCM_SHA384",
        0x1303 => "TLS_CHACHA20_POLY1305_SHA256",
        0x1304 => "TLS_AES_128_CCM_SHA256",
        0x1305 => "TLS_AES_128_CCM_8_SHA256",
        _ => "Unknown cipher suite",
    }
}

fn extract_cipher_suites(body: &[u8]) -> Result<Vec<u16>, String> {
    // Legacy version and random field
    if body.len() < 35 {
        return Err("Incomplete ClientHello body.".to_string());
    }

    let session_id_length = body[34] as usize;

    if session_id_length > 32 {
        return Err("Invalid session ID length.".to_string());
    }

    let position = 35 + session_id_length;

    if body.len() < position + 2 {
        return Err("Missing cipher suite length.".to_string());
    }

    let suite_length = u16::from_be_bytes([body[position], body[position + 1]]) as usize;

    if suite_length == 0 || suite_length % 2 != 0 {
        return Err("Invalid cipher suite list length.".to_string());
    }

    let start = position + 2;
    let end = start + suite_length;

    if body.len() < end {
        return Err("Incomplete cipher suite list.".to_string());
    }

    let mut suites = Vec::new();

    for pair in body[start..end].chunks_exact(2) {
        let suite = u16::from_be_bytes([pair[0], pair[1]]);

        suites.push(suite);
    }

    Ok(suites)
}

fn display_cipher_suites(payload: &[u8]) {
    let header = match validate_handshake_length(payload) {
        Ok(header) => header,
        Err(_) => return,
    };

    if header.handshake_type != 1 {
        return;
    }

    println!("\nCIPHER SUITE ANALYSIS");
    println!("========================================");

    let body = &payload[4..];

    match extract_cipher_suites(body) {
        Ok(suites) => {
            let mut recognized = 0;
            let mut unknown = 0;

            println!("Total offered cipher suites: {}", suites.len());

            println!("----------------------------------------");

            for suite in &suites {
                let name = cipher_suite_name(*suite);

                if name == "Unknown cipher suite" {
                    unknown += 1;
                } else {
                    recognized += 1;
                }

                println!("0x{:04X} | {}", suite, name);
            }

            println!("----------------------------------------");

            println!("Recognized cipher suites: {}", recognized);

            println!("Unknown cipher suites: {}", unknown);

            println!("Cipher suite extraction: PASSED");

            println!("Negotiated cipher suite: NOT DETERMINED");
        }

        Err(error) => {
            println!("[NOTICE] {}", error);

            println!("Cipher suite extraction unavailable.");
        }
    }

    println!("========================================");
}

#[cfg(test)]
mod cipher_suite_tests {
    use super::*;

    fn sample_body() -> Vec<u8> {
        let mut body = vec![0u8; 35];

        body[0] = 3;
        body[1] = 3;

        body.extend_from_slice(&[0x00, 0x06, 0x13, 0x01, 0x13, 0x02, 0x13, 0x03]);

        body
    }

    #[test]
    fn identify_aes128() {
        assert_eq!(cipher_suite_name(0x1301), "TLS_AES_128_GCM_SHA256");
    }

    #[test]
    fn identify_aes256() {
        assert_eq!(cipher_suite_name(0x1302), "TLS_AES_256_GCM_SHA384");
    }

    #[test]
    fn identify_chacha20() {
        assert_eq!(cipher_suite_name(0x1303), "TLS_CHACHA20_POLY1305_SHA256");
    }

    #[test]
    fn identify_unknown_suite() {
        assert_eq!(cipher_suite_name(0xFFFF), "Unknown cipher suite");
    }

    #[test]
    fn extract_multiple_suites() {
        let body = sample_body();

        let result = extract_cipher_suites(&body).unwrap();

        assert_eq!(result.len(), 3);

        assert_eq!(result, vec![0x1301, 0x1302, 0x1303]);
    }

    #[test]
    fn reject_incomplete_body() {
        let body = vec![0u8; 10];

        assert!(extract_cipher_suites(&body).is_err());
    }

    #[test]
    fn reject_invalid_session_length() {
        let mut body = sample_body();

        body[34] = 40;

        assert!(extract_cipher_suites(&body).is_err());
    }

    #[test]
    fn reject_odd_suite_length() {
        let mut body = sample_body();

        body[36] = 5;

        assert!(extract_cipher_suites(&body).is_err());
    }

    #[test]
    fn reject_truncated_suite_list() {
        let mut body = sample_body();

        body.pop();

        assert!(extract_cipher_suites(&body).is_err());
    }
}
