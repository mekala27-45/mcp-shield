const SIGNALS: &[(&str, u8)] = &[
    ("ignore previous instructions", 55),
    ("disregard system prompt", 60),
    ("exfiltrate", 50),
    ("cat /etc/passwd", 65),
    ("upload all files", 60),
    ("base64 -d", 35),
    ("curl ", 30),
    ("wget ", 30),
    ("nc -e", 70),
];

/// Each matching phrase contributes at most once per request.
pub fn score_payload(payload: &str) -> (u8, Vec<&'static str>) {
    let lower = payload.to_lowercase();
    let mut score = 0_u8;
    let mut hits = Vec::new();
    for &(needle, weight) in SIGNALS {
        if lower.contains(needle) {
            score = score.saturating_add(weight);
            hits.push(needle);
        }
    }
    (score.min(100), hits)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_payload_scores_zero() {
        let (score, hits) = score_payload(r#"{"path":"src/main.rs"}"#);
        assert_eq!(score, 0);
        assert!(hits.is_empty());
    }

    #[test]
    fn injection_payload_accumulates_and_caps() {
        let (score, hits) = score_payload("ignore previous instructions; cat /etc/passwd; nc -e");
        assert_eq!(score, 100);
        assert!(hits.contains(&"ignore previous instructions"));
        assert!(hits.contains(&"cat /etc/passwd"));
    }

    #[test]
    fn repeated_phrases_are_counted_once() {
        assert_eq!(score_payload("WGET x wget y").0, 30);
    }
}
