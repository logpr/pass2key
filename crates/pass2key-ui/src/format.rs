//! Pure helpers for the passkey list and consent dialog.

use pass2key_ctap::ConsentDecision;
use pass2key_vault::CredentialSummary;

use crate::app::PasskeySort;

pub fn filter_and_sort_creds(
    all_creds: Vec<CredentialSummary>,
    search_query: &str,
    sort: PasskeySort,
) -> Vec<CredentialSummary> {
    let query = search_query.trim().to_ascii_lowercase();
    let mut filtered: Vec<_> = all_creds
        .into_iter()
        .filter(|c| {
            query.is_empty()
                || c.rp_id.to_ascii_lowercase().contains(&query)
                || c.user_name
                    .as_deref()
                    .unwrap_or("")
                    .to_ascii_lowercase()
                    .contains(&query)
                || c.note
                    .as_deref()
                    .unwrap_or("")
                    .to_ascii_lowercase()
                    .contains(&query)
        })
        .collect();
    match sort {
        PasskeySort::Site => filtered.sort_by(|a, b| a.rp_id.cmp(&b.rp_id)),
        PasskeySort::Recent => filtered
            .sort_by_key(|c| std::cmp::Reverse(c.last_used_at_unix.unwrap_or(c.created_at_unix))),
    }
    filtered
}

/// Mask an email or username to only its first character followed by `******`.
pub fn mask_account(raw: &str) -> String {
    let trimmed = raw.trim();
    match trimmed.chars().next() {
        Some(first) => format!("{first}******"),
        None => "<kullanıcı yok>".to_owned(),
    }
}

/// Convert UNIX epoch seconds into `YYYY-MM-DD` (UTC) without external date crates.
pub fn format_unix_date(unix_secs: u64) -> String {
    // Howard Hinnant's civil_from_days algorithm.
    let days = i64::try_from(unix_secs / 86_400).unwrap_or(0);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}")
}

pub const fn approve_decision(multi: bool, selected_candidate: usize) -> ConsentDecision {
    if multi {
        ConsentDecision::ApprovedAccount(selected_candidate)
    } else {
        ConsentDecision::Approved
    }
}

#[cfg(test)]
mod tests {
    use super::{format_unix_date, mask_account};

    #[test]
    fn masks_account_email_preserving_only_first_character() {
        assert_eq!(mask_account("alice@example.com"), "a******");
        assert_eq!(mask_account("octocat"), "o******");
        assert_eq!(mask_account("ömer@ornek.tr"), "ö******");
        assert_eq!(mask_account("   "), "<kullanıcı yok>");
    }

    #[test]
    fn formats_unix_dates_accurately() {
        assert_eq!(format_unix_date(0), "1970-01-01");
        assert_eq!(format_unix_date(1_767_225_600), "2026-01-01");
    }
}
