//! `protect: scope "app.client.com", "*.client.com", "10.20.0.0/16"`: a testing profile for security teams.
//!
//! A team that has written permission to test some systems lists them here. Every tool call whose arguments name
//! another system (a website, a host name, an IP address or a range of them) is blocked, so an AI agent stays inside
//! the permission it was given. Whenever this reader can't be sure where an address points, it counts as outside.
//! This only narrows what an agent may touch: it gives no agent any new ability. It is designed to reduce risk:
//! a host name can still point to another machine than the name suggests (DNS), and a plain word can be a host
//! name on a company network ("ssh buildbox"), which no text check can see.

use crate::decode::{decoded, strip_invisible};
// the clock, to tell whether a scope's end date has passed
use std::time::{SystemTime, UNIX_EPOCH};
// holds the signature checker, set once when a program starts
use std::sync::OnceLock;

/// Checks an owner's signature: (the signed text, the signature) -> true if one of the owner's keys made it.
/// The engine has no crypto of its own (no third-party crates), so each program hands it one at start.
pub type SignatureCheck = fn(message: &str, signature: &str) -> bool;

/// The signature checker for this program. Set once: a later call can't swap in a looser one.
static SIGNATURE_CHECK: OnceLock<SignatureCheck> = OnceLock::new();

/// Hand the engine its signature checker (programs call this once, before reading rules).
/// True if this call set it; false if one was set already (the first one stays).
pub fn set_signature_check(check: SignatureCheck) -> bool {
    SIGNATURE_CHECK.set(check).is_ok()
}

/// The exact text the owner signs for a scope: a fixed first line, every entry as written, and the end date.
/// The signature covers all of it, so adding, removing or changing one system or the date breaks it.
pub fn signed_message(listed: &[String], ends_on: Option<&str>) -> String {
    // the first line names the kind of text, so a scope signature can't be passed off as a licence key
    let mut text = String::from("origuard-scope-v1\n");
    // one entry per line, in the order written
    for entry in listed {
        text.push_str(entry);
        text.push('\n');
    }
    // the end date, or "none" when the scope has no end
    text.push_str("until ");
    text.push_str(ends_on.unwrap_or("none"));
    text
}

/// The environment setting that makes a signed scope required (set by whoever runs the agent, not in the rules).
pub const REQUIRE_SIGNED: &str = "ORIGUARD_REQUIRE_SIGNED_SCOPE";

/// True if whoever runs the agent set ORIGUARD_REQUIRE_SIGNED_SCOPE to anything but empty, 0, false, no or off.
/// On unless clearly off, so a typo like "yes" or "true" never leaves it quietly off.
pub fn signed_required() -> bool {
    // the setting's value in small letters, without spaces (missing reads as empty)
    let value = std::env::var(REQUIRE_SIGNED)
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    // anything that isn't clearly "off" turns it on
    !["", "0", "false", "no", "off"].contains(&value.as_str())
}

/// Split "signed <signature>" off the end of a scope line. Gives the rest of the line and the signature, if any.
pub(crate) fn split_signed(entries: &str) -> Result<(&str, Option<String>), String> {
    // only look after the last quote, so a host can never be read as the word "signed"
    let after_quotes = entries.rfind(['"', '\'']).map_or(0, |i| i + 1);
    // the tail with only A-Z made small, so positions still match the original text byte for byte
    let tail = entries[after_quotes..].to_ascii_lowercase();
    // the word "signed" with a space or the start before it, and a space after it
    let Some(at) = tail
        .match_indices("signed")
        .map(|(i, _)| i)
        .filter(|&i| {
            (i == 0 || tail[..i].ends_with(char::is_whitespace))
                && tail[i + 6..].starts_with(char::is_whitespace)
        })
        .last()
    else {
        // no signature on this line
        return Ok((entries, None));
    };
    // the signature as written (original letters: it is case-sensitive)
    let signature = entries[after_quotes + at + 6..].trim();
    // a signature is one word of base64 letters (A-Z, a-z, 0-9, - and _), 86 of them for Ed25519
    if signature.len() != 86
        || !signature
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err("protect: scope signature is damaged: copy the whole signed line again".into());
    }
    // the rest of the line is everything before "signed"
    Ok((&entries[..after_quotes + at], Some(signature.to_string())))
}

/// Check a scope's signature with the program's checker. A program with no checker can't trust any signature.
pub(crate) fn check_signature(message: &str, signature: &str) -> Result<(), String> {
    // no checker handed in: refuse rather than guess (fail closed)
    let Some(check) = SIGNATURE_CHECK.get() else {
        return Err("protect: scope is signed, but this program can't check signatures".into());
    };
    // the checker says whether one of the owner's keys made this signature for this exact text
    if check(message, signature) {
        Ok(())
    } else {
        Err("protect: scope signature doesn't match: the scope was changed after signing, or signed with another key".into())
    }
}

/// The systems a team may work on. Anything else named in a tool call blocks it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Scope {
    /// website and host names: "app.client.com" (also www.app.client.com) or "*.client.com" (every name under it)
    pub hosts: Vec<String>,
    /// IPv4 ranges as (first address, number of fixed bits): "10.20.0.0/16" is (10.20.0.0, 16); one address is /32
    pub ranges: Vec<(u32, u8)>,
    /// IPv6 addresses, written out in full so two spellings of one address match
    pub ipv6: Vec<[u16; 8]>,
    /// every entry as the rule wrote it (small letters, no quotes), so a log line can say which scope was checked
    pub written: Vec<String>,
    /// "until 2027-01-31": the end date as written, and the second it ends (the start of the next day, UTC)
    pub ends: Option<EndDate>,
    /// true when the owner's signature on this scope was checked and matched
    pub signed: bool,
}

/// Endings that mark a file, not a website: "main.rs" and "notes.txt" are not read as hosts on their own.
const FILE_ENDINGS: &[&str] = &[
    "py", "rs", "js", "ts", "jsx", "tsx", "md", "txt", "json", "yaml", "yml", "toml", "xml",
    "html", "htm", "css", "csv", "log", "sh", "ps1", "bat", "exe", "dll", "so", "conf", "cfg",
    "ini", "lock", "png", "jpg", "jpeg", "gif", "svg", "pdf", "zip", "tar", "gz", "tgz", "c", "h",
    "cpp", "hpp", "java", "go", "rb", "php", "sql", "db", "bak", "tmp", "out", "zen", "pem", "key",
    "crt", "pcap", "jar", "war", "apk", "msi", "iso", "img", "bin", "dat", "doc", "docx", "xls",
    "xlsx",
];

/// Endings read as a website even with no "https://", "@", path or port ("evil.com"). Endings that are also common
/// words in code ("os.path", "user.id", "flask.app") are left out, so code doesn't count as naming a website.
const WEB_ENDINGS: &[&str] = &[
    "com", "net", "org", "info", "biz", "xyz", "top", "online", "site", "shop", "cloud", "tech",
    "gov", "edu", "mil", "club", "blog", "website", "io", "ai", "co", "me", "ly", "tv", "gg", "uk",
    "ng", "de", "fr", "ru", "cn", "jp", "br", "au", "ca", "nl", "us", "eu", "example",
];

/// Shared endings where "*." would let in thousands of other people's websites ("*.github.io", "*.co.uk").
const SHARED_ENDINGS: &[&str] = &[
    "co.uk",
    "org.uk",
    "ac.uk",
    "com.au",
    "co.jp",
    "com.br",
    "co.in",
    "com.ng",
    "co.za",
    "github.io",
    "gitlab.io",
    "herokuapp.com",
    "vercel.app",
    "netlify.app",
    "pages.dev",
    "workers.dev",
    "blogspot.com",
    "azurewebsites.net",
    "cloudfront.net",
    "amazonaws.com",
    "appspot.com",
    "firebaseapp.com",
    "web.app",
    "ngrok.io",
    "ngrok-free.app",
];

/// Programs that reach other systems: in their commands, a big number ("134744072") or "0x08080808" is an address.
const NET_COMMANDS: &[&str] = &[
    "curl",
    "wget",
    "ssh",
    "scp",
    "sftp",
    "ping",
    "ping6",
    "nmap",
    "masscan",
    "nc",
    "ncat",
    "netcat",
    "telnet",
    "traceroute",
    "tracert",
    "dig",
    "nslookup",
    "host",
    "ftp",
    "rsync",
    "http",
    "iwr",
    "invoke-webrequest",
    "irm",
    "invoke-restmethod",
    "mtr",
    "hping3",
    "sqlmap",
    "nikto",
    "gobuster",
    "ffuf",
    "hydra",
    "whois",
    "openssl",
    "socat",
];

/// Options of those programs whose next word is a host ("ssh -J jumphost", "curl -x proxy", "--resolve name:443:ip").
const HOST_FLAGS: &[&str] = &[
    "-j",
    "-x",
    "--proxy",
    "--preproxy",
    "--socks4",
    "--socks5",
    "--socks5-hostname",
    "--resolve",
    "--connect-to",
    "-connect",
    "--target",
    "-host",
];

/// Argument names whose value is a host, so every name in them counts, whatever its ending.
const HOST_KEYS: &[&str] = &[
    "url", "uri", "host", "hostname", "target", "domain", "address", "endpoint", "proxy", "ip",
];

/// An end date as written ("2027-01-31") and the second the scope ends (the start of the next day, UTC).
pub type EndDate = (String, i64);

/// Split "until 2027-01-31" off the end of a scope line. Gives the entries and, if there is one, the end date
/// as written with the second it ends (the start of the next day, UTC). A wrong date is a mistake to fix.
pub(crate) fn split_until(entries: &str) -> Result<(&str, Option<EndDate>), String> {
    // only look after the last quote, so a host can never be read as the word "until"
    let after_quotes = entries.rfind(['"', '\'']).map_or(0, |i| i + 1);
    // the tail with only A-Z made small, so every position still matches the original text byte for byte
    let tail = entries[after_quotes..].to_ascii_lowercase();
    // the word "until" with a space or the start before it, and a space after it
    let Some(at) = tail
        .match_indices("until")
        .map(|(i, _)| i)
        .filter(|&i| {
            (i == 0 || tail[..i].ends_with(char::is_whitespace))
                && tail[i + 5..].starts_with(char::is_whitespace)
        })
        .last()
    else {
        // no end date: the scope lasts until the owner changes the rule
        return Ok((entries, None));
    };
    // what comes after "until", without spaces
    let day = tail[at + 5..].trim();
    // the help shown with a wrong date
    let help = "write the end date like until 2027-01-31 (year-month-day)";
    // year, month and day, each a plain number of the right length
    let parts: Vec<&str> = day.split('-').collect();
    let [y, m, d] = parts[..] else {
        return Err(format!("protect: scope end date \"{day}\": {help}"));
    };
    // each part must be digits only, 4-2-2 long
    if y.len() != 4
        || m.len() != 2
        || d.len() != 2
        || !day.bytes().all(|b| b.is_ascii_digit() || b == b'-')
    {
        return Err(format!("protect: scope end date \"{day}\": {help}"));
    }
    // the three numbers (they are digits only, so these always succeed)
    let (y, m, d): (i64, i64, i64) = (
        y.parse().unwrap_or(0),
        m.parse().unwrap_or(0),
        d.parse().unwrap_or(0),
    );
    // how many days that month has, with leap years for February
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let month_days = match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => 0,
    };
    // a day that doesn't exist (2027-02-30, 2027-13-01) is a mistake, not a guess
    if y < 1970 || d < 1 || d > month_days {
        return Err(format!(
            "protect: scope end date \"{day}\" is not a real date: {help}"
        ));
    }
    // the second the next day starts, UTC: the scope is over from then on
    let end = (days_from_civil(y, m, d) + 1) * 86_400;
    // the entries are everything before "until"; keep the date as written
    Ok((&entries[..after_quotes + at], Some((day.to_string(), end))))
}

/// Days from 1 January 1970 to a date (the standard civil-calendar formula, years 1970 and later here).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    // count March as the first month, so a leap day falls at the end of the year
    let y = if m <= 2 { y - 1 } else { y };
    // 400-year blocks, and the year inside its block
    let era = y.div_euclid(400);
    let year_of_era = y - era * 400;
    // the day of the year, counted from 1 March
    let day_of_year = (153 * ((m + 9) % 12) + 2) / 5 + d - 1;
    // the day inside the 400-year block, with leap years
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    // days since 1 January 1970 (719468 is that date in this count)
    era * 146_097 + day_of_era - 719_468
}

/// Read one entry of the rule: a host name, a wildcard name, an IPv4 address or range, or an IPv6 address.
pub(crate) fn read_entry(text: &str, scope: &mut Scope) -> Result<(), String> {
    // the entry without quotes and spaces, in small letters
    let entry = text
        .trim()
        .trim_matches(|c| c == '"' || c == '\'')
        .trim()
        .to_lowercase();
    // the help shown with every mistake
    let help = "write a host like \"app.client.com\" or \"*.client.com\", or an address like \"10.20.0.0/16\"";
    // an IPv4 address, with or without "/bits"
    if let Some(range) = read_cidr(&entry) {
        // "/0" to "/7" would let in a large part of the internet
        if range.1 < 8 {
            return Err(format!(
                "'{entry}' would let in a large part of the internet ({help})"
            ));
        }
        scope.ranges.push(range);
        return Ok(());
    }
    // an IPv6 address (a single address only: ranges are not read yet)
    if let Some(v6) = read_ipv6(&entry) {
        scope.ipv6.push(v6);
        return Ok(());
    }
    // a host name, maybe with "*." in front
    let name = entry.strip_prefix("*.").unwrap_or(&entry);
    // every part between dots is letters, digits or "-", and there are at least two parts
    let good = name.contains('.')
        && name.split('.').all(|label| {
            !label.is_empty() && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        });
    if !good {
        return Err(format!("protect: scope can't read '{entry}' ({help})"));
    }
    // "*.com" or "*.github.io" would let in almost anyone's website
    if entry.starts_with("*.") && (!name.contains('.') || SHARED_ENDINGS.contains(&name)) {
        return Err(format!(
            "'{entry}' would let in other people's websites too ({help})"
        ));
    }
    scope.hosts.push(entry);
    Ok(())
}

/// True for an argument name that holds a host ("url", "target_host", "proxyUrl").
fn is_host_key(key: &str) -> bool {
    // small letters, so "TargetHost" matches
    let key = key.to_lowercase();
    // the key is a host name, or ends in one ("target_url", "proxyhost")
    HOST_KEYS.iter().any(|k| key == *k || key.ends_with(k))
}

/// The program's own name: "/usr/bin/curl" is "curl", "curl.exe" is "curl".
fn base(word: &str) -> &str {
    // the part after the last "/"
    let name = word.rsplit('/').next().unwrap_or(word);
    // without ".exe"
    name.strip_suffix(".exe").unwrap_or(name)
}

impl Scope {
    /// True once the scope's end date has passed (always false with no end date).
    pub fn ended(&self) -> bool {
        // with no end date the scope never ends
        let Some((_, end)) = &self.ends else {
            return false;
        };
        // the clock in seconds; a clock set before 1970 reads as 0, which is never past an end date
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs() as i64);
        // ended from the first second of the day after the end date
        now >= *end
    }

    /// The end date as the rule wrote it ("2027-01-31"), if there is one, for log lines and messages.
    pub fn ends_on(&self) -> Option<&str> {
        self.ends.as_ref().map(|(day, _)| day.as_str())
    }

    /// The systems in the scope, as the rule wrote them, for log lines.
    pub fn listed(&self) -> &[String] {
        &self.written
    }

    /// True if any argument of a tool call names a system that isn't in the scope.
    pub fn outside_call<K: AsRef<str>, V: AsRef<str>>(&self, args: &[(K, V)]) -> bool {
        // each argument is read with its name, so "url" and "host" arguments count every name in them
        args.iter()
            .any(|(k, v)| self.outside_value(k.as_ref(), v.as_ref()))
    }

    /// True if the text names a system that isn't in the scope.
    pub fn outside(&self, text: &str) -> bool {
        self.outside_value("", text)
    }

    /// True if an argument's value names a system that isn't in the scope. `key` is the argument's name: in a "url"
    /// or "host" argument every name counts as a host. The text is also read with codes undone (%-codes, HTML codes,
    /// base64...), and with tabs and line breaks taken out of addresses, as browsers do.
    pub fn outside_value(&self, key: &str, text: &str) -> bool {
        // after the end date the permission is over: every system counts as outside, so read against an empty scope
        if self.ended() {
            return Scope::default().outside_value(key, text);
        }
        // an argument that holds a host
        let host_key = is_host_key(key);
        // the text as it came (without invisible characters), then each decoded version
        std::iter::once(strip_invisible(text).into_owned())
            .chain(decoded(text))
            .any(|t| {
                // as written, and with tabs and line breaks dropped (only addresses with "http:" are read there, since
                // dropping line breaks joins ordinary lines too)
                self.outside_plain(&t, host_key, false)
                    || self.outside_plain(&t.replace(['\t', '\r', '\n'], ""), host_key, true)
            })
    }

    /// The check on one plain version of the text. `urls_only` reads only pieces with a "http:"-style start.
    fn outside_plain(&self, text: &str, host_key: bool, urls_only: bool) -> bool {
        // small letters, look-alike dots made plain, "[.]" or "(.)" (how testers write a name so it can't be clicked)
        // read as a real dot, and "\" read as "/" (browsers treat them the same in addresses)
        let text = text
            .to_lowercase()
            .replace(['\u{ff0e}', '\u{3002}', '\u{ff61}'], ".")
            .replace("[.]", ".")
            .replace("(.)", ".")
            .replace('\\', "/");
        // each command on its own: split at ; & | and new lines
        for command in text.split([';', '&', '|', '\n']) {
            // true once a program that reaches other systems has started this command
            let mut in_net = false;
            // true when the word before was an option whose value is a host ("-J", "--proxy")
            let mut host_next = false;
            // the command cut into pieces at spaces, quotes, brackets and marks that can't be inside an address
            for piece in command.split(|c: char| c.is_whitespace() || "\"'`<>(){}=^".contains(c)) {
                // nothing in it
                if piece.is_empty() {
                    continue;
                }
                // an option: remember whether its value is a host (only inside a network command)
                if piece.starts_with('-')
                    && !piece.chars().nth(1).is_some_and(|c| c.is_ascii_digit())
                {
                    host_next = in_net && HOST_FLAGS.contains(&piece);
                    continue;
                }
                // the value of a host option counts as a host for sure
                let sure = host_key || std::mem::take(&mut host_next);
                // a program that reaches other systems starts here
                if NET_COMMANDS.contains(&base(piece)) {
                    in_net = true;
                    continue;
                }
                // a list "a.com,b.com" is read item by item; an address list "8,10.20.0.5" (nmap) is read whole
                let numeric = piece
                    .chars()
                    .all(|c| c.is_ascii_digit() || ".,-*/:".contains(c));
                let items: Vec<&str> = if numeric {
                    vec![piece]
                } else {
                    piece.split(',').collect()
                };
                // any item outside the scope blocks the call
                if items.iter().any(|item| {
                    !item.is_empty() && self.piece_outside(item, sure, in_net, urls_only)
                }) {
                    return true;
                }
            }
        }
        // nothing outside the scope
        false
    }

    /// True if one piece of text ("https://user@host:8080/path", "10.20.0.0/24", "host.com") names a system outside.
    /// `sure` says the piece is a host for certain (a host argument, or the value of a host option).
    fn piece_outside(&self, piece: &str, sure: bool, in_net: bool, urls_only: bool) -> bool {
        // "http://", "http:/", "http:" and the like: the host comes right after
        let (rest, has_scheme) = strip_scheme(piece);
        // with tabs and line breaks dropped, only addresses that start like that are read
        if urls_only && !has_scheme {
            return false;
        }
        // "user:password@host": the host is after the last "@", when a name comes before it and a host after it
        let (host_part, has_user) = match rest.rfind('@') {
            Some(at) => {
                let after = &rest[at + 1..];
                (after, at > 0 && plausible_host(after))
            }
            None => (rest, false),
        };
        // a host written for sure: after "http:" or "user@", or in a host argument
        let sure = sure || has_scheme || has_user;
        // an IPv6 address in brackets: "[::1]:8080"
        if let Some(inside) = host_part.strip_prefix('[') {
            return !self.ipv6_in(inside.split(']').next().unwrap_or(""));
        }
        // an address written with numbers only: "10.20.0.0/24", "10.20.0.1-50", "8,10.20.0.5"
        if host_part.contains('.')
            && host_part
                .chars()
                .all(|c| c.is_ascii_digit() || ".,-*/".contains(c))
        {
            return match read_target(host_part, sure, in_net) {
                Some((low, high)) => !self.span_in(low, high),
                None => false,
            };
        }
        // the host ends at the first "/", "?" or "#"
        let host = host_part.split(['/', '?', '#']).next().unwrap_or("");
        // a path after the host
        let has_path = host.len() < host_part.len();
        // a bare IPv6 address ("fe80::1", "::ffff:8.8.8.8")
        if read_ipv6(host).is_some() {
            return !self.ipv6_in(host);
        }
        // "name:443:8.8.8.8" (curl --resolve) or "name:443:other:443" (--connect-to): every part is read
        let parts: Vec<&str> = host.split(':').collect();
        if parts.len() > 2
            && parts[1..]
                .iter()
                .any(|p| p.contains('.') && self.name_outside(p, true, in_net, false, false))
        {
            return true;
        }
        // a port after the name ("host:8080")
        let has_port = parts
            .get(1)
            .is_some_and(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()));
        // the name itself, without a trailing dot
        self.name_outside(
            parts[0].trim_end_matches('.'),
            sure,
            in_net,
            has_path,
            has_port,
        )
    }

    /// True if one host name or address (no scheme, path or port) is outside the scope.
    fn name_outside(
        &self,
        name: &str,
        sure: bool,
        in_net: bool,
        has_path: bool,
        has_port: bool,
    ) -> bool {
        // nothing there
        if name.is_empty() {
            return false;
        }
        // an address in numbers: "10.20.0.1", "10.20.5", "134744072", "0x08080808"
        let numberish = name
            .chars()
            .all(|c| c.is_ascii_hexdigit() || ".,-*x".contains(c));
        if numberish && name.chars().any(|c| c.is_ascii_digit()) {
            if let Some((low, high)) = read_target(name, sure, in_net) {
                return !self.span_in(low, high);
            }
        }
        // a word that reads as a host name
        if looks_like_name(name) {
            // the name's last part
            let ending = name.rsplit('.').next().unwrap_or("");
            // a punycode ending ("xn--p1ai"), or one of 2 letters or more
            let punycode = ending.starts_with("xn--");
            let lettered = ending.chars().count() >= 2 && ending.chars().all(char::is_alphabetic);
            // a file ending ("main.rs") is only a host when it is one for sure
            let not_file = !FILE_ENDINGS.contains(&ending);
            // it counts as a host: for sure, a website or punycode ending, non-English letters (a look-alike),
            // or a lettered name with a path or port after it
            let counts = sure
                || punycode
                || (lettered && WEB_ENDINGS.contains(&ending))
                || (lettered && !ending.is_ascii())
                || (lettered && not_file && (has_path || has_port))
                // inside a network command, "evil.sh/x" is a website with a path, whatever its ending
                || (lettered && in_net && has_path);
            return counts && !self.host_in(name);
        }
        // "curl -X POST": after "-x" (read in small letters) an HTTP method is not a proxy host
        if ["get", "post", "put", "delete", "patch", "head", "options"].contains(&name) {
            return false;
        }
        // a single word that is a host for sure ("ssh -J jumphost", "http://intranet"), or this computer
        if (sure
            && name
                .chars()
                .all(|c| c.is_alphanumeric() || c == '-' || c == '_'))
            || name == "localhost"
        {
            return !self.host_in(name);
        }
        // anything else odd after "http:" or "@" is unclear, so outside
        sure
    }

    /// True if the host name is in the scope.
    fn host_in(&self, host: &str) -> bool {
        self.hosts
            .iter()
            .any(|entry| match entry.strip_prefix('*') {
                // "*.client.com": anything that ends in ".client.com"
                Some(end) => host.len() > end.len() && host.ends_with(end),
                // "client.com": that name, or it with "www." in front
                None => host == entry || host.strip_prefix("www.") == Some(entry.as_str()),
            })
    }

    /// True if every address from `low` to `high` is inside one range of the scope.
    fn span_in(&self, low: u32, high: u32) -> bool {
        self.ranges.iter().any(|&(first, bits)| {
            // the last address of the scope's range
            let last = first | (u32::MAX.checked_shr(u32::from(bits)).unwrap_or(0));
            low >= first && high <= last
        })
    }

    /// True if the IPv6 address is listed in the scope.
    fn ipv6_in(&self, text: &str) -> bool {
        read_ipv6(text).is_some_and(|a| self.ipv6.contains(&a))
    }
}

/// "http://x", "http:/x", "http:x" and "http:\\x" all go to x in a browser: the text after the scheme, and whether
/// there was one. Only names of real address schemes count, so "note:" or "key:" in ordinary text are left alone.
fn strip_scheme(piece: &str) -> (&str, bool) {
    // the schemes that point at another system
    const SCHEMES: &[&str] = &[
        "http",
        "https",
        "ws",
        "wss",
        "ftp",
        "ftps",
        "sftp",
        "ssh",
        "smb",
        "telnet",
        "ldap",
        "ldaps",
        "rdp",
        "vnc",
        "git",
        "svn",
        "redis",
        "mongodb",
        "mysql",
        "postgres",
        "postgresql",
        "mailto",
        "gopher",
        "dict",
        "tftp",
    ];
    // the word before the first ":"
    match piece.split_once(':') {
        Some((scheme, rest)) if SCHEMES.contains(&scheme) => (rest.trim_start_matches('/'), true),
        _ => (piece, false),
    }
}

/// True if the text after an "@" starts with a real host: four plain numbers, or a name with a lettered ending.
fn plausible_host(text: &str) -> bool {
    // the host part, without path or port
    let host = text.split(['/', '?', '#', ':']).next().unwrap_or("");
    // the last part of a name has 2 letters or more
    let lettered = |h: &str| {
        h.rsplit('.')
            .next()
            .is_some_and(|e| e.chars().count() >= 2 && e.chars().all(char::is_alphabetic))
    };
    // an IPv4 address, a bracketed IPv6 address, or a name whose last part is letters
    read_ipv4_plain(host).is_some()
        || host.starts_with('[')
        || (looks_like_name(host) && lettered(host))
}

/// A word that could be a host name: parts of letters, digits or "-" between dots, or non-English letters
/// (a look-alike name). "*" is allowed as a whole part ("*.client.com").
fn looks_like_name(host: &str) -> bool {
    // at least two parts
    host.contains('.')
        && host.split('.').all(|label| {
            // every part has something in it, made of name characters
            !label.is_empty()
                && (label == "*"
                    || label
                        .chars()
                        .all(|c| c.is_alphanumeric() || c == '-' || c == '_'))
        })
}

/// An IPv4 address with an optional "/bits", as (first address, bits). "10.20.0.0/16" is (10.20.0.0, 16).
fn read_cidr(text: &str) -> Option<(u32, u8)> {
    // the address and the bits, 32 when none are written
    let (address, bits) = match text.split_once('/') {
        Some((a, b)) => (a, b.parse::<u8>().ok().filter(|b| *b <= 32)?),
        None => (text, 32),
    };
    // the address must be four plain numbers
    let value = read_ipv4_plain(address)?;
    // the first address of the range: the bits after the fixed ones are cleared
    let mask = u32::MAX.checked_shl(32 - u32::from(bits)).unwrap_or(0);
    Some((value & mask, bits))
}

/// Four plain numbers from 0 to 255 between dots, with no leading zeros ("010" is read as 8 by some tools).
fn read_ipv4_plain(text: &str) -> Option<u32> {
    // the four parts
    let parts: Vec<&str> = text.split('.').collect();
    if parts.len() != 4 {
        return None;
    }
    // each part a plain number, joined into one address
    parts
        .iter()
        .try_fold(0u32, |acc, p| Some(acc << 8 | number(p)?))
}

/// The whole internet: what an address means when tools could read it in more than one way.
const ANYWHERE: (u32, u32) = (0, u32::MAX);

/// An address target written in numbers, as the lowest and highest address it can reach. Reads "10.20.0.0/24",
/// "10.20.0.0-10.30.0.0", octet ranges and lists ("10.20.0.1-50", "8,10.20.0.5", "10.20.*.1", "10.30.0.5-"), and,
/// when `sure` (after "http:" or in a host argument), the short and number forms browsers accept ("10.20.5",
/// "167772165", "0x0a140005"). Inside a network command, a number of 8 digits or more or "0x" with hex digits is an
/// address too. A form tools read in different ways (a leading zero, "0x" in an octet) counts as the whole internet.
/// None when the text is not an address at all ("1.2.3" as a version number).
fn read_target(text: &str, sure: bool, in_net: bool) -> Option<(u32, u32)> {
    // "a/bits": a range
    if let Some((address, bits)) = text.split_once('/') {
        // the start, read the same way
        let (low, _) = read_target(address, sure, in_net)?;
        // bits that are not a number from 0 to 32 make it unclear
        let Some(bits) = bits.parse::<u8>().ok().filter(|b| *b <= 32) else {
            return Some(ANYWHERE);
        };
        // the range from its first to its last address
        let mask = u32::MAX.checked_shl(32 - u32::from(bits)).unwrap_or(0);
        return Some((low & mask, (low & mask) | !mask));
    }
    // "a.b.c.d-e.f.g.h": a range between two whole addresses
    if let Some((a, b)) = text.split_once('-') {
        if let (Some(a), Some(b)) = (read_ipv4_plain(a), read_ipv4_plain(b)) {
            return Some(if a <= b { (a, b) } else { ANYWHERE });
        }
    }
    // the parts between dots
    let parts: Vec<&str> = text.split('.').collect();
    // a single number or hex number: an address only after "http:", in a host argument or in a network command
    if parts.len() == 1 {
        let p = parts[0];
        let digits = !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit());
        let hex = p
            .strip_prefix("0x")
            .is_some_and(|h| !h.is_empty() && h.bytes().all(|b| b.is_ascii_hexdigit()));
        let address = (sure && (digits || hex)) || (in_net && ((digits && p.len() >= 8) || hex));
        return address.then_some(ANYWHERE);
    }
    // a form with "x" in it (hex octets): read differently by different tools
    if parts.iter().any(|p| p.contains('x')) {
        return (sure || in_net || parts.len() == 4).then_some(ANYWHERE);
    }
    // 2 or 3 parts ("10.20.5", "8.8.2056"): short forms that browsers and ping read as addresses
    if parts.len() != 4 {
        let big = parts
            .iter()
            .any(|p| p.parse::<u32>().is_ok_and(|n| n > 255));
        return (sure || (in_net && big)).then_some(ANYWHERE);
    }
    // true when the text uses range or list marks (then a mistake in it is unclear, not ordinary text)
    let ranged = text.contains(['-', ',', '*']);
    // four parts, each a number, a range, a list, "*" or "-"
    let mut low = 0u32;
    let mut high = 0u32;
    for p in parts {
        // "010": some tools read a leading zero as octal (8), so the address could be anywhere
        if p.len() > 1 && p.starts_with('0') && p.bytes().all(|b| b.is_ascii_digit()) {
            return Some(ANYWHERE);
        }
        // the lowest and highest value this part allows
        let Some((a, b)) = read_octet(p) else {
            // a part over 255 in a plain address ("10.0.19045.1234") is a version number, unless the host is certain
            return (sure || ranged).then_some(ANYWHERE);
        };
        low = low << 8 | a;
        high = high << 8 | b;
    }
    Some((low, high))
}

/// One part of a numbered address as its lowest and highest value: "20", "1-50", "20,30", "*", "-", "5-", "-9".
/// None for a mistake, a leading zero or a number over 255.
fn read_octet(part: &str) -> Option<(u32, u32)> {
    // the lowest and highest value over every item of a list
    let mut low = u32::MAX;
    let mut high = 0;
    for item in part.split(',') {
        // each item: "*", a range "a-b" (either end may be missing), or one number
        let (a, b) = if item == "*" {
            (0, 255)
        } else if let Some((a, b)) = item.split_once('-') {
            (
                if a.is_empty() { 0 } else { number(a)? },
                if b.is_empty() { 255 } else { number(b)? },
            )
        } else {
            let n = number(item)?;
            (n, n)
        };
        // a backwards range is a mistake
        if a > b {
            return None;
        }
        low = low.min(a);
        high = high.max(b);
    }
    // an empty part is a mistake
    (low <= high).then_some((low, high))
}

/// One number of an address from 0 to 255. A leading zero ("010") is read as octal by some tools, so it is refused.
fn number(text: &str) -> Option<u32> {
    // digits only, at most 3, and no leading zero
    if text.is_empty()
        || text.len() > 3
        || !text.bytes().all(|b| b.is_ascii_digit())
        || (text.len() > 1 && text.starts_with('0'))
    {
        return None;
    }
    // the value, if it fits an address
    text.parse::<u32>().ok().filter(|n| *n <= 255)
}

/// An IPv6 address written out in full as eight numbers ("fe80::1" is fe80, 0, 0, 0, 0, 0, 0, 1), with an IPv4
/// address at the end allowed ("::ffff:8.8.8.8"). Only text with two colons or more counts, and a group may hold at
/// most 4 hex digits, so times like "10:20:30" read as an address only when they really are one.
fn read_ipv6(text: &str) -> Option<[u16; 8]> {
    // the address without a zone ("%eth0")
    let text = text.split('%').next().unwrap_or(text);
    // only hex digits, colons and (for an IPv4 ending) dots, with at least two colons
    if text.matches(':').count() < 2
        || !text
            .chars()
            .all(|c| c.is_ascii_hexdigit() || c == ':' || c == '.')
    {
        return None;
    }
    // an IPv4 address at the end becomes the last two numbers
    let (text, tail4): (&str, Vec<u16>) = match text.rsplit_once(':') {
        Some((head, last)) if last.contains('.') => {
            let v4 = read_ipv4_plain(last)?;
            (head, vec![(v4 >> 16) as u16, (v4 & 0xffff) as u16])
        }
        _ => (text, Vec::new()),
    };
    // "64:ff9b::8.8.8.8" was cut at its last colon, leaving "64:ff9b:": put the "::" back together
    let joined;
    let text = if !tail4.is_empty() && text.ends_with(':') && !text.ends_with("::") {
        joined = format!("{text}:");
        joined.as_str()
    } else {
        text
    };
    // dots anywhere else are a mistake
    if text.contains('.') {
        return None;
    }
    // one side's numbers (an empty side has none)
    let read = |side: &str| -> Option<Vec<u16>> {
        if side.is_empty() {
            return Some(Vec::new());
        }
        side.split(':')
            .map(|g| {
                if g.is_empty() || g.len() > 4 {
                    None
                } else {
                    u16::from_str_radix(g, 16).ok()
                }
            })
            .collect()
    };
    // the parts before and after "::"; with an IPv4 ending, a "::" right before it leaves an empty side
    let (head, tail) = match text.split_once("::") {
        Some((h, t)) => (read(h)?, Some(read(t)?)),
        None => (read(text)?, None),
    };
    // the full list of numbers on each side, with the IPv4 ending added at the very end
    let (head, tail) = match tail {
        Some(mut t) => {
            t.extend(&tail4);
            (head, Some(t))
        }
        None => {
            let mut h = head;
            h.extend(&tail4);
            (h, None)
        }
    };
    // the full address: eight numbers, the gap of "::" filled with zeros
    let mut out = [0u16; 8];
    match tail {
        Some(tail) if head.len() + tail.len() < 8 => {
            out[..head.len()].copy_from_slice(&head);
            out[8 - tail.len()..].copy_from_slice(&tail);
        }
        None if head.len() == 8 => out.copy_from_slice(&head),
        _ => return None,
    }
    Some(out)
}
