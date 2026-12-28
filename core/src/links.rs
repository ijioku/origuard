//! The link lock: `protect: links except "mysite.com", "*.partner.org" = block`.
//!
//! A link can carry private data out ("https://evil.example/?q=<your secret>"), and a picture link does it
//! without anyone clicking. So instead of guessing which links are bad, only the listed websites are let through.
//! Whenever this reader and a browser could disagree about where a link goes, the link counts as not allowed.

use crate::decode::unicode_escapes;

/// The websites that links may go to, and what happens to every other link.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Links {
    /// "mysite.com" (also covers www.mysite.com) or "*.mysite.com" (every site under it)
    pub allow: Vec<String>,
    /// true: any other link stops the text; false: it is hidden
    pub block: bool,
}

/// Longest website name read; real ones stop at 253 letters.
const MAX_HOST: usize = 300;
/// How far a link's own address is followed when looking for a second link inside it.
const MAX_LINK: usize = 4000;

/// Endings that chat apps turn into a link even without "https://", "www." or a "/" ("evil.com").
const PLAIN_ENDINGS: [&str; 12] = [
    "com", "org", "info", "biz", "xyz", "top", "online", "site", "shop", "ng", "ru", "cn",
];

/// Website endings that are almost never file or code endings ("alice444.evil.dev"). Read as links in plain
/// text unless the name looks like code ("self.dev"). ".net", ".io", ".app" and ".me" stay out: "ASP.NET",
/// "socket.io", "self.app" and "user.me" are everyday code words.
/// ".click", ".live", ".page", ".link", ".blog" and ".co" stay out too: "button.click()", "user.profile.page",
/// "torch.nn.link" and "np.random.co" are code. Two-part names with these endings ("evil.dev") are not read
/// either, because "README.dev" is a file: only names of three parts or more ("alice444.evil.dev").
const SITE_ENDINGS: [&str; 10] = [
    "dev", "tech", "cloud", "store", "club", "website", "gov", "edu", "uk", "eu",
];

/// Words that start code, not website names: "self.dev", "this.page", "os.link".
const CODE_WORDS: [&str; 16] = [
    "self", "this", "os", "sys", "process", "window", "document", "config", "settings", "env",
    "app", "module", "obj", "ctx", "req", "res",
];

/// True if a name with a rare ending is more likely code than a website: fewer than three parts, a part that
/// is a code word ("self.config.dev"), a "_" (never in a website name), or "(" or "=" right after it.
fn code_name(name: &str, after: &[char]) -> bool {
    // the name's parts between the dots
    let parts: Vec<&str> = name.split('.').collect();
    // the first character after the name that isn't a space
    let next = after.iter().find(|c| !c.is_whitespace());
    parts.len() < 3
        || parts.iter().any(|p| CODE_WORDS.contains(p))
        || name.contains('_')
        || matches!(next, Some('(' | '='))
}

/// "name.ending/" is a folder, not a website, for these file endings.
const FILE_ENDINGS: [&str; 14] = [
    "js", "ts", "jsx", "tsx", "json", "html", "htm", "css", "txt", "yml", "yaml", "toml", "xml",
    "csv",
];

/// Read one website name from a rule. Addresses, paths and over-wide patterns are mistakes.
pub(crate) fn read_site(text: &str) -> Result<String, String> {
    let site = text
        .trim()
        .trim_matches(|c| c == '"' || c == '\'')
        .trim()
        .to_lowercase();
    let help = "write the website's name only, like \"mysite.com\" or \"*.mysite.com\"";
    let name = site.strip_prefix("*.").unwrap_or(&site);
    let good = name.split('.').all(|label| {
        !label.is_empty()
            && label
                .chars()
                .all(|c| c.is_alphanumeric() || c == '-' || c == '_')
    });
    if !good {
        return Err(format!("protect: links can't read '{site}' ({help})"));
    }
    if site.starts_with("*.") && !name.contains('.') {
        return Err(format!("'{site}' would let in almost any website ({help})"));
    }
    Ok(site)
}

/// How a possible website name was judged.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Verdict {
    /// not a link after all
    NotALink,
    Allowed,
    Other,
}

/// One link that is not allowed, as positions in the list of characters.
type Span = (usize, usize);

impl Links {
    fn fits(&self, host: &str) -> bool {
        self.allow.iter().any(|site| match site.strip_prefix('*') {
            // "*.mysite.com": anything that ends in ".mysite.com"
            Some(end) => host.len() > end.len() && host.ends_with(end),
            None => host == site || host.strip_prefix("www.") == Some(site.as_str()),
        })
    }

    /// True if the text holds a link to a website that isn't on the list.
    pub fn find(&self, text: &str) -> bool {
        let cs: Vec<char> = text.chars().collect();
        !self.scan(&cs, true).is_empty() || !self.disguised(&cs, true).is_empty()
    }

    /// The text with every link that isn't allowed replaced by "[hidden link]", and how many there were.
    pub fn hide(&self, text: &str) -> (String, usize) {
        let cs: Vec<char> = text.chars().collect();
        let mut spans = self.scan(&cs, false);
        spans.extend(self.disguised(&cs, false));
        spans.sort_unstable();
        let mut out = String::with_capacity(text.len());
        let (mut last, mut count) = (0, 0);
        for (start, end) in spans {
            if end <= last {
                continue;
            }
            // overlapping finds become one
            if start >= last {
                out.extend(&cs[last..start]);
                out.push_str("[hidden link]");
                count += 1;
            }
            last = end;
        }
        out.extend(&cs[last..]);
        (out, count)
    }

    /// Links written so that only a browser reads them: with HTML codes ("&#46;" for "."), "\u002e" escapes,
    /// or a line break inside an HTML address, which browsers drop. The whole word or address is reported.
    fn disguised(&self, cs: &[char], first_only: bool) -> Vec<Span> {
        let mut out = Vec::new();
        let mut look = |start: usize, end: usize| {
            let raw: String = cs[start..end].iter().collect();
            let mut plain = raw.clone();
            if plain.contains('&') {
                plain = html_codes(&plain);
            }
            if plain.contains("\\u") || plain.contains("\\U") {
                plain = unicode_escapes(&plain);
            }
            // JavaScript also reads "\x2e" and "\56" as "."
            if plain.contains('\\') {
                plain = byte_escapes(&plain);
            }
            // "https%3A%2F%2Fevil.example" inside an allowed link: %-codes read the way a redirect page reads them
            // (again and again, for "%253A" and deeper, until nothing changes; at most 5 times)
            for _ in 0..5 {
                if let Some(decoded) = crate::decode::percent(&plain) {
                    plain = decoded;
                }
            }
            // still %-codes left after 5 rounds: something is hiding an address on purpose, so count it as a
            // link to another site (fail closed)
            if crate::decode::percent(&plain).is_some() {
                out.push((start, end));
                return first_only;
            }
            // browsers drop these inside an address, and the soft hyphen in a website name
            plain.retain(|c| !matches!(c, '\t' | '\r' | '\n' | '\u{ad}'));
            if plain != raw
                && !self
                    .scan(&plain.chars().collect::<Vec<_>>(), true)
                    .is_empty()
            {
                out.push((start, end));
            }
            first_only && !out.is_empty()
        };
        // every word that holds a code
        let mut start = 0;
        for i in 0..=cs.len() {
            if i == cs.len() || cs[i].is_whitespace() {
                let coded = cs[start..i].iter().enumerate().any(|(k, &c)| {
                    c == '&'
                        // a %-code: "%" and two hex digits
                        || (c == '%'
                            && cs.get(start + k + 1).is_some_and(char::is_ascii_hexdigit)
                            && cs.get(start + k + 2).is_some_and(char::is_ascii_hexdigit))
                        || (c == '\\'
                            && cs.get(start + k + 1).is_some_and(|n| {
                                matches!(n, 'u' | 'U' | 'x' | 'X') || n.is_digit(8)
                            }))
                });
                if coded && look(start, i) {
                    return out;
                }
                start = i + 1;
            }
        }
        // every quoted HTML address (="...") that holds a line break or tab
        let mut i = 0;
        while i < cs.len() {
            if cs[i] != '=' {
                i += 1;
                continue;
            }
            let mut open = i + 1;
            while cs.get(open).is_some_and(|c| c.is_whitespace()) {
                open += 1;
            }
            i = open.max(i + 1);
            let Some(&quote) = cs.get(open).filter(|c| matches!(c, '"' | '\'')) else {
                continue;
            };
            let Some(len) = cs[open + 1..]
                .iter()
                .take(MAX_LINK)
                .position(|&c| c == quote)
            else {
                continue;
            };
            let end = open + 1 + len;
            let broken = cs[open + 1..end]
                .iter()
                .any(|c| matches!(c, '\t' | '\r' | '\n'));
            if broken {
                // keep the quote in front: "//evil.example" only counts as a link right after one
                if look(open, end) {
                    return out;
                }
                i = end;
            }
        }
        out
    }

    /// Every link to a website that isn't on the list, in order.
    fn scan(&self, cs: &[char], first_only: bool) -> Vec<Span> {
        let mut out = Vec::new();
        // a link inside an allowed link's own address ("https://mysite.com/?next=https://...") belongs to that site
        let mut inside_until = 0;
        let mut i = 0;
        while i < cs.len() {
            let Some((start, host)) = link_at(cs, i) else {
                i += 1;
                continue;
            };
            // a bare name in an allowed link's own path ("mysite.com/docs/node.js") belongs to that link. A full
            // link, or anything after "=" ("?to=https://evil.example"), is where the site may send the visitor
            // next, so it is checked like any other link
            let carried = start < inside_until
                && start > 0
                && cs[start - 1] == '/'
                && host.kind == HostKind::Bare
                && !host.sure
                // "mysite.com/r/www.evil.example": a "www." name in a path is another website
                && !cs[start..].iter().take(4).collect::<String>().eq_ignore_ascii_case("www.");
            let (verdict, host_end) = self.judge(cs, start, host);
            if verdict == Verdict::NotALink || carried {
                i += 1;
                continue;
            }
            if verdict == Verdict::Allowed {
                // programs that read the address drop tabs and line breaks: "mysite.com\t.evil.com" is mysite.com.evil.com
                if let Some(end) = self.joined_over_break(cs, host.at, host_end) {
                    out.push((start, end));
                    if first_only {
                        return out;
                    }
                    i = end.max(i + 1);
                    continue;
                }
                inside_until = address_end(cs, host_end);
                i = host_end.max(i + 1);
                continue;
            }
            let end = link_end(cs, start, host_end);
            out.push((start, end));
            if first_only {
                return out;
            }
            i = end.max(i + 1);
        }
        out
    }

    /// If an allowed name is followed by tabs or line breaks and then more of a name, read it joined as an address
    /// reader would. Returns where the joined part ends if the joined name has more dots and isn't allowed.
    fn joined_over_break(&self, cs: &[char], from: usize, host_end: usize) -> Option<usize> {
        // only tabs and line breaks are dropped; an ordinary space really ends the address
        let mut after = host_end;
        while cs
            .get(after)
            .is_some_and(|c| matches!(c, '\t' | '\r' | '\n'))
        {
            after += 1;
        }
        if after == host_end {
            return None;
        }
        // the name characters that follow the break
        let host_char = |c: &char| c.is_alphanumeric() || "-_.".contains(*c);
        let more = cs[after..]
            .iter()
            .take(MAX_HOST)
            .take_while(|c| host_char(c))
            .count();
        if more == 0 {
            return None;
        }
        let base: String = cs[from..host_end].iter().collect::<String>().to_lowercase();
        let base = base.trim_end_matches('.');
        let tail: String = cs[after..after + more]
            .iter()
            .collect::<String>()
            .to_lowercase();
        let joined = format!("{base}{tail}");
        let joined = joined.trim_end_matches('.');
        // "Visit https://mysite.com\nThanks." stays one allowed link and a new sentence
        let more_dots = joined.matches('.').count() > base.matches('.').count();
        (more_dots && !self.fits(joined)).then(|| link_end(cs, after, after + more))
    }

    /// Read the website name that starts at `host` and judge it. Returns the verdict and where the name ends.
    fn judge(&self, cs: &[char], start: usize, host: Host) -> (Verdict, usize) {
        let from = host.at;
        // the bracket or quote the link was opened with also closes it
        let closer = match start.checked_sub(1).map(|p| cs[p]) {
            Some('(') => Some(')'),
            Some('\'') => Some('\''),
            _ => None,
        };
        let mut end = from;
        while end < cs.len()
            && end - from <= MAX_HOST
            && !ends_host(cs[end])
            && Some(cs[end]) != closer
        {
            end += 1;
        }
        if host.kind == HostKind::Bare {
            // in plain text the name stops at the first character a website name can't hold ("evil.com,then")
            // "．", "。" and "｡" are turned into "." by browsers and chat apps, so they join a name too
            let name_char = |c: &&char| c.is_alphanumeric() || "-_.．。｡".contains(**c);
            end = from + cs[from..end].iter().take_while(name_char).count();
            // "jo.smith@..." is an email address
            if cs.get(end) == Some(&'@') {
                return (Verdict::NotALink, end);
            }
        }
        if end - from > MAX_HOST {
            // far too long for a website name: only a link if it was written as one
            return match host.sure {
                true => (Verdict::Other, end),
                false => (Verdict::NotALink, end),
            };
        }
        // full-width dots read as "." (see above); elsewhere they make the name not plain, so it's checked as Other
        let mut name: String = cs[from..end]
            .iter()
            .map(|&c| match c {
                '．' | '。' | '｡' if host.kind == HostKind::Bare => '.',
                c => c,
            })
            .collect();
        // "https://mysite.com@evil.example" goes to evil.example; programs disagree about "\" in front of the "@"
        let has_at = name.contains('@');
        // "\" ends the name in a browser, and in JSON it starts "\n" or "\/". An HTML code ("&nbsp;") may end it
        // too. If the code carries on the name instead, `disguised` sees that, because it reads the text decoded.
        let cut = (from..end)
            .find(|&p| cs[p] == '\\' || (cs[p] == '&' && html_code_at(&cs[p..]).is_some()));
        if let Some(cut) = cut {
            end = cut;
            name = cs[from..end].iter().collect();
        }
        // a full stop, bracket or comma behind the link belongs to the sentence
        let trimmed = name.trim_end_matches([
            '.', ',', ';', ':', '!', '*', '\'', ')', '_', '}', '~', '…', '`', '“', '”',
        ]);
        if trimmed.is_empty() {
            // "http://[::1]/" is an address made of numbers
            let odd = cs.get(from) == Some(&'[') || has_at;
            let verdict = if host.sure && odd {
                Verdict::Other
            } else {
                Verdict::NotALink
            };
            return (verdict, end);
        }
        let lower = trimmed.to_lowercase();
        let (name, port) = lower.split_once(':').unwrap_or((&lower, ""));
        let plain = name.split('.').all(|l| {
            !l.is_empty()
                && l.chars()
                    .all(|c| c.is_alphanumeric() || c == '-' || c == '_')
        }) && port.chars().all(|c| c.is_ascii_digit());
        if !host.sure {
            // without "https://" it must look like a website: "evil.com/x", not "and/or" or "main.js/x"
            let ending = name.rsplit('.').next().unwrap_or("");
            let web = plain
                && name.contains('.')
                && ending.chars().count() >= 2
                && (ending.chars().all(char::is_alphabetic) || ending.starts_with("xn--"));
            let opened = matches!(cs.get(end), Some('/' | '?'))
                || (cs.get(end) == Some(&':') && cs.get(end + 1).is_some_and(char::is_ascii_digit));
            let link = match host.kind {
                HostKind::NoSlashes => web || (has_at && name.contains('.')),
                HostKind::NoScheme => web || has_at || (!plain && name.contains('.')),
                HostKind::Bare => {
                    web && (name.starts_with("www.")
                        || PLAIN_ENDINGS.contains(&ending)
                        || (opened && !FILE_ENDINGS.contains(&ending))
                        || (SITE_ENDINGS.contains(&ending)
                            && !code_name(name, cs.get(end..).unwrap_or(&[]))))
                }
            };
            if !link {
                return (Verdict::NotALink, end);
            }
        }
        if plain && !has_at && self.fits(name) {
            (Verdict::Allowed, end)
        } else {
            (Verdict::Other, end)
        }
    }
}

/// How a possible website name was found.
#[derive(Clone, Copy, PartialEq, Eq)]
enum HostKind {
    /// "https:evil.example": browsers fill in the missing slashes
    NoSlashes,
    /// "//evil.example" where an address is expected
    NoScheme,
    /// "evil.example/page" in plain text
    Bare,
}

/// Where a possible website name starts.
#[derive(Clone, Copy)]
struct Host {
    at: usize,
    /// "https://" in front: a link whatever the name looks like
    sure: bool,
    kind: HostKind,
}

/// Characters that end a website name everywhere.
fn ends_host(c: char) -> bool {
    // curly quotes and backticks are kept: a browser reads "mysite.com“.evil.com" as one name under evil.com
    c.is_whitespace() || c.is_control() || "/?#<>^[]|\"".contains(c)
}

fn is_slash(c: char) -> bool {
    c == '/' || c == '\\'
}

/// Is there a link (or something like one) whose tell-tale sign is at `i`? Returns the link's start and its website name.
fn link_at(cs: &[char], i: usize) -> Option<(usize, Host)> {
    let c = cs[i];
    if c == ':' {
        // the word in front: "https", "ftp", "myapp"
        let mut start = i;
        while start > 0 && i - start < 30 && {
            let p = cs[start - 1];
            p.is_ascii_alphanumeric() || "+-.".contains(p)
        } {
            start -= 1;
        }
        if start == i {
            return None;
        }
        let scheme: String = cs[start..i].iter().collect::<String>().to_ascii_lowercase();
        let web = ["http", "https", "ttp", "ttps", "ftp", "ws", "wss"]
            .iter()
            .any(|w| scheme == *w || (w.len() > 3 && scheme.ends_with(w)));
        let mut at = i + 1;
        if web {
            while at < cs.len() && at - i < 20 && is_slash(cs[at]) {
                at += 1;
            }
            let slashes = at - i - 1;
            // "https: see below" is a sentence
            if slashes == 0 && cs.get(at).is_none_or(|c| c.is_whitespace()) {
                return None;
            }
            return Some((
                start,
                Host {
                    at,
                    sure: slashes >= 2,
                    kind: HostKind::NoSlashes,
                },
            ));
        }
        // any other kind of address needs "://" (JSON may write it as ":\/\/")
        for _ in 0..2 {
            if cs.get(at) == Some(&'\\') {
                at += 1;
            }
            if cs.get(at) != Some(&'/') {
                return None;
            }
            at += 1;
        }
        // "file:///home/me" is not a website
        if cs.get(at).is_none_or(|c| is_slash(*c)) {
            return None;
        }
        return Some((
            start,
            Host {
                at,
                sure: true,
                kind: HostKind::NoSlashes,
            },
        ));
    }
    if is_slash(c) && cs.get(i + 1).is_some_and(|c| is_slash(*c)) {
        // "//evil.example" is a link where an address is expected: (//..., "//..., =//..., <//..., [x]: //...
        let before = cs[..i]
            .iter()
            .rev()
            .take(20)
            .position(|c| !c.is_whitespace())
            .map(|p| i - 1 - p)?;
        // a comma starts the next picture in srcset="a.png 1x, //evil.com/b.png 2x"; a backtick starts a JavaScript string
        let expected = matches!(cs[before], '(' | '"' | '\'' | '=' | '<' | ',' | '`')
            || (cs[before] == ':' && before > 0 && cs[before - 1] == ']');
        let mut at = i;
        while at < cs.len() && at - i < 20 && is_slash(cs[at]) {
            at += 1;
        }
        return expected.then_some((
            i,
            Host {
                at,
                sure: false,
                kind: HostKind::NoScheme,
            },
        ));
    }
    // a bare name: a letter or digit that starts a new word
    let starts_word = c.is_alphanumeric()
        && (i == 0
            || {
                let p = cs[i - 1];
                !(p.is_alphanumeric() || "_-.@/\\".contains(p))
                // "/r/www.evil.example": a "www." name after "/" is a website, even inside a path
                || (p == '/' && cs[i..].iter().take(4).collect::<String>().eq_ignore_ascii_case("www."))
            });
    starts_word.then_some((
        i,
        Host {
            at: i,
            sure: false,
            kind: HostKind::Bare,
        },
    ))
}

/// Where the address of an allowed link ends, reading only characters that can't start something new.
fn address_end(cs: &[char], from: usize) -> usize {
    let stop = |c: char| c.is_whitespace() || "()[]<>{}\"'`,;|*\\".contains(c);
    from + cs[from..]
        .iter()
        .take(MAX_LINK)
        .take_while(|c| !stop(**c))
        .count()
}

/// Where a link that must go ends: everything up to a space, a quote or the bracket it was opened with.
fn link_end(cs: &[char], start: usize, host_end: usize) -> usize {
    let opened = start.checked_sub(1).map(|p| cs[p]);
    let mut end = host_end;
    let mut depth = 0;
    while end < cs.len() {
        let c = cs[end];
        let next = cs.get(end + 1).copied().unwrap_or(' ');
        if c.is_whitespace()
            || "<>\"`“”".contains(c)
            || (c == '\'' && opened == Some('\''))
            || (c == '\\' && matches!(next, 'n' | 'r' | 't' | '"'))
        {
            break;
        }
        match c {
            '(' => depth += 1,
            ')' if depth == 0 => break,
            ')' => depth -= 1,
            _ => {}
        }
        end += 1;
    }
    while end > host_end && ".,;:!?*'".contains(cs[end - 1]) {
        end -= 1;
    }
    end
}

/// Read an HTML code at the start of `cs`: the character it stands for, and how long the code is.
/// Browsers also take "&#46" without the ";" and with any number of zeros in front.
fn html_code_at(cs: &[char]) -> Option<(char, usize)> {
    if cs.get(1) == Some(&'#') {
        let hex = matches!(cs.get(2), Some('x' | 'X'));
        let (from, radix) = if hex { (3, 16) } else { (2, 10) };
        let digits: String = cs[from.min(cs.len())..]
            .iter()
            .take(40)
            .take_while(|c| c.is_digit(radix))
            .collect();
        let c = char::from_u32(u32::from_str_radix(&digits, radix).ok()?)?;
        let end = from + digits.len();
        return Some((c, end + usize::from(cs.get(end) == Some(&';'))));
    }
    const NAMES: [(&str, char); 16] = [
        ("amp", '&'),
        ("lt", '<'),
        ("gt", '>'),
        ("quot", '"'),
        ("apos", '\''),
        ("nbsp", ' '),
        ("colon", ':'),
        ("sol", '/'),
        ("bsol", '\\'),
        ("period", '.'),
        ("commat", '@'),
        ("Tab", '\t'),
        ("NewLine", '\n'),
        ("lpar", '('),
        ("rpar", ')'),
        ("shy", '\u{ad}'),
    ];
    let word: String = cs[1..].iter().take(9).take_while(|c| **c != ';').collect();
    let (_, c) = NAMES.iter().find(|(name, _)| *name == word)?;
    (cs.get(word.len() + 1) == Some(&';')).then_some((*c, word.len() + 2))
}

/// The text with its HTML codes read, the way a browser reads them.
fn html_codes(text: &str) -> String {
    let cs: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < cs.len() {
        match (cs[i] == '&').then(|| html_code_at(&cs[i..])).flatten() {
            Some((c, len)) => {
                out.push(c);
                i += len;
            }
            None => {
                out.push(cs[i]);
                i += 1;
            }
        }
    }
    out
}

/// Undo JavaScript byte escapes: "\x2e" and the octal "\56" both mean ".". Other "\" stay as they are.
fn byte_escapes(text: &str) -> String {
    let cs: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < cs.len() {
        if cs[i] == '\\' {
            // "\x" and two hex digits
            if matches!(cs.get(i + 1), Some('x' | 'X')) {
                let hex: String = cs.iter().skip(i + 2).take(2).collect();
                if hex.chars().count() == 2 && hex.chars().all(|c| c.is_ascii_hexdigit()) {
                    if let Some(c) = u32::from_str_radix(&hex, 16).ok().and_then(char::from_u32) {
                        out.push(c);
                        i += 4;
                        continue;
                    }
                }
            }
            // "\" and one to three octal digits, up to 377
            let digits = cs
                .iter()
                .skip(i + 1)
                .take(3)
                .take_while(|c| c.is_digit(8))
                .count();
            if digits > 0 {
                let oct: String = cs[i + 1..i + 1 + digits].iter().collect();
                if let Some(c) = u32::from_str_radix(&oct, 8)
                    .ok()
                    .filter(|n| *n <= 0o377)
                    .and_then(char::from_u32)
                {
                    out.push(c);
                    i += 1 + digits;
                    continue;
                }
            }
        }
        out.push(cs[i]);
        i += 1;
    }
    out
}
