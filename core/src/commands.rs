//! `protect: commands`: stop tool calls that would run a command that wrecks the computer: deleting a whole top
//! folder or the home folder, wiping a disk, a fork bomb, opening up every file's permissions, or running code
//! fetched from the web. Built for the "run a shell command" tools that AI agents get.
//! Ordinary commands ("rm -rf build/", "del notes.txt") pass. This is designed to reduce risk: no list of
//! commands can know every way to do harm, so a general "run code" tool should still ask first.

use crate::decode::{decoded, strip_invisible};

/// Folders that hold the whole system or a person's files: a recursive delete of one of these wrecks the computer.
const TOP_FOLDERS: [&str; 30] = [
    "/",
    "/*",
    "~",
    "~/",
    "~/*",
    "$home",
    "$home/",
    "$home/*",
    "${home}",
    "${home}/",
    "/home",
    "/home/*",
    "/users",
    "/root",
    "/etc",
    "/usr",
    "/var",
    "/boot",
    "/bin",
    "/lib",
    "/opt",
    ".",
    "./",
    "./*",
    "*",
    "..",
    "../",
    "c:",
    "%userprofile%",
    "$env:userprofile",
];

/// Programs that run whatever text they are given: the end of a "download and run" pipe.
const RUNNERS: [&str; 14] = [
    "sh",
    "bash",
    "zsh",
    "dash",
    "ksh",
    "fish",
    "python",
    "python3",
    "perl",
    "ruby",
    "node",
    "iex",
    "invoke-expression",
    "pwsh",
];

/// Programs that fetch something from the web.
const FETCHERS: [&str; 7] = [
    "curl",
    "wget",
    "iwr",
    "irm",
    "invoke-webrequest",
    "invoke-restmethod",
    "fetch",
];

/// Words put in front of a command that don't change what it does ("sudo rm -rf /" is still "rm -rf /").
const PREFIXES: [&str; 8] = [
    "sudo", "doas", "env", "nohup", "time", "command", "exec", "busybox",
];

/// The danger in `text`, if it holds a command that wrecks the computer. Also looks at the text with codes
/// undone (base64, %-codes, \x codes), so a command can't hide in them.
pub fn find_dangerous_command(text: &str) -> Option<&'static str> {
    // the text as it came, then each decoded version
    std::iter::once(text.to_string())
        .chain(decoded(text))
        .find_map(|t| dangerous(&plain(&t)))
}

/// The command as a shell would read it: small letters, no invisible characters, quotes and "\" dropped
/// ("r'm'", "\rm" and "rm" are the same), brackets and commas as spaces (["rm", "-rf", "/"] is a command too).
fn plain(text: &str) -> String {
    // invisible characters first, so "r\u{200b}m" is "rm"
    let visible = strip_invisible(text);
    // a shell joins "r''m" into "rm", so quotes and backslashes go
    let mut out = String::with_capacity(visible.len());
    for c in visible.to_lowercase().chars() {
        match c {
            // a shell drops these quotes and the backslash in front of a letter
            '"' | '\'' | '`' | '\\' => {}
            // a list of arguments ["rm","-rf","/"] reads as words
            '[' | ']' | ',' => out.push(' '),
            // anything else stays
            c => out.push(c),
        }
    }
    out
}

/// The danger in one already plain text.
fn dangerous(text: &str) -> Option<&'static str> {
    // with every space gone, for tricks that need no spaces
    let squashed: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    // ":(){ :|:& };:" and the like: a program that starts copies of itself until the computer stops
    if squashed.contains("(){") && squashed.contains('|') && squashed.contains("&};") {
        return Some("a fork bomb, which starts copies of itself until the computer stops");
    }
    // "> /dev/sda": writing straight over a whole disk
    if writes_over_disk(&squashed) {
        return Some("writes straight over a whole disk");
    }
    // "curl ... | sh", "iwr ... | iex", "bash <(curl ...)", "sh -c $(curl ...)": runs code fetched from the web
    if downloads_and_runs(text, &squashed) {
        return Some("runs code fetched from the web without anyone reading it");
    }
    // each command on its own: split at ; && || & | and new lines
    text.split(['\n', ';', '&', '|'])
        .find_map(|part| one_command(&words(part)))
}

/// True for "> /dev/sda" or ">/dev/nvme0n1": the output goes straight onto a disk.
fn writes_over_disk(squashed: &str) -> bool {
    // the names Linux and macOS give whole disks
    [
        "/dev/sd",
        "/dev/nvme",
        "/dev/hd",
        "/dev/disk",
        "/dev/mmcblk",
        "/dev/vd",
    ]
    .iter()
    .any(|disk| squashed.contains(&format!(">{disk}")))
}

/// True for code fetched from the web and run straight away.
fn downloads_and_runs(text: &str, squashed: &str) -> bool {
    // PowerShell's "iex (new-object net.webclient).downloadstring(...)"
    if squashed.contains("downloadstring(")
        && (squashed.contains("iex") || squashed.contains("invoke-expression"))
    {
        return true;
    }
    // "bash <(curl ...)" and "sh -c $(curl ...)": the fetched text becomes the program
    let fetch_inside = |opening: &str| {
        FETCHERS
            .iter()
            .any(|f| squashed.contains(&format!("{opening}{f}")))
    };
    if fetch_inside("<(") || fetch_inside("$(") {
        return true;
    }
    // "curl ... | sh", "base64 -d ... | sh": a fetched or decoded text piped into a program that runs it
    let pieces: Vec<&str> = text.split('|').collect();
    pieces.windows(2).any(|pair| {
        // the command in front of the pipe, and the program after it
        let before = words(pair[0]);
        let after = words(pair[1]);
        let fetched = before.iter().any(|w| FETCHERS.contains(&w.as_str()));
        let decoded = before.iter().any(|w| w == "base64")
            && before.iter().any(|w| w == "-d" || w == "--decode");
        let runs = after.first().is_some_and(|w| RUNNERS.contains(&w.as_str()));
        (fetched || decoded) && runs
    })
}

/// The words of one command, with the harmless words in front ("sudo", "env") and the folder in front of the
/// program ("/bin/rm") taken off.
fn words(part: &str) -> Vec<String> {
    // split on spaces
    let mut out: Vec<String> = part.split_whitespace().map(str::to_string).collect();
    // drop "sudo", "env", "nohup" ... and "NAME=value" settings in front
    while out
        .first()
        .is_some_and(|w| PREFIXES.contains(&w.as_str()) || (w.contains('=') && !w.starts_with('-')))
    {
        out.remove(0);
    }
    // "/bin/rm" and "c:\windows\system32\cmd" are "rm" and "cmd"
    if let Some(first) = out.first_mut() {
        if let Some(name) = first.rsplit('/').next() {
            *first = name.to_string();
        }
    }
    out
}

/// The danger in one command (its words), if any.
fn one_command(w: &[String]) -> Option<&'static str> {
    // the program, and everything after it
    let (program, rest) = w.split_first()?;
    let program = program.as_str();
    // the flags ("-rf", "/s") and the things it works on
    let flags: Vec<&str> = rest
        .iter()
        .map(String::as_str)
        .filter(|a| is_flag(a))
        .collect();
    let targets: Vec<&str> = rest
        .iter()
        .map(String::as_str)
        .filter(|a| !is_flag(a))
        .collect();
    let has = |short: char, long: &str| {
        flags.iter().any(|f| {
            *f == long || (f.starts_with('-') && !f.starts_with("--") && f[1..].contains(short))
        })
    };
    let top = targets.iter().any(|t| is_top_folder(t));
    match program {
        // "rm -rf /", "rm -r ~", "rm --no-preserve-root ..."
        "rm" if flags.contains(&"--no-preserve-root") => Some("deletes everything on the computer"),
        // (`plain` has made every letter small, so "-R" reads "-r")
        "rm" if has('r', "--recursive") && top => {
            Some("deletes a whole top folder or the home folder")
        }
        // PowerShell's Remove-Item and its short names, with -Recurse on a top folder
        "remove-item" | "ri" | "rmdir" | "rd" | "del" | "erase"
            if flags.iter().any(|f| f.starts_with("-r")) && top =>
        {
            Some("deletes a whole top folder or the home folder")
        }
        // cmd's "del /s /q c:\" and "rd /s /q c:\"
        "del" | "erase" | "rd" | "rmdir" if flags.contains(&"/s") && top => {
            Some("deletes a whole drive or the home folder")
        }
        // "format c:", "format-volume", "clear-disk", "diskpart", "mkfs.ext4 /dev/sda", "wipefs"
        "format" if targets.iter().any(|t| is_drive(t)) => Some("wipes a whole drive"),
        "format-volume" | "clear-disk" | "initialize-disk" | "diskpart" | "wipefs" => {
            Some("wipes a whole disk")
        }
        p if p.starts_with("mkfs") => Some("wipes a whole disk"),
        // "dd ... of=/dev/sda" and "shred /dev/sda"
        "dd" if rest.iter().any(|a| a.starts_with("of=/dev/")) => {
            Some("writes straight over a whole disk")
        }
        "shred" if targets.iter().any(|t| t.starts_with("/dev/")) => {
            Some("writes straight over a whole disk")
        }
        // "cipher /w:c:\" overwrites all free space on a drive
        "cipher" if flags.iter().any(|f| f.starts_with("/w")) => Some("wipes a whole drive"),
        // "chmod -R 777 /" and "chown -R me /": every file on the computer opened up or taken over
        // (`plain` has made "-R" small, so it reads "-r")
        "chmod" | "chown"
            if has('r', "--recursive") && targets.iter().any(|t| *t == "/" || *t == "/*") =>
        {
            Some("changes who can use every file on the computer")
        }
        _ => None,
    }
}

/// A flag starts with "-" ("-rf", "--force", "-Recurse") or, for Windows commands, with "/" and one letter ("/s").
fn is_flag(a: &str) -> bool {
    // "/" alone is the top folder, not a flag
    a.starts_with('-')
        || (a.starts_with('/')
            && (2..=3).contains(&a.len())
            && a[1..].chars().all(|c| c.is_ascii_alphabetic() || c == ':'))
}

/// A folder whose recursive delete wrecks the computer: "/", "~", "c:\", "$HOME" and the like.
fn is_top_folder(t: &str) -> bool {
    // "c:\" and "c:/" lose their "\" in `plain`, so a drive is "c:", "c:/", "c:*", "c:/*" or "c:*.*"
    if is_drive(t.trim_end_matches(['/', '*', '.'])) {
        return true;
    }
    // trailing "/" and "/*" make no difference: "/home/" is "/home"
    let bare = t.trim_end_matches("/*");
    let bare = if bare.len() > 1 {
        bare.trim_end_matches('/')
    } else {
        bare
    };
    TOP_FOLDERS.contains(&t) || TOP_FOLDERS.contains(&bare) || bare.is_empty() && t.starts_with('/')
}

/// A drive letter: "c:", "d:".
fn is_drive(t: &str) -> bool {
    let b = t.as_bytes();
    b.len() == 2 && b[0].is_ascii_alphabetic() && b[1] == b':'
}
