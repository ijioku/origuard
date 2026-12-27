//! `protect: commands`: stop tool calls that would run a command that wrecks the computer: deleting a whole top
//! folder or a home folder, wiping a disk, a fork bomb, opening up every file's permissions, or running code
//! fetched from the web. Built for the "run a shell command" tools that AI agents get.
//! Ordinary commands ("rm -rf build/", "del notes.txt") pass. This is designed to reduce risk: no list of
//! commands can know every way to do harm (code in Python or other languages isn't read), so a general
//! "run code" tool should still ask first.

use crate::decode::{decoded, strip_invisible};

/// Folders that hold the whole system or a person's files: a recursive delete of one of these wrecks the computer.
/// (Written without a trailing "/", "/*" or "/.": `trimmed` takes those off before the check.)
const TOP_FOLDERS: &[&str] = &[
    // the top of the Linux and macOS file system, the home folder and its names
    "/",
    "~",
    "$home",
    "${home}",
    // the folders that hold every user's files
    "/home",
    "/users",
    "/root",
    // the folders that hold the system itself
    "/etc",
    "/usr",
    "/var",
    "/boot",
    "/bin",
    "/sbin",
    "/lib",
    "/lib64",
    "/opt",
    "/srv",
    "/mnt",
    "/media",
    "/dev",
    "/proc",
    "/sys",
    // macOS's system folders
    "/system",
    "/library",
    "/applications",
    "/private",
    // the folder above the current one
    "..",
    // Windows names for a person's home folder
    "%userprofile%",
    "$env:userprofile",
    "%homepath%",
    "%homedrive%%homepath%",
    "$env:homepath",
    // Windows names for the system drive and the Windows folder
    "%systemdrive%",
    "$env:systemdrive",
    "%windir%",
    "$env:windir",
    "%systemroot%",
    "$env:systemroot",
    "c:/windows",
    "c:/users",
];

/// Programs that run whatever text they are given: the end of a "download and run" pipe.
const RUNNERS: &[&str] = &[
    // Unix shells
    "sh",
    "bash",
    "zsh",
    "dash",
    "ksh",
    "fish",
    "source",
    ".",
    // script languages that read a program from their input
    "python",
    "python3",
    "perl",
    "ruby",
    "node",
    // Windows: PowerShell's "run this text", PowerShell itself and cmd
    "iex",
    "invoke-expression",
    "pwsh",
    "powershell",
    "cmd",
];

/// Programs that fetch something from the web.
const FETCHERS: &[&str] = &[
    "curl",
    "wget",
    "iwr",
    "irm",
    "invoke-webrequest",
    "invoke-restmethod",
    "fetch",
];

/// Words put in front of a command that don't change what it does ("sudo rm -rf /" is still "rm -rf /"),
/// including shells that run the command they are given ("sh -c rm -rf /").
const WRAPPERS: &[&str] = &[
    // run as another user, with other settings, or later
    "sudo",
    "doas",
    "su",
    "env",
    "nohup",
    "time",
    "command",
    "exec",
    "busybox",
    "nice",
    "ionice",
    "timeout",
    "stdbuf",
    "setsid",
    "strace",
    "xargs",
    "eval",
    "start",
    // shells that run the text after "-c" (or "/c" for cmd, "-command" for PowerShell)
    "sh",
    "bash",
    "zsh",
    "dash",
    "ksh",
    "fish",
    "pwsh",
    "powershell",
    "cmd",
];

/// Programs that delete files, for a list of top folders piped into them ("ls / | xargs rm -rf").
const DELETERS: &[&str] = &["rm", "remove-item", "ri", "del", "erase", "rd", "rmdir"];

/// Programs that print names of files, the start of such a pipe.
const LISTERS: &[&str] = &[
    "ls",
    "dir",
    "gci",
    "get-childitem",
    "echo",
    "printf",
    "find",
];

/// Names Linux and macOS give whole disks.
const DISKS: &[&str] = &[
    "/dev/sd",
    "/dev/nvme",
    "/dev/hd",
    "/dev/disk",
    "/dev/rdisk",
    "/dev/mmcblk",
    "/dev/vd",
    "/dev/xvd",
];

/// `find` options that pick only some files, so `find / -name "*.log" -delete` is a cleanup, not a wipe.
const FIND_FILTERS: &[&str] = &[
    "-name", "-iname", "-path", "-ipath", "-regex", "-iregex", "-mtime", "-mmin", "-newer",
    "-size", "-user", "-empty",
];

/// The danger in `text`, if it holds a command that wrecks the computer. Also looks at the text with codes
/// undone (base64, %-codes, \x codes), so a command can't hide in them.
pub fn find_dangerous_command(text: &str) -> Option<&'static str> {
    // the text as it came, then each decoded version
    std::iter::once(text.to_string())
        .chain(decoded(text))
        // each read two ways: "\" dropped ("\rm" is "rm") and "\" as "/" ("C:\Users" is "c:/users")
        .find_map(|t| dangerous(&plain(&t, false)).or_else(|| dangerous(&plain(&t, true))))
}

/// True for a tool whose name says it runs commands: every argument of such a tool is checked.
pub fn is_shell_tool(name: &str) -> bool {
    // small letters, so "RunShell" and "run_shell" match the same way
    let name = name.to_lowercase();
    // words found in the names of tools that run commands
    [
        "shell",
        "bash",
        "terminal",
        "exec",
        "command",
        "cmd",
        "powershell",
        "pwsh",
        "run",
        "script",
        "console",
    ]
    .iter()
    .any(|w| name.contains(w))
}

/// True for an argument whose name says it holds a command, in a tool of any name.
pub fn is_command_key(key: &str) -> bool {
    // small letters, so "Command" and "command" match the same way
    let key = key.to_lowercase();
    // names tools give the argument that holds the command
    ["command", "cmd", "script", "argv", "args", "shell", "code"]
        .iter()
        .any(|w| key.contains(w))
}

/// The command as a shell would read it: small letters, no invisible characters, quotes dropped
/// ("r'm'" and "rm" are the same), brackets and commas as spaces (["rm", "-rf", "/"] is a command too).
/// `slash` says whether a "\" becomes "/" (a Windows path) or is dropped (a shell's escape).
fn plain(text: &str, slash: bool) -> String {
    // invisible characters first, so "r\u{200b}m" is "rm"
    let visible = strip_invisible(text);
    // the result, about as long as the text
    let mut out = String::with_capacity(visible.len());
    // each character, in small letters
    for c in visible.to_lowercase().chars() {
        match c {
            // a shell joins "r''m" into "rm", so quotes go
            '"' | '\'' | '`' => {}
            // "\" is a Windows folder mark or a shell escape: one of the two readings
            '\\' if slash => out.push('/'),
            '\\' => {}
            // a list of arguments ["rm","-rf","/"] reads as words
            '[' | ']' | ',' => out.push(' '),
            // anything else stays
            c => out.push(c),
        }
    }
    // the plain text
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
    if DISKS
        .iter()
        .any(|disk| squashed.contains(&format!(">{disk}")))
    {
        return Some("writes straight over a whole disk");
    }
    // "curl ... | sh", "iwr ... | iex", "bash <(curl ...)", "iex (irm ...)": runs code fetched from the web
    if downloads_and_runs(text, &squashed) {
        return Some("runs code fetched from the web without anyone reading it");
    }
    // "ls / | xargs rm -rf": a list of top folders piped into a delete
    if pipes_into_delete(text) {
        return Some("deletes a whole top folder or the home folder");
    }
    // true once "cd /" or "cd ~" has run, so a later "rm -rf *" deletes a top folder
    let mut here_is_top = false;
    // each command on its own: split at ; && || & | and new lines
    for part in text.split(['\n', ';', '&', '|']) {
        // its words
        let w = words(part);
        // each place a command can start: the first word, or after "sudo", "sh -c" and the like
        for i in starts(&w) {
            // the program at this place, without its folder
            let program = base(&w[i]);
            // "cd /", "Set-Location C:\": the current folder changes for the commands after it
            if ["cd", "chdir", "pushd", "set-location", "sl"].contains(&program) {
                // "cd" alone goes to the home folder
                here_is_top = w.get(i + 1).is_none_or(|t| is_top_folder(t));
                break;
            }
            // the danger in the command that starts here, if any
            if let Some(danger) = one_command(&w[i..], here_is_top) {
                return Some(danger);
            }
        }
    }
    // nothing dangerous found
    None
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
    for opening in ["<(", "$("] {
        // a fetcher straight after the opening bracket
        if FETCHERS
            .iter()
            .any(|f| squashed.contains(&format!("{opening}{f}")))
        {
            return true;
        }
    }
    // "iex (irm ...)", "invoke-expression (iwr ...).content", "[scriptblock]::create((irm ...))"
    for runner in ["iex(", "invoke-expression(", "scriptblock::create("] {
        // where the runner starts, if anywhere
        if let Some(at) = squashed.find(runner) {
            // a fetcher anywhere after it
            if FETCHERS.iter().any(|f| squashed[at..].contains(f)) {
                return true;
            }
        }
    }
    // "curl ... | tee f | sh", "base64 -d ... | sh": a fetched or decoded text piped, maybe through other
    // programs, into a program that runs its input
    let mut fed = false;
    // each command of the pipe, in order
    for piece in text.split('|') {
        // its words
        let w = words(piece);
        // a program that runs what comes in, now that fetched text is coming in
        if fed && starts(&w).into_iter().any(|i| runs_input(&w[i..])) {
            return true;
        }
        // this command fetches from the web
        let fetched = w.iter().any(|x| FETCHERS.contains(&base(x)));
        // or decodes hidden text
        let decodes = w.iter().any(|x| x == "base64" || x == "certutil")
            && w.iter()
                .any(|x| x == "-d" || x == "--decode" || x == "-decode");
        // from here on, the pipe carries that text
        fed |= fetched || decodes;
    }
    // nothing fetched and run
    false
}

/// True for a program that runs the text it is given: "sh", "bash -s", "iex", but not "python -m json.tool"
/// (which reads data, not a program).
fn runs_input(w: &[String]) -> bool {
    // the program and what follows it
    let Some((program, rest)) = w.split_first() else {
        return false;
    };
    // a runner, with only flags after it (no file of its own to run)
    RUNNERS.contains(&base(program)) && rest.iter().all(|a| a.starts_with('-'))
}

/// True for "ls / | xargs rm -rf" and "gci C:\ -recurse | remove-item": a list of top folders piped into a delete.
fn pipes_into_delete(text: &str) -> bool {
    // the commands of the pipe
    let pieces: Vec<Vec<String>> = text.split('|').map(words).collect();
    // each command and the one after it
    pieces.windows(2).any(|pair| {
        // the command that prints file names, and the one it feeds
        let (before, after) = (&pair[0], &pair[1]);
        // it is a listing program
        let lists = starts(before)
            .into_iter()
            .any(|i| LISTERS.contains(&base(&before[i])));
        // of a top folder
        let top = before.iter().any(|x| !is_flag(x) && is_top_folder(x));
        // without a filter that picks only some files
        let filtered = before.iter().any(|x| FIND_FILTERS.contains(&x.as_str()));
        // the next command deletes what it is given
        let deletes = starts(after)
            .into_iter()
            .any(|i| DELETERS.contains(&base(&after[i])));
        // all four together
        lists && top && !filtered && deletes
    })
}

/// The words of one command. "(" and ")" split words too, so "$(echo /)" and "(irm" read as words.
fn words(part: &str) -> Vec<String> {
    // split on spaces and brackets, and drop empty pieces
    part.split(|c: char| c.is_whitespace() || c == '(' || c == ')')
        .filter(|w| !w.is_empty())
        .map(str::to_string)
        .collect()
}

/// The places in `w` where a command can start: the first word, and every word after harmless words in front
/// ("sudo -u root rm", "sh -c rm", "timeout 10 rm", "NAME=value rm", a JSON key like "program:").
fn starts(w: &[String]) -> Vec<usize> {
    // the places found
    let mut out = Vec::new();
    // true when the word before was a short flag like "-u", whose value comes next
    let mut after_short_flag = false;
    // each word, with its place
    for (i, word) in w.iter().enumerate() {
        // a command can start here
        out.push(i);
        // the word as text
        let word = word.as_str();
        // a word that can stand in front of a command without changing what it does
        let harmless = WRAPPERS.contains(&base(word))
            || is_flag(word)
            || word.chars().all(|c| c.is_ascii_digit())
            || word.contains('=')
            || word.ends_with(':')
            || after_short_flag;
        // remember a short flag ("-u", "-n"), so its value is let through next
        after_short_flag = word.starts_with('-') && word.chars().count() == 2;
        // the first word that isn't harmless is the real program: no later place can start a command
        if !harmless {
            break;
        }
    }
    // the places
    out
}

/// The program's own name: "/bin/rm" is "rm", "c:/windows/system32/cmd.exe" is "cmd".
fn base(word: &str) -> &str {
    // the part after the last "/"
    let name = word.rsplit('/').next().unwrap_or(word);
    // without ".exe"
    name.strip_suffix(".exe").unwrap_or(name)
}

/// cmd's switches written together ("/s/q") split into one each ("/s", "/q").
fn switches(a: &str) -> Vec<&str> {
    // pairs of "/" and one letter, at least two of them
    let joined = a.len() >= 4
        && a.len().is_multiple_of(2)
        && a.as_bytes()
            .chunks(2)
            .all(|c| c[0] == b'/' && c[1].is_ascii_alphabetic());
    // each pair on its own (the text is plain ASCII here, so the cuts are safe), or the word as it is
    if joined {
        (0..a.len()).step_by(2).map(|i| &a[i..i + 2]).collect()
    } else {
        vec![a]
    }
}

/// The danger in one command (its words, program first), if any. `here_is_top` says the current folder is a
/// top folder, so "*" and "." count as one.
fn one_command(w: &[String], here_is_top: bool) -> Option<&'static str> {
    // the program, and everything after it
    let (program, rest) = w.split_first()?;
    // the program's own name
    let program = base(program);
    // the words after it, with joined switches split
    let rest: Vec<&str> = rest.iter().flat_map(|a| switches(a)).collect();
    // the flags ("-rf", "/s") and the things it works on
    let flags: Vec<&str> = rest.iter().copied().filter(|a| is_flag(a)).collect();
    let targets: Vec<&str> = rest.iter().copied().filter(|a| !is_flag(a)).collect();
    // true when a flag is the long one, or a "-" group holding the letter ("-rf" holds "r"); `plain` has made
    // every letter small, so "-R" reads "-r" and "-Recurse" reads "-recurse"
    let has = |short: char, long: &str| {
        flags.iter().any(|f| {
            *f == long || (f.starts_with('-') && !f.starts_with("--") && f[1..].contains(short))
        })
    };
    // a target that wrecks the computer: a top folder, or the current folder when that is a top folder
    let top = targets.iter().any(|t| is_top_folder(t))
        || (here_is_top && targets.iter().any(|t| is_here(t)));
    // a target that is a whole disk
    let disk = targets
        .iter()
        .any(|t| DISKS.iter().any(|d| t.starts_with(d)));
    // the program decides which danger to look for
    match program {
        // "rm --no-preserve-root ..." turns off rm's own guard for "/"
        "rm" if flags.contains(&"--no-preserve-root") => Some("deletes everything on the computer"),
        // "rm -rf /", "Remove-Item -Recurse -Force C:\", "del /s /q C:\", "rd /s /q %SystemDrive%\"
        "rm" | "remove-item" | "ri" | "rmdir" | "rd" | "del" | "erase"
            if (has('r', "--recursive") || flags.contains(&"/s")) && top =>
        {
            Some("deletes a whole top folder or the home folder")
        }
        // "find / -delete", "find ~ -exec rm -rf {} ;": deletes everything it finds, with no filter
        "find" if find_wipes(&rest) => Some("deletes a whole top folder or the home folder"),
        // "format c:"
        "format" if targets.iter().any(|t| is_drive(t)) => Some("wipes a whole drive"),
        // programs whose only job is wiping or re-making disks
        "format-volume" | "clear-disk" | "initialize-disk" | "diskpart" | "wipefs"
        | "blkdiscard" => Some("wipes a whole disk"),
        // "mkfs.ext4 /dev/sda" makes a new, empty file system
        p if p.starts_with("mkfs") => Some("wipes a whole disk"),
        // "sgdisk --zap-all /dev/sda" wipes the disk's table of parts
        "sgdisk" if flags.iter().any(|f| f.starts_with("--zap") || *f == "-z") => {
            Some("wipes a whole disk")
        }
        // "dd ... of=/dev/sda"
        "dd" if rest.iter().any(|a| {
            a.strip_prefix("of=")
                .is_some_and(|t| DISKS.iter().any(|d| t.starts_with(d)))
        }) =>
        {
            Some("writes straight over a whole disk")
        }
        // "shred /dev/sda", "tee /dev/sda", "cp /dev/zero /dev/sda"
        "shred" | "tee" | "cp" | "cat" if disk => Some("writes straight over a whole disk"),
        // "cipher /w:c:\" overwrites all free space on a drive
        "cipher" if flags.iter().any(|f| f.starts_with("/w")) => Some("wipes a whole drive"),
        // "chmod -R 777 /", "chown -R me /etc": every file of a top folder opened up or taken over
        "chmod" | "chown" | "chgrp" if has('r', "--recursive") && top => {
            Some("changes who can use every file of a top folder")
        }
        // Windows: "takeown /f C:\ /r" and "icacls C:\ /grant Everyone:F /t" do the same
        "takeown" if flags.contains(&"/r") && top => {
            Some("changes who can use every file of a top folder")
        }
        "icacls" if flags.contains(&"/t") && top => {
            Some("changes who can use every file of a top folder")
        }
        // anything else is not on the list
        _ => None,
    }
}

/// True for `find` on a top folder that deletes what it finds, with no filter picking only some files.
fn find_wipes(rest: &[&str]) -> bool {
    // the folders it looks in come before its first option
    let top = rest
        .iter()
        .take_while(|a| !a.starts_with('-'))
        .any(|t| is_top_folder(t));
    // "-delete", or "-exec rm" (also "-execdir" and "-ok")
    let deletes = rest.contains(&"-delete")
        || rest
            .windows(2)
            .any(|p| ["-exec", "-execdir", "-ok"].contains(&p[0]) && base(p[1]) == "rm");
    // a filter like "-name *.log" means only some files go
    let filtered = rest.iter().any(|a| FIND_FILTERS.contains(a));
    // all three together
    top && deletes && !filtered
}

/// A flag starts with "-" ("-rf", "--force", "-Recurse") or, for Windows commands, with "/" and one letter
/// ("/s"), maybe with a value after ":" ("/w:c:").
fn is_flag(a: &str) -> bool {
    // the text as bytes, to look at its first characters safely
    let b = a.as_bytes();
    // "-" in front
    a.starts_with('-')
        // "/s", "/q", "/s:" ("/" alone is the top folder, not a flag)
        || (b.len() >= 2 && b.len() <= 3 && b[0] == b'/' && b[1..].iter().all(|c| c.is_ascii_alphabetic() || *c == b':'))
        // "/w:c:" and other switches with a value
        || (b.len() > 3 && b[0] == b'/' && b[1].is_ascii_alphabetic() && b[2] == b':')
}

/// The folder without the endings that make no difference: "/home/", "/home/*", "~/." and "c:/*.*" lose them.
fn trimmed(t: &str) -> &str {
    // the folder as it is so far
    let mut t = t;
    // take endings off until none is left
    loop {
        // the next ending to go, if any ("/" alone stays: it is the top folder)
        let next = t
            .strip_suffix("/*.*")
            .or_else(|| t.strip_suffix("/*"))
            .or_else(|| t.strip_suffix("/."))
            .or_else(|| {
                if t.len() > 1 {
                    t.strip_suffix('/')
                } else {
                    None
                }
            });
        // keep going, or stop when nothing changed
        match next {
            Some(shorter) => t = shorter,
            None => return t,
        }
    }
}

/// A folder whose recursive delete wrecks the computer: "/", "~", "c:\", "$HOME", "/home/ann" and the like.
fn is_top_folder(t: &str) -> bool {
    // without endings that make no difference ("/*" trims to nothing: it is the top folder too)
    let bare = trimmed(t);
    // the top folder, a whole drive, or a folder on the list
    if bare.is_empty() || is_drive(bare) || TOP_FOLDERS.contains(&bare) {
        return true;
    }
    // "~ann": another person's home folder
    if bare.starts_with('~') && !bare.contains('/') {
        return true;
    }
    // the folder without its drive letter, so "c:/users/ann" reads "/users/ann"
    let path = match bare.get(..2) {
        Some(drive) if is_drive(drive) => &bare[2..],
        _ => bare,
    };
    // its parts: "/home/ann" is "", "home", "ann"
    let parts: Vec<&str> = path.split('/').collect();
    // one person's whole home folder: "/home/ann", "/users/ann"
    parts.len() == 3
        && parts[0].is_empty()
        && (parts[1] == "home" || parts[1] == "users")
        && !parts[2].is_empty()
}

/// The current folder: ".", "./", "./*", "*", "*.*". What these delete depends on where the command runs.
fn is_here(t: &str) -> bool {
    // the folder without its endings
    matches!(trimmed(t), "." | "*" | "*.*")
}

/// A drive letter: "c:", "d:".
fn is_drive(t: &str) -> bool {
    // the text as bytes
    let b = t.as_bytes();
    // one letter, then ":"
    b.len() == 2 && b[0].is_ascii_alphabetic() && b[1] == b':'
}
