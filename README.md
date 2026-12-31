# LFI-Machine

An LFI scanner that actually looks at the target instead of just spraying `../../etc/passwd` at it.

![license](https://img.shields.io/badge/license-MIT-blue?style=flat-square)
![python](https://img.shields.io/badge/python-3.8%2B-3776AB?style=flat-square)

## The short version

You've got a page that loads something based on a parameter, like
`/view?page=about`. If the code passes that straight to the filesystem, you
can point it at other files: configs, creds, logs. Depending on what you can
reach that's anything from a leak to code execution.

Most LFI tools send a list of `../../../etc/passwd` variants and grep for
`root:`. That misses a lot. The depth is wrong, a WAF eats the payload, the
box is Windows, or the file comes back base64'd through a PHP wrapper and
never has `root:` in it at all.

So LFI-Machine tries to work it out instead. It fingerprints the stack so it
knows which files are worth asking for, learns what normal and error pages
look like on that target, figures out the traversal depth, and tries
encodings until one gets through. A hit is confirmed by the shape of what
came back (a passwd file has a shape) and not just a string match.

Once it has inclusion it can keep going: pull PHP source through wrappers,
try `data://` and `php://input`, session poisoning or log poisoning.

## What's different

- Confirms by structure, not substring, so encoded responses still count.
- Works out depth and encoding as it goes instead of firing a fixed list.
- Reads the response headers to spot the WAF/CDN and the stack, and changes
  what it sends when something's filtering.
- Shows what it's doing live (technique, file, request count, rate) so a
  long run isn't just a blank screen.
- Knows the difference between an error and an empty page, since it learned
  the target first.
- When it escalates it reuses the payload that already worked.
- Tests cookies and headers too, including path override headers like
  `X-Original-URL` with `--auto-headers`.
- Can find the parameters for you: `--crawl` pulls them from links and
  forms, `--mine-params` adds common inclusion names.
- Handles includes that add `.php` on the end themselves, where
  `php://filter` still works but `/etc/passwd` never will.

## Install

```bash
git clone https://github.com/CypherNova1337/LFI-Machine
cd LFI-Machine
pip install -r requirements.txt
pip install .
```

Needs Python 3.8 or newer.

## Usage

```bash
lfimachine -u 'https://site.example/view?page=about'
```

It tests every parameter it finds. Mark a specific spot with `FUZZ` if you want
to be exact:

```bash
lfimachine -u 'https://site.example/view?page=FUZZ'
```

**Only one parameter**

```bash
lfimachine -u 'https://site.example/view?page=about&id=1' -p page
```

**A list of targets**

```bash
lfimachine -l urls.txt -o loot/
```

**Behind a login**

```bash
lfimachine -u 'https://site.example/view?page=about' --cookie 'session=abc123'
```

**Test cookies and headers as injection points**

```bash
lfimachine -u https://site.example/view --test-cookies --test-header X-Forwarded-For
```

**Don't know the parameter? Let it find one**

```bash
lfimachine -u 'https://site.example/' --crawl --mine-params
```

**Push harder when a filter is in the way**

```bash
lfimachine -u 'https://site.example/view?page=FUZZ' --aggressive
```

**Go after source and RCE once you have a hit**

```bash
lfimachine -u 'https://site.example/view?page=FUZZ' --harvest --rce
```

**Through Burp**

```bash
lfimachine -u 'https://site.example/view?page=FUZZ' --proxy http://127.0.0.1:8080
```

## Options

| Flag | Default | What it does |
|---|---|---|
| `-u` | | Target URL; `FUZZ` marks a path point |
| `-l` | | File of target URLs |
| `-m` | `GET` | HTTP method |
| `--data` | | POST body |
| `-p` | all | Test only this parameter (repeatable) |
| `--crawl` | off | Mine injectable parameters from the page's links and forms |
| `--mine-params` | off | Also test a built-in list of common inclusion parameter names |
| `--cookie` | | Cookie header to send |
| `--test-cookies` | off | Treat cookie values as injection points |
| `--test-header` | | Also inject into this header (repeatable) |
| `-H` | | Extra header (repeatable) |
| `--min-depth` / `--max-depth` | | Traversal depth range |
| `--aggressive` | off | Extra WAF-bypass encoders and deeper fuzzing |
| `--rce` | off | Attempt escalation to code execution |
| `--harvest` | off | Pull sensitive files after confirming inclusion |
| `--all` | off | Don't stop at the first hit |
| `--auto-headers` | off | Also test path-override/proxy headers (`X-Original-URL`, `X-Rewrite-URL`, `Referer`, ...) |
| `--no-adapt` | | Don't auto-adapt encoders/headers to a detected WAF |
| `--encoder` | all | Restrict to specific encoders |
| `--max-attempts` | auto | Cap requests per probed file (auto: 1200, or 5000 with `--aggressive`) |
| `--threads` | 10 | Concurrent workers for the payload sweep |
| `--rate-limit` | | Requests per second cap |
| `--retries` | | Retries per request |
| `--random-agent` | off | Rotate User-Agent |
| `--proxy` | | Proxy URL, e.g. Burp |
| `-k` / `--verify-tls` | | Skip / enforce TLS verification |
| `-o` | | Loot directory |
| `--json` | | Write results as JSON |
| `--no-progress` | | Disable the live status line |
| `-v` / `-q` | | More / less output |

## Notes

- `--rce` and `--harvest` write to the target. Log poisoning leaves entries
  behind. Know that before you run it on someone's production box.
- `--aggressive` is loud. Many more requests, many more encodings. Fine on a
  lab, obvious in a SOC.
- A confirmed inclusion isnt automatically high severity. Reading a public
  template file is a different finding from reading credentials, check what you
  actually reached before writing it up.
- Windows targets need different files. Fingerprinting handles most of it,
  but if a target is unusual you may need to supply paths yourself.

## Authorised use

Only against systems you own or have written permission to test. Reading files
off a server you don't own is unauthorised access regardless of how easy the bug
was to find.

## License

MIT, see [LICENSE](LICENSE).
