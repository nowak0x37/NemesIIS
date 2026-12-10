# NemesIIS PoC (CVE-2026-142748)

Pre-auth remote code execution in IIS with classic ASP.NET on .NET Framework.
A single crafted GET request makes a stock IIS server compile attacker
controlled VB.NET and run it, no authentication and no changes to the
default site. CVSS 9.8. Microsoft patched this on December 8, 2026, and it
was being exploited in the wild within hours of the writeup going public. If
you run any stock IIS plus ASP.NET boxes, patch them first and come back.

This script is a marker proof of concept. `--check` proves code execution by
having the injected code echo the server's hostname back into the response,
and only `--cmd` or `--interactive` actually run commands. Python 3 standard
library only, no dependencies. Use it against systems you are authorized to
test.

## Usage

    python nemesiis_poc.py --target http://host --check          # does it execute code?
    python nemesiis_poc.py --target http://host --cmd whoami    # run one command
    python nemesiis_poc.py --target http://host --interactive   # shell loop, one process per command

![cli.png](https://github.com/r0otsec/nemesiis-poc/blob/main/assets/cli.png)

Running the script with no arguments prints help and sends nothing.
`--target` is required, there is no default. The WinSxS directory name is
the one part of the exploit you may need to provide; the script tries a
built-in list of known names for each .NET Framework build and prints each
attempt:

    [id 1] checking x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15713.0_none_... ... not vulnerable (404)
    [id 3] checking x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15806.0_none_... ... VULNERABLE

The 404 lines are just wrong guesses. On a repeat run you can skip the list
with `--id 3`, see the full mapping with `--list`, or name a directory
yourself with `--winsxs` if the target has an unusual .NET build.

Other flags worth knowing:

    --verbose          show every request sent and the response status, headers and body
    --via-header auto  how commands reach the target; auto picks URL embed vs an X-Cmd header
    --traversal N      number of climb segments (default 8), raise for apps nested deep
    --dry-run          print the requests without sending anything
    --insecure         skip TLS verification

Inside the interactive shell, `.help` lists example commands, `.target` shows
the current target, `.verbose` toggles the full play-by-play and `.exit`
leaves.

![demo.gif](https://github.com/r0otsec/nemesiis-poc/blob/main/assets/demo.gif)

## What the exploit actually does

Three small bugs chained together.

Legacy path handling in ASP.NET (on by default unless the site's web.config
declares targetFramework 4.6.2 or newer) collapses `...` to `..` when it
normalizes paths. A check that is supposed to catch directory traversal only
inspects paths shorter than 260 characters properly; beyond that it falls
back to a weaker check that looks for `\..` and misses `...`. So a long
enough path can walk out of the webroot.

The cookieless session filter rewrites `(X(A))` tokens with a stale pointer
tracking where the query string starts, so data that HTTP.sys saw as query
data lands in the path after the rewrite. That is how backslashes, a colon,
and path info get smuggled past validation, and how the request dodges the
260 character URL limit.

The page that gets compiled is the ASP.NET Web Admin Tool's `default.aspx`
from WinSxS, which ships with every Windows install that has the .NET
Framework. It is DCS compressed and has no Language directive, so ASP.NET
treats it as VB.NET. The compiler writes the physical file name into a
`#ExternalSource` pragma without escaping it. Curly quotes and U+2028 line
separators are legal in NTFS file names but the VB compiler normalizes them
to quote and newline, so a crafted file name closes the pragma and injects
code. A conditional compilation guard keeps the generated source valid. The
injected `Shared Sub New` runs during page type creation, before ASP.NET
throws its usual "leading .." error.

Everything runs as the app pool identity, typically
`IIS APPPOOL\DefaultAppPool`.

## When it works

Classic ASP.NET on .NET Framework 3.5 or 4.6.2 through 4.8.1, running under
IIS. ASP.NET Core and .NET 5+ are not affected. The site must not declare
targetFramework 4.6.2 or newer (that turns off legacy path handling), must
use the default cookieless session filter, and must compile pages as VB.NET
(the default; a web.config with defaultLanguage="c#" breaks the injection).
The correct WinSxS directory must exist, which it does on stock Windows.

If you get 400s the box is probably patched; the script stops after two in a
row. 404 on every candidate means legacy path handling is off or the WinSxS
name isn't in the list. A 500 after a short delay means the page compiled but
the injected code didn't run, usually the C# language setting.

Commands run through WScript.Shell.Exec, which launches real executables, so
cmd builtins like dir or type need a `cmd /c` prefix. Each command is a fresh
process with no shared state between them, and each one leaves a compiled
page in the ASP.NET temporary files directory, so expect the disk footprint.

## Detection and response

The December 8, 2026 cumulative updates fix this, and servers need a restart
afterwards. Declaring targetFramework 4.6.2 or newer also stops this
particular chain, though a bare UseLegacyPathHandling app switch does not.

For hunting, Corelight published Zeek and Suricata signatures and GreyNoise
tracks it under CVE-2026-142748. Look for requests containing `(X(A))`,
`.../...` chains, a `default.aspx` deep in the path, or an `X-Cmd` header,
and for wscript, powershell or cmd spawning as children of w3wp.exe.

## References

Searchlight Cyber wrote this up as NemesIIS; the announcement and the full
technical writeup are on the SlashAndGrab site.

- https://www.slcyber.io/research/nemesiis
- https://www.slcyber.io/research/nemesiis-writeup
- https://viz.greynoise.io/articles/9a21fe84-83f8-4a15-a4b1-30baa011bce6
- https://github.com/corelight/cve-2026-142748
- https://censys.com/advisory/cve-2026-142748/