# Records assets/cli.gif from real commands. Run it with assets/tapes/record.sh.
Output cli.gif
Set Shell bash
Set FontFamily "FiraCode Nerd Font Mono"
Set FontSize 16
Set Width 1420
Set Height 390
Set Padding 24
Set Theme "Catppuccin Mocha"
Set TypingSpeed 35ms
Hide
Type `PS1='$ '; reuse() { python3 -I "$REUSE_CLI" "$@"; }; clear` Enter
Sleep 500ms
Show
Type `reuse find "retry with backoff" --in pypi --limit 3` Enter
Wait+Screen@20s /Next: check/
Sleep 3s
Type `clear; reuse check pypi:tenacity pypi:jinja2@3.1.5` Enter
Wait+Screen@25s /LICENSE_IMPRECISE[\s\S]*not checked/
Sleep 7s
