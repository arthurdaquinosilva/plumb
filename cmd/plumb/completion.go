package main

import (
	"fmt"
	"io"
	"strings"

	"github.com/arthurdaquinosilva/plumb/internal/config"
	"github.com/arthurdaquinosilva/plumb/internal/probe"
	"github.com/arthurdaquinosilva/tuikit/style"
)

// runCompletion prints a shell's completion script and returns the exit
// status.
func runCompletion(shell string, stdout, stderr io.Writer) int {
	script, ok := map[string]string{"bash": bashCompletion, "zsh": zshCompletion, "fish": fishCompletion}[shell]
	if !ok {
		fmt.Fprintln(stderr, "usage: plumb completion bash|zsh|fish")
		return 2
	}
	io.WriteString(stdout, strings.NewReplacer("@TABS@", strings.Join(config.Tabs, " "), "@THEMES@", strings.Join(style.Names(), " "), "@CARDS@", strings.Join(style.CardStyles(), " "), "@DEMO@", strings.Join(demoNames(), " ")).Replace(script))
	return 0
}

// demoNames are the demo's targets, for plumb why --demo.
func demoNames() (out []string) {
	for _, d := range probe.DemoTargets {
		out = append(out, d.Address)
	}
	return out
}

// Install: eval "$(plumb completion bash)" in ~/.bashrc (source <(…) does
// nothing in the bash 3.2 that macOS has).
const bashCompletion = `# bash completion for plumb
_plumb() {
    local cur prev cmd
    cur="${COMP_WORDS[COMP_CWORD]}"
    prev="${COMP_WORDS[COMP_CWORD-1]}"
    cmd="${COMP_WORDS[1]}"
    case "$prev" in
        --tab) COMPREPLY=($(compgen -W "@TABS@" -- "$cur")); return ;;
        --theme) COMPREPLY=($(compgen -W "@THEMES@" -- "$cur")); return ;;
        --cards) COMPREPLY=($(compgen -W "@CARDS@" -- "$cur")); return ;;
        --record|--config|--debug) COMPREPLY=($(compgen -f -- "$cur")); return ;;
        --interval|--duration|--speed|--rewind|--doh) return ;;
    esac
    local measure="--interval --no-path -4 -6 --doh --debug --config"
    case "$cmd" in
        why) COMPREPLY=($(compgen -W "$measure --demo --json --busy @DEMO@" -- "$cur")) ;;
        record) COMPREPLY=($(compgen -W "$measure --duration" -f -- "$cur")) ;;
        replay) COMPREPLY=($(compgen -W "--speed --theme --cards --rewind --no-mouse --config" -f -- "$cur")) ;;
        doctor) COMPREPLY=($(compgen -W "--config" -- "$cur")) ;;
        config) COMPREPLY=($(compgen -W "--init --config" -- "$cur")) ;;
        completion) COMPREPLY=($(compgen -W "bash zsh fish" -- "$cur")) ;;
        *)
            if [[ $COMP_CWORD -eq 1 && "$cur" != -* ]]; then
                COMPREPLY=($(compgen -W "why doctor record replay config completion" -- "$cur"))
            else
                COMPREPLY=($(compgen -W "$measure --demo --theme --cards --tab --rewind --record --no-mouse --no-state --version --help" -- "$cur"))
            fi ;;
    esac
}
complete -F _plumb plumb
`

// Install: plumb completion zsh > "${fpath[1]}/_plumb"
const zshCompletion = `#compdef plumb
# zsh completion for plumb

_plumb() {
    local -a commands measure
    commands=(
        'why:the verdict on an address, without the UI'
        'doctor:what plumb can measure here, sending nothing'
        'record:record the measurements of an address'
        'replay:play a recording back in the UI'
        'config:show where settings live, or create a settings file'
        'completion:print a shell completion script'
    )
    measure=(
        '--interval[time between checks]:duration (e.g. 30s):'
        '--no-path[send no traceroute or path MTU probes]'
        '(-6)-4[use only IPv4 addresses]'
        '(-4)-6[use only IPv6 addresses]'
        '--doh[also ask this DNS over HTTPS server]:URL:'
        '--debug[log every step]:file:_files'
        '--config[settings file]:file:_files'
    )
    if (( CURRENT == 2 )) && [[ $words[2] != -* ]]; then
        _describe 'command' commands
        return
    fi
    case $words[2] in
        why) _arguments $measure '--demo[ask about a made-up target]' '--json[print JSON]' '--busy[also measure the delay while downloading]' '1:address:(@DEMO@)' ;;
        record) _arguments $measure '--duration[stop after]:duration:' '1:address:' '2:file:_files' ;;
        replay) _arguments '--speed[recorded seconds per second]:speed:' '--theme[colour theme]:theme:(@THEMES@)' '--cards[card style]:style:(@CARDS@)' '--rewind[how much of the past to keep]:duration:' '--no-mouse[disable mouse support]' '--config[settings file]:file:_files' '1:recording:_files' ;;
        doctor) _arguments '--config[settings file]:file:_files' ;;
        config) _arguments '--init[create the settings file]' '--config[settings file]:file:_files' ;;
        completion) _values 'shell' bash zsh fish ;;
        *) _arguments $measure '--demo[follow made-up targets]' '--theme[colour theme]:theme:(@THEMES@)' '--cards[card style]:style:(@CARDS@)' '--tab[view at startup]:view:(@TABS@)' \
            '--rewind[how much of the past to keep]:duration (e.g. 30m, 0 = off):' '--record[also record to a file]:file:_files' \
            '--no-mouse[disable mouse support]' '--no-state[neither restore nor save the view]' '--version[print the version]' '1:address:' ;;
    esac
}

if [ "$funcstack[1]" = "_plumb" ]; then
    _plumb "$@"
else
    compdef _plumb plumb
fi
`

// Install: plumb completion fish > ~/.config/fish/completions/plumb.fish
const fishCompletion = `# fish completion for plumb
set -l cmds why doctor record replay config completion
set -l ui "not __fish_seen_subcommand_from $cmds"
set -l measure "__fish_seen_subcommand_from why record; or $ui"
complete -c plumb -f
complete -c plumb -n "$ui" -a why -d 'the verdict, without the UI'
complete -c plumb -n "$ui" -a doctor -d 'what plumb can measure here'
complete -c plumb -n "$ui" -a record -d 'record the measurements'
complete -c plumb -n "$ui" -a replay -d 'play a recording back'
complete -c plumb -n "$ui" -a config -d 'show or create settings'
complete -c plumb -n "$ui" -a completion -d 'print a completion script'
complete -c plumb -n "$measure" -l interval -x -d 'time between checks'
complete -c plumb -n "$measure" -l no-path -d 'send no traceroute or path MTU probes'
complete -c plumb -n "$measure" -o 4 -d 'use only IPv4 addresses'
complete -c plumb -n "$measure" -o 6 -d 'use only IPv6 addresses'
complete -c plumb -n "$measure" -l doh -x -d 'also ask this DNS over HTTPS server'
complete -c plumb -n "$measure" -l debug -r -F -d 'log every step'
complete -c plumb -n "__fish_seen_subcommand_from why; or $ui" -l demo -d 'made-up targets'
complete -c plumb -n "__fish_seen_subcommand_from why" -l json -d 'print JSON'
complete -c plumb -n "__fish_seen_subcommand_from why" -l busy -d 'also measure the delay while downloading'
complete -c plumb -n "__fish_seen_subcommand_from why" -a '@DEMO@'
complete -c plumb -n "__fish_seen_subcommand_from record" -l duration -x -d 'stop after this long'
complete -c plumb -n "__fish_seen_subcommand_from record replay" -F
complete -c plumb -n "__fish_seen_subcommand_from replay" -l speed -x -d 'recorded seconds per second'
complete -c plumb -n "__fish_seen_subcommand_from replay; or $ui" -l theme -x -a '@THEMES@' -d 'colour theme'
complete -c plumb -n "__fish_seen_subcommand_from replay; or $ui" -l cards -x -a '@CARDS@' -d 'card style'
complete -c plumb -n "__fish_seen_subcommand_from replay; or $ui" -l rewind -x -d 'how much of the past to keep'
complete -c plumb -n "__fish_seen_subcommand_from replay; or $ui" -l no-mouse -d 'disable mouse support'
complete -c plumb -n "$ui" -l tab -x -a '@TABS@' -d 'view at startup'
complete -c plumb -n "$ui" -l record -r -F -d 'also record to a file'
complete -c plumb -n "$ui" -l no-state -d 'do not remember the view'
complete -c plumb -n "$ui" -l version -d 'print the version'
complete -c plumb -n "__fish_seen_subcommand_from config" -l init -d 'create the settings file'
complete -c plumb -n "__fish_seen_subcommand_from completion" -a 'bash zsh fish'
complete -c plumb -l config -r -F -d 'settings file'
`
